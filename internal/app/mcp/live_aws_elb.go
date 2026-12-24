package mcp

import (
	"context"
	"fmt"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

// liveELBMaxPages bounds one listener or rule listing. A balancer holds at
// most 50 listeners and a listener at most a few hundred rules, so a listing
// past it is a marker loop, refused rather than cut short.
const liveELBMaxPages = 10

// liveLBAttributes are the attributes describe_load_balancer reports, by the
// key AWS uses and the key the answer uses.
var liveLBAttributes = map[string]string{
	"routing.http.drop_invalid_header_fields.enabled": "drop_invalid_header_fields",
	"deletion_protection.enabled":                     "deletion_protection",
}

// DescribeLoadBalancer returns one ELBv2 load balancer, by ARN or name: its
// scheme and security groups, its listeners with their default actions and
// (HTTP and HTTPS listeners) rules, redirects spelled out, and the
// drop_invalid_header_fields and deletion_protection attributes. An attribute
// AWS did not return is null and named in attributes_unreported, never false.
func (c *LiveAWSCallerImpl) DescribeLoadBalancer(ctx context.Context, connectorID, region, lb string) (map[string]any, error) {
	awsCfg, err := c.awsConfig(ctx, connectorID, region)
	if err != nil {
		return nil, fmt.Errorf("DescribeLoadBalancer: %w", err)
	}
	client := elbv2.NewFromConfig(awsCfg)
	in := &elbv2.DescribeLoadBalancersInput{Names: []string{lb}}
	if strings.HasPrefix(lb, "arn:") {
		in = &elbv2.DescribeLoadBalancersInput{LoadBalancerArns: []string{lb}}
	}
	out, err := client.DescribeLoadBalancers(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("DescribeLoadBalancer: %w", err)
	}
	if len(out.LoadBalancers) == 0 {
		return nil, fmt.Errorf("DescribeLoadBalancer: %q: %w", lb, errLiveResourceNotFound)
	}
	b := out.LoadBalancers[0]
	arn := awssdk.ToString(b.LoadBalancerArn)

	attrs, err := client.DescribeLoadBalancerAttributes(ctx, &elbv2.DescribeLoadBalancerAttributesInput{LoadBalancerArn: awssdk.String(arn)})
	if err != nil {
		return nil, fmt.Errorf("DescribeLoadBalancer: attributes: %w", err)
	}
	listeners, err := liveListeners(ctx, client, arn)
	if err != nil {
		return nil, fmt.Errorf("DescribeLoadBalancer: %w", err)
	}
	state := ""
	if b.State != nil {
		state = string(b.State.Code)
	}
	result := map[string]any{
		"load_balancer_arn": arn,
		"name":              awssdk.ToString(b.LoadBalancerName),
		"type":              string(b.Type),
		"scheme":            string(b.Scheme),
		"state":             state,
		"dns_name":          awssdk.ToString(b.DNSName),
		"vpc_id":            awssdk.ToString(b.VpcId),
		"security_groups":   append([]string{}, b.SecurityGroups...),
		"listeners":         listeners,
	}
	seen := map[string]bool{}
	for _, at := range attrs.Attributes {
		key, ok := liveLBAttributes[awssdk.ToString(at.Key)]
		if !ok || at.Value == nil {
			continue
		}
		result[key] = awssdk.ToString(at.Value) == "true"
		seen[key] = true
	}
	unreported := []string{}
	for _, key := range []string{"drop_invalid_header_fields", "deletion_protection"} {
		if !seen[key] {
			result[key] = nil
			unreported = append(unreported, key)
		}
	}
	result["attributes_unreported"] = unreported
	return result, nil
}

// liveListeners lists a balancer's listeners, each with its default actions
// and, for HTTP and HTTPS listeners, its rules.
func liveListeners(ctx context.Context, client *elbv2.Client, lbARN string) ([]map[string]any, error) {
	out := []map[string]any{}
	var marker *string
	for page := 0; ; page++ {
		if page == liveELBMaxPages {
			return nil, &LiveAWSError{Op: "DescribeListeners", Class: LiveErrResultTooLarge}
		}
		res, err := client.DescribeListeners(ctx, &elbv2.DescribeListenersInput{LoadBalancerArn: awssdk.String(lbARN), Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("listeners: %w", err)
		}
		for _, l := range res.Listeners {
			entry := map[string]any{
				"listener_arn":    awssdk.ToString(l.ListenerArn),
				"port":            awssdk.ToInt32(l.Port),
				"protocol":        string(l.Protocol),
				"ssl_policy":      awssdk.ToString(l.SslPolicy),
				"default_actions": liveLBActions(l.DefaultActions),
			}
			if l.Protocol == elbv2types.ProtocolEnumHttp || l.Protocol == elbv2types.ProtocolEnumHttps {
				rules, err := liveRules(ctx, client, awssdk.ToString(l.ListenerArn))
				if err != nil {
					return nil, err
				}
				entry["rules"] = rules
			}
			out = append(out, entry)
		}
		if marker = res.NextMarker; awssdk.ToString(marker) == "" {
			return out, nil
		}
	}
}

// liveRules lists one listener's rules, the default rule included.
func liveRules(ctx context.Context, client *elbv2.Client, listenerARN string) ([]map[string]any, error) {
	out := []map[string]any{}
	var marker *string
	for page := 0; ; page++ {
		if page == liveELBMaxPages {
			return nil, &LiveAWSError{Op: "DescribeRules", Class: LiveErrResultTooLarge}
		}
		res, err := client.DescribeRules(ctx, &elbv2.DescribeRulesInput{ListenerArn: awssdk.String(listenerARN), Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		for _, r := range res.Rules {
			conds := make([]map[string]any, 0, len(r.Conditions))
			for _, c := range r.Conditions {
				values := append([]string{}, c.Values...)
				if c.HostHeaderConfig != nil {
					values = append(values, c.HostHeaderConfig.Values...)
				}
				if c.PathPatternConfig != nil {
					values = append(values, c.PathPatternConfig.Values...)
				}
				conds = append(conds, map[string]any{"field": awssdk.ToString(c.Field), "values": values})
			}
			out = append(out, map[string]any{
				"priority":   awssdk.ToString(r.Priority),
				"is_default": awssdk.ToBool(r.IsDefault),
				"conditions": conds,
				"actions":    liveLBActions(r.Actions),
			})
		}
		if marker = res.NextMarker; awssdk.ToString(marker) == "" {
			return out, nil
		}
	}
}

// liveLBActions spells out listener or rule actions: a redirect's target
// (protocol, port, host, path, query, status code), a forward's target
// groups, a fixed response's status code.
func liveLBActions(actions []elbv2types.Action) []map[string]any {
	out := make([]map[string]any, 0, len(actions))
	for _, a := range actions {
		m := map[string]any{"type": string(a.Type)}
		if a.Order != nil {
			m["order"] = *a.Order
		}
		if tg := awssdk.ToString(a.TargetGroupArn); tg != "" {
			m["target_group_arn"] = tg
		}
		if a.ForwardConfig != nil {
			tgs := make([]string, 0, len(a.ForwardConfig.TargetGroups))
			for _, t := range a.ForwardConfig.TargetGroups {
				tgs = append(tgs, awssdk.ToString(t.TargetGroupArn))
			}
			m["target_groups"] = tgs
		}
		if r := a.RedirectConfig; r != nil {
			m["redirect"] = map[string]any{
				"protocol":    awssdk.ToString(r.Protocol),
				"port":        awssdk.ToString(r.Port),
				"host":        awssdk.ToString(r.Host),
				"path":        awssdk.ToString(r.Path),
				"query":       awssdk.ToString(r.Query),
				"status_code": string(r.StatusCode),
			}
		}
		if f := a.FixedResponseConfig; f != nil {
			m["fixed_response_status"] = awssdk.ToString(f.StatusCode)
		}
		out = append(out, m)
	}
	return out
}
