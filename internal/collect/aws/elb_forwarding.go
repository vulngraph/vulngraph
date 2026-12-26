package aws

import (
	"encoding/json"
	"slices"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

// What each ELBv2 listener forwards, and to whom, for correlation: the
// listener's port is what the balancer's security groups must admit, and its
// target groups are what traffic on that port reaches. Stored as
// metadata["listener_forwarding"] (JSON), only when every listener and, on an
// ALB, every listener's rules were read: one unread listener could be the one
// forwarding to a target, so a partial list is never written.

// Listener forwarding classes.
const (
	// forwardOpen: some request reaches a target group with no
	// authentication action and no caller-pinning condition.
	forwardOpen = "open"
	// forwardGated: every forward sits behind an authenticate or JWT
	// validation action, a rule matching a request header, query string or
	// source IP (the CloudFront-only shared-secret header is the common
	// case), or a listener that verifies client certificates (mTLS).
	forwardGated = "gated"
	// forwardNone: the listener only redirects or answers fixed responses.
	forwardNone = "none"
)

// lbListenerForward is one listener's entry. correlate mirrors the shape.
type lbListenerForward struct {
	Port         int32    `json:"port"`
	Protocol     string   `json:"protocol"`
	Forward      string   `json:"forward"`
	TargetGroups []string `json:"target_groups,omitempty"`
}

// listenerForward classifies one listener from its default actions and its
// non-default rules (nil for an NLB or GWLB, which have none).
func listenerForward(l elbv2types.Listener, rules []elbv2types.Rule) lbListenerForward {
	var tgs []string
	open, forwards := false, false
	// A listener verifying client certificates admits no caller without one.
	mtls := l.MutualAuthentication != nil && strings.EqualFold(awssdk.ToString(l.MutualAuthentication.Mode), "verify")
	consider := func(actions []elbv2types.Action, gated bool) {
		gated = gated || mtls
		for _, a := range actions {
			switch a.Type {
			case elbv2types.ActionTypeEnumAuthenticateOidc, elbv2types.ActionTypeEnumAuthenticateCognito, elbv2types.ActionTypeEnumJwtValidation:
				gated = true
			}
		}
		for _, a := range actions {
			if a.Type != elbv2types.ActionTypeEnumForward {
				continue
			}
			forwards = true
			open = open || !gated
			tgs = append(tgs, forwardTargetGroups(a)...)
		}
	}
	consider(l.DefaultActions, false)
	for _, r := range rules {
		if awssdk.ToBool(r.IsDefault) {
			continue // the listener's DefaultActions, already read
		}
		consider(r.Actions, ruleGatesCaller(r.Conditions))
	}
	slices.Sort(tgs)
	out := lbListenerForward{Port: awssdk.ToInt32(l.Port), Protocol: string(l.Protocol), Forward: forwardNone, TargetGroups: slices.Compact(tgs)}
	switch {
	case open:
		out.Forward = forwardOpen
	case forwards:
		out.Forward = forwardGated
	}
	return out
}

// ruleGatesCaller reports a rule that matches only some callers: a request
// header or query string (a shared secret a CDN or client adds) or a source
// IP range.
func ruleGatesCaller(conds []elbv2types.RuleCondition) bool {
	for _, c := range conds {
		switch {
		case c.HttpHeaderConfig != nil, c.SourceIpConfig != nil, c.QueryStringConfig != nil:
			return true
		}
		switch awssdk.ToString(c.Field) {
		case "http-header", "source-ip", "query-string":
			return true
		}
	}
	return false
}

func forwardTargetGroups(a elbv2types.Action) []string {
	var out []string
	if arn := awssdk.ToString(a.TargetGroupArn); arn != "" {
		out = append(out, arn)
	}
	if a.ForwardConfig != nil {
		for _, tg := range a.ForwardConfig.TargetGroups {
			if arn := awssdk.ToString(tg.TargetGroupArn); arn != "" {
				out = append(out, arn)
			}
		}
	}
	return out
}

// answersDirectly reports an action that answers the request without a
// target: a fixed response, or a redirect to another host. A redirect that
// keeps the host ("#{host}", the default, or no host at all), such as HTTP
// to HTTPS, only sends the caller back to this balancer.
func answersDirectly(actions []elbv2types.Action) bool {
	for _, a := range actions {
		switch a.Type {
		case elbv2types.ActionTypeEnumFixedResponse:
			return true
		case elbv2types.ActionTypeEnumRedirect:
			if a.RedirectConfig == nil {
				continue
			}
			if host := awssdk.ToString(a.RedirectConfig.Host); host != "" && host != "#{host}" {
				return true
			}
		}
	}
	return false
}

// encodeListenerForwarding renders the entries in port order.
func encodeListenerForwarding(fwd []lbListenerForward) string {
	slices.SortFunc(fwd, func(a, b lbListenerForward) int { return int(a.Port) - int(b.Port) })
	if fwd == nil {
		fwd = []lbListenerForward{}
	}
	b, err := json.Marshal(fwd)
	if err != nil {
		return ""
	}
	return string(b)
}
