package mcp

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/stretchr/testify/require"
)

const testLBARN = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188"

// fakeELB answers the four ELBv2 reads by Action, records every Action and
// the region each request was signed for.
func fakeELB(t *testing.T, responses map[string]string) (actions *[]string, regions *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen, signed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		action := form.Get("Action")
		_, scope, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
		parts := strings.Split(scope, "/")
		mu.Lock()
		seen = append(seen, action)
		if len(parts) > 2 {
			signed = append(signed, parts[2])
		}
		mu.Unlock()
		resp, ok := responses[action]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>InvalidAction</Code></Error></ErrorResponse>`)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL_ELASTIC_LOAD_BALANCING_V2", srv.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	return &seen, &signed
}

const elbNS = ` xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"`

var elbResponses = map[string]string{
	"DescribeLoadBalancers": `<DescribeLoadBalancersResponse` + elbNS + `><DescribeLoadBalancersResult><LoadBalancers><member>
<LoadBalancerArn>` + testLBARN + `</LoadBalancerArn><LoadBalancerName>web</LoadBalancerName><Type>application</Type>
<Scheme>internet-facing</Scheme><State><Code>active</Code></State><VpcId>vpc-1</VpcId><DNSName>web.example</DNSName>
<SecurityGroups><member>sg-0abc</member></SecurityGroups></member></LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`,
	"DescribeLoadBalancerAttributes": `<DescribeLoadBalancerAttributesResponse` + elbNS + `><DescribeLoadBalancerAttributesResult><Attributes>
<member><Key>routing.http.drop_invalid_header_fields.enabled</Key><Value>false</Value></member>
<member><Key>idle_timeout.timeout_seconds</Key><Value>60</Value></member>
</Attributes></DescribeLoadBalancerAttributesResult></DescribeLoadBalancerAttributesResponse>`,
	"DescribeListeners": `<DescribeListenersResponse` + elbNS + `><DescribeListenersResult><Listeners>
<member><ListenerArn>arn:listener/80</ListenerArn><Port>80</Port><Protocol>HTTP</Protocol>
<DefaultActions><member><Type>redirect</Type><RedirectConfig><Protocol>HTTPS</Protocol><Port>443</Port><Host>#{host}</Host>
<Path>/#{path}</Path><Query>#{query}</Query><StatusCode>HTTP_301</StatusCode></RedirectConfig></member></DefaultActions></member>
<member><ListenerArn>arn:listener/443</ListenerArn><Port>443</Port><Protocol>HTTPS</Protocol><SslPolicy>ELBSecurityPolicy-TLS13-1-2-2021-06</SslPolicy>
<DefaultActions><member><Type>forward</Type><TargetGroupArn>arn:tg/web</TargetGroupArn></member></DefaultActions></member>
</Listeners></DescribeListenersResult></DescribeListenersResponse>`,
	"DescribeRules": `<DescribeRulesResponse` + elbNS + `><DescribeRulesResult><Rules>
<member><Priority>10</Priority><IsDefault>false</IsDefault><Conditions><member><Field>path-pattern</Field><Values><member>/admin/*</member></Values></member></Conditions>
<Actions><member><Type>fixed-response</Type><FixedResponseConfig><StatusCode>403</StatusCode></FixedResponseConfig></member></Actions></member>
<member><Priority>default</Priority><IsDefault>true</IsDefault><Conditions/><Actions><member><Type>forward</Type><TargetGroupArn>arn:tg/web</TargetGroupArn></member></Actions></member>
</Rules></DescribeRulesResult></DescribeRulesResponse>`,
}

func TestDescribeLoadBalancer_ReportsListenersRedirectsAndAttributes(t *testing.T) {
	actions, regions := fakeELB(t, elbResponses)
	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: staticConnectorCfg("us-east-1")})
	got, err := caller.DescribeLoadBalancer(context.Background(), "c1", "eu-west-1", testLBARN)
	require.NoError(t, err)

	require.Equal(t, "internet-facing", got["scheme"])
	require.Equal(t, []string{"sg-0abc"}, got["security_groups"])
	require.Equal(t, false, got["drop_invalid_header_fields"])
	require.Nil(t, got["deletion_protection"], "an attribute AWS did not return is unknown, never false")
	require.Equal(t, []string{"deletion_protection"}, got["attributes_unreported"])

	listeners := got["listeners"].([]map[string]any)
	require.Len(t, listeners, 2)
	redirect := listeners[0]["default_actions"].([]map[string]any)[0]
	require.Equal(t, "redirect", redirect["type"])
	require.Equal(t, map[string]any{"protocol": "HTTPS", "port": "443", "host": "#{host}", "path": "/#{path}",
		"query": "#{query}", "status_code": "HTTP_301"}, redirect["redirect"])
	rules := listeners[0]["rules"].([]map[string]any)
	require.Len(t, rules, 2)
	require.Equal(t, "403", rules[0]["actions"].([]map[string]any)[0]["fixed_response_status"])
	require.Equal(t, []string{"/admin/*"}, rules[0]["conditions"].([]map[string]any)[0]["values"])
	require.Equal(t, true, rules[1]["is_default"])

	require.Equal(t, []string{"DescribeLoadBalancers", "DescribeLoadBalancerAttributes", "DescribeListeners", "DescribeRules", "DescribeRules"}, *actions)
	require.Len(t, *regions, len(*actions))
	for _, r := range *regions {
		require.Equal(t, "eu-west-1", r, "every read is signed for the requested region, not the connector's")
	}
}

// Every condition type reports its own values once; a condition with none
// reported says so instead of an empty list that reads as "matches anything".
func TestLiveRuleCondition(t *testing.T) {
	s := awssdk.String
	cases := map[string]struct {
		in   elbv2types.RuleCondition
		want map[string]any
	}{
		"host header, legacy values too, reported once": {
			in: elbv2types.RuleCondition{Field: s("host-header"), Values: []string{"a.example"},
				HostHeaderConfig: &elbv2types.HostHeaderConditionConfig{Values: []string{"a.example"}}},
			want: map[string]any{"field": "host-header", "values": []string{"a.example"}},
		},
		"path pattern with regex": {
			in: elbv2types.RuleCondition{Field: s("path-pattern"),
				PathPatternConfig: &elbv2types.PathPatternConditionConfig{Values: []string{"/admin/*"}, RegexValues: []string{"^/api/v[0-9]+"}}},
			want: map[string]any{"field": "path-pattern", "values": []string{"/admin/*"}, "regex_values": []string{"^/api/v[0-9]+"}},
		},
		"source ip": {
			in: elbv2types.RuleCondition{Field: s("source-ip"),
				SourceIpConfig: &elbv2types.SourceIpConditionConfig{Values: []string{"203.0.113.0/24"}}},
			want: map[string]any{"field": "source-ip", "values": []string{"203.0.113.0/24"}},
		},
		"http header": {
			in: elbv2types.RuleCondition{Field: s("http-header"),
				HttpHeaderConfig: &elbv2types.HttpHeaderConditionConfig{HttpHeaderName: s("X-Internal"), Values: []string{"yes"}}},
			want: map[string]any{"field": "http-header", "header_name": "X-Internal", "values": []string{"yes"}},
		},
		"request method": {
			in: elbv2types.RuleCondition{Field: s("http-request-method"),
				HttpRequestMethodConfig: &elbv2types.HttpRequestMethodConditionConfig{Values: []string{"POST"}}},
			want: map[string]any{"field": "http-request-method", "values": []string{"POST"}},
		},
		"query string, a nil key matches any key": {
			in: elbv2types.RuleCondition{Field: s("query-string"),
				QueryStringConfig: &elbv2types.QueryStringConditionConfig{Values: []elbv2types.QueryStringKeyValuePair{
					{Key: s("debug"), Value: s("1")}, {Value: s("x")},
				}}},
			want: map[string]any{"field": "query-string", "query_strings": []map[string]any{
				{"key": "debug", "value": "1"}, {"key": nil, "value": "x"},
			}},
		},
		"legacy values only": {
			in:   elbv2types.RuleCondition{Field: s("path-pattern"), Values: []string{"/x"}},
			want: map[string]any{"field": "path-pattern", "values": []string{"/x"}},
		},
		"source ip with no values reported": {
			in:   elbv2types.RuleCondition{Field: s("source-ip"), SourceIpConfig: &elbv2types.SourceIpConditionConfig{}},
			want: map[string]any{"field": "source-ip", "values_unreported": true},
		},
		"nothing reported": {
			in:   elbv2types.RuleCondition{Field: s("http-header")},
			want: map[string]any{"field": "http-header", "values_unreported": true},
		},
	}
	for name, tc := range cases {
		require.Equal(t, tc.want, liveRuleCondition(tc.in), name)
	}
}

// A port or is_default AWS left out is null, never 0 or false.
func TestDescribeLoadBalancer_AbsentPortAndDefaultAreNull(t *testing.T) {
	responses := maps.Clone(elbResponses)
	responses["DescribeListeners"] = `<DescribeListenersResponse` + elbNS + `><DescribeListenersResult><Listeners>
<member><ListenerArn>arn:listener/x</ListenerArn><Protocol>HTTP</Protocol><DefaultActions/></member>
</Listeners></DescribeListenersResult></DescribeListenersResponse>`
	responses["DescribeRules"] = `<DescribeRulesResponse` + elbNS + `><DescribeRulesResult><Rules>
<member><Conditions/><Actions/></member></Rules></DescribeRulesResult></DescribeRulesResponse>`
	fakeELB(t, responses)
	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: staticConnectorCfg("us-east-1")})
	got, err := caller.DescribeLoadBalancer(context.Background(), "c1", "", testLBARN)
	require.NoError(t, err)
	l := got["listeners"].([]map[string]any)[0]
	require.Contains(t, l, "port")
	require.Nil(t, l["port"])
	r := l["rules"].([]map[string]any)[0]
	require.Contains(t, r, "is_default")
	require.Nil(t, r["is_default"])
	require.Nil(t, r["priority"])
}

func TestDescribeLoadBalancer_NotFound(t *testing.T) {
	empty := map[string]string{"DescribeLoadBalancers": `<DescribeLoadBalancersResponse` + elbNS +
		`><DescribeLoadBalancersResult><LoadBalancers/></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`}
	fakeELB(t, empty)
	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: staticConnectorCfg("us-east-1")})
	_, err := caller.DescribeLoadBalancer(context.Background(), "c1", "", "web")
	require.ErrorIs(t, err, errLiveResourceNotFound)
	require.Equal(t, LiveErrNotFound, classifyLiveAWSError("op", err).Class)
}
