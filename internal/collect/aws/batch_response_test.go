package aws

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/stretchr/testify/require"
)

func TestResponseContractECSExplicitFailuresMustDegrade(t *testing.T) {
	for _, failed := range []string{"", "DescribeClusters", "DescribeServices", "DescribeTasks", "DescribeCapacityProviders"} {
		t.Run("operation_"+failed, func(t *testing.T) {
			seen := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, operation, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
				bodies := map[string]string{
					"ListClusters":               `{"clusterArns":["arn:aws:ecs:us-east-1:123456789012:cluster/prod"]}`,
					"DescribeClusters":           `{"clusters":[{"clusterArn":"arn:aws:ecs:us-east-1:123456789012:cluster/prod","clusterName":"prod","status":"ACTIVE"}]}`,
					"ListServices":               `{"serviceArns":["arn:aws:ecs:us-east-1:123456789012:service/prod/api"]}`,
					"DescribeServices":           `{"services":[{"serviceArn":"arn:aws:ecs:us-east-1:123456789012:service/prod/api","serviceName":"api"}]}`,
					"ListTasks":                  `{"taskArns":["arn:aws:ecs:us-east-1:123456789012:task/prod/one"]}`,
					"DescribeTasks":              `{"tasks":[{"taskArn":"arn:aws:ecs:us-east-1:123456789012:task/prod/one","group":"service:api","containers":[]}]}`,
					"ListTaskDefinitionFamilies": `{"families":[]}`,
					"DescribeCapacityProviders":  `{"capacityProviders":[]}`,
				}
				body, ok := bodies[operation]
				if !ok {
					t.Errorf("unexpected operation: %q", operation)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if operation == failed {
					seen = true
					body = `{"failures":[{"arn":"unread-resource","reason":"ACCESS_DENIED","detail":"fixture"}]}`
				}
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			client := ecs.NewFromConfig(awssdk.Config{Region: "us-east-1", Credentials: awssdk.AnonymousCredentials{}, HTTPClient: srv.Client()}, func(o *ecs.Options) {
				o.BaseEndpoint = awssdk.String(srv.URL)
			})
			var partial bool
			var err error
			reasons := notedReasons(t.Context(), func(ctx context.Context) {
				_, _, partial, err = collectECSResources(ctx, client, &fakeTargetGroups{}, "us-east-1", "123456789012", time.Now())
			})
			if failed == "" {
				require.NoError(t, err)
				require.False(t, partial)
			} else {
				require.True(t, seen)
				require.True(t, err != nil || partial, "HTTP 200 with per-resource failures is incomplete")
				if partial {
					require.Len(t, reasons, 1)
					require.Regexp(t, `^ecs .+ not fully read \(us-east-1\): .*(could not describe 1 \(ACCESS_DENIED\)|could not be described)`, reasons[0],
						"the note says what ECS left undescribed")
				}
			}
		})
	}
}

func TestResponseContractGuardDutyHydrationMustCoverListedIDs(t *testing.T) {
	for _, tc := range []struct {
		name string
		ids  []string
		good bool
	}{
		{"all_ids", []string{"f2", "f1"}, true},
		{"empty", []string{}, false},
		{"missing_id", []string{"f1"}, false},
		{"duplicate_id", []string{"f1", "f1"}, false},
		{"unexpected_id", []string{"f1", "other"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/detector":
					_, _ = w.Write([]byte(`{"detectorIds":["detector"]}`))
				case "/detector/detector/findings":
					_, _ = w.Write([]byte(`{"findingIds":["f1","f2"]}`))
				case "/detector/detector/findings/get":
					findings := []map[string]any{}
					for _, id := range tc.ids {
						findings = append(findings, map[string]any{"id": id, "type": "UnauthorizedAccess:EC2/SSHBruteForce", "severity": 8,
							"resource": map[string]any{"instanceDetails": map[string]string{"instanceId": "i-" + id}}})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"findings": findings})
				default:
					t.Errorf("unexpected path %q", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			client := guardduty.NewFromConfig(awssdk.Config{Region: "us-east-1", Credentials: awssdk.AnonymousCredentials{}, HTTPClient: srv.Client()}, func(o *guardduty.Options) {
				o.BaseEndpoint = awssdk.String(srv.URL)
			})
			_, complete, err := collectGuardDutyFindings(t.Context(), client, "us-east-1", time.Now())
			if tc.good {
				require.NoError(t, err)
				require.True(t, complete)
			} else {
				require.True(t, err != nil || !complete, "incomplete hydration cannot license provider closure")
			}
		})
	}
}
