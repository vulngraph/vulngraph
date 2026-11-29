package aws

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/firehose"
	"github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestResponseContractMalformedResourcePolicyCannotProveNotPublic(t *testing.T) {
	for _, doc := range []string{`{`, `null`, `{}`, `{"Statement":null}`, `{"Statement":"invalid"}`, `{"Statement":[null]}`, `{"Statement":[{}]}`} {
		t.Run(doc, func(t *testing.T) {
			access, _ := resourcePolicyMetadata(doc, "queue", []string{"sqs:receivemessage"})
			require.NotEqual(t, asset.PublicAccessNone, access, "undecodable policy cannot prove no public access")
			require.Empty(t, bucketPolicyFacts(doc, "bucket", "123"), "S3 policy checks must remain unknown")
			meta := openSearchDomainMetadata(types.DomainStatus{AccessPolicies: awssdk.String(doc)})
			require.NotContains(t, meta, "access_policy_public")
			require.Equal(t, publicAccessUnknown, meta["public_access"])
		})
	}
}

func TestResponseContractWAFContinuationCyclesFail(t *testing.T) {
	_, err := listWAFv2(t.Context(), func(*string) ([]wafv2Summary, *string, error) {
		return nil, awssdk.String("repeated"), nil
	})
	require.Error(t, err)
	_, err = pageClassic(func(*string) ([]classicItem, *string, error) {
		return nil, awssdk.String("repeated"), nil
	})
	require.Error(t, err)
}

func TestResponseContractWAFEmptyPageMustFollowContinuation(t *testing.T) {
	calls := 0
	got, err := listWAFv2(t.Context(), func(marker *string) ([]wafv2Summary, *string, error) {
		calls++
		if marker == nil {
			return []wafv2Summary{}, awssdk.String("next"), nil
		}
		return []wafv2Summary{{arn: "arn:acl/observed", id: "observed", name: "observed"}}, nil, nil
	})
	require.NoError(t, err)
	require.Len(t, got, 1, "a continuation token means this is not the final page")
	require.Equal(t, 2, calls)
}

func TestResponseContractFirehoseMissingCursorIsNotComplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"DeliveryStreamNames":[],"HasMoreDeliveryStreams":true}`))
	}))
	defer srv.Close()
	client := firehose.NewFromConfig(awssdk.Config{Region: "us-east-1", Credentials: awssdk.AnonymousCredentials{}, HTTPClient: srv.Client()}, func(o *firehose.Options) {
		o.BaseEndpoint = awssdk.String(srv.URL)
	})
	_, err := collectFirehoseStreams(t.Context(), client, "us-east-1", "123", time.Now())
	require.Error(t, err, "more results with no cursor is incomplete, not empty")
}
