//go:build integration

package aws

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// FixtureEC2GuardDuty runs the ordinary regional collectors against a local AWS
// protocol fixture. Account discovery and other AWS surfaces are outside it.
type FixtureEC2GuardDuty struct {
	Server    *httptest.Server
	Transport http.RoundTripper
}

func (f FixtureEC2GuardDuty) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	account := cfg["account_id"]
	if !validFixtureAccount(account) {
		return collect.Result{}, fmt.Errorf("invalid fixture account")
	}
	const region = "us-east-1"
	// A scope owns its SDK transport. Independent collectors must not borrow
	// active connections from another account's HTTP pool.
	transport := f.Transport
	if transport == nil {
		local := f.Server.Client().Transport.(*http.Transport).Clone()
		defer local.CloseIdleConnections()
		transport = local
	}
	// No client-level timeout: the caller's context bounds every request.
	client := safenet.NewWithTransport(0, plainBody{transport})
	c := awssdk.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider("fixture", "fixture", ""),
		BaseEndpoint: awssdk.String(f.Server.URL + "/" + account), HTTPClient: client, RetryMaxAttempts: 1}
	now := time.Now().UTC()
	assets, edges, err := collectInstances(ctx, ec2.NewFromConfig(c), region, account, now, nil)
	if err != nil {
		return collect.Result{}, err
	}
	findings, complete, err := collectGuardDutyFindings(ctx, guardduty.NewFromConfig(c), region, now)
	return collect.Result{Assets: assets, Edges: edges, Findings: findings, Partial: !complete}, err
}

// plainBody hides the request body's WriteTo from net/http.
//
// The SDK closes a request body as soon as the response headers arrive, and
// after that its WriteTo returns io.EOF (smithy-go safeWriteToReadCloser).
// net/http may still be draining the body at that point, takes the io.EOF as
// a failed write and closes the connection, and a response larger than the
// read buffer then fails with "use of closed network connection". A server on
// loopback answers fast enough to hit this; it failed GetFindings in CI.
// Through Read the same io.EOF is an ordinary end of body.
type plainBody struct{ next http.RoundTripper }

func (p plainBody) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil && r.Body != http.NoBody {
		r = r.Clone(r.Context())
		r.Body = struct{ io.ReadCloser }{r.Body}
	}
	return p.next.RoundTrip(r)
}

func validFixtureAccount(id string) bool {
	if len(id) != 12 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
