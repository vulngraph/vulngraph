package chat

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// failingLive fails every live read with a fixed error.
type failingLive struct {
	fakeDeps
	err error
}

func (f failingLive) DescribeEC2Instance(context.Context, string, string, string) (map[string]any, error) {
	return nil, f.err
}

func (f failingLive) LookupCloudTrailEvents(context.Context, string, string, string, int, int) (map[string]any, error) {
	return nil, f.err
}

type safeLiveErr struct{}

func (safeLiveErr) Error() string        { return "detail with 10.0.0.5:8090" }
func (safeLiveErr) LiveSafeText() string { return "live aws: the worker did not answer the live read" }

// A live read's error text can carry the worker's in-cluster address; the
// model and the user see only the fixed text of a classified failure, or a
// fixed line for anything else.
func TestLiveTools_ErrorTextIsFixed(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"raw":        {errors.New(`Post "http://10.0.0.5:8090/internal/live/aws": dial tcp 10.0.0.5:8090: connection refused`), "the live read failed"},
		"classified": {safeLiveErr{}, "the worker did not answer the live read"},
	} {
		svc := NewService(nil, fakeDeps{}, fakeDeps{}, fakeDeps{}).WithLiveCaller(failingLive{err: tc.err}).
			WithConnectors(fakeDeps{}).WithAudit(&auditSink{})
		for tool, input := range map[string]string{
			"live_aws_describe": describeInput, "get_cloudtrail_events": `{"connector_id":"c1","resource_id":"i-1"}`,
		} {
			out, isErr := svc.callTool(userCtx("admin"), tool, input)
			require.True(t, isErr, name)
			require.Contains(t, out, tc.want, name)
			require.NotContains(t, out, "10.0.0.5", "%s %s", name, tool)
		}
	}
}
