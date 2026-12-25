package asset

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// A row its collecting connector's admin excluded the region of is marked as
// such; the same region under another connector, and other regions, are not.
func TestList_MarksRowsInAnExcludedRegion(t *testing.T) {
	lf := newListFake()
	lf.assets["gap"] = Asset{ID: "gap", Name: "gap", Type: "ec2_instance", Region: "ap-east-1", Metadata: map[string]string{metaProvConnectorID: "c1"}}
	lf.assets["other"] = Asset{ID: "other", Name: "other", Type: "ec2_instance", Region: "ap-east-1", Metadata: map[string]string{metaProvConnectorID: "c2"}}
	lf.assets["read"] = Asset{ID: "read", Name: "read", Type: "ec2_instance", Region: "eu-west-1", Metadata: map[string]string{metaProvConnectorID: "c1"}}
	svc := NewService(lf)
	excl := ExcludedRegionsFunc(func(context.Context) (map[string][]string, error) {
		return map[string][]string{"c1": {"ap-east-1"}}, nil
	})
	h := NewHandler(svc, nil).WithLister(NewLister(svc, lf, nil, nil, nil).WithExcludedRegions(excl))
	_, page, body := getList(t, h, "sort=last_seen")
	marked := map[string]bool{}
	for _, it := range page.Items {
		marked[it.ID] = it.ExcludedRegion
	}
	require.Equal(t, map[string]bool{"gap": true, "other": false, "read": false}, marked, body)
	require.Contains(t, body, `"excluded_region":true`)

	failing := ExcludedRegionsFunc(func(context.Context) (map[string][]string, error) { return nil, errors.New("pg down") })
	h = NewHandler(svc, nil).WithLister(NewLister(svc, lf, nil, nil, nil).WithExcludedRegions(failing))
	code, _, _ := getList(t, h, "sort=last_seen")
	require.Equal(t, 200, code, "an unreadable exclusion list marks nothing and fails no read")
}
