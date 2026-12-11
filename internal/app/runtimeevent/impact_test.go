package runtimeevent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeImpact struct{ calls int }

func (f *fakeImpact) RuntimeImpact(_ context.Context, a asset.Asset, rules []RuleSummary) Impact {
	f.calls++
	return Impact{ImagesKnown: true, Images: []ImageImpact{{ImageID: "image/sha256:x", Open: len(rules), FindingsKnown: true}}}
}

// A page with rules carries the joined impact; an empty page reads nothing.
func TestReader_WithImpact(t *testing.T) {
	deployment := asset.Asset{ID: "prod/deployment/shop/web", Type: "k8s_deployment", Region: "prod"}
	imp := &fakeImpact{}
	r, _ := readerAt(&fakeSummaries{sums: []RuleSummary{{Source: SourceFalco, Rule: "r"}}}, fakeGetter{})
	page, err := r.WithImpact(imp).ForAsset(context.Background(), deployment)
	require.NoError(t, err)
	require.NotNil(t, page.Impact)
	require.Equal(t, 1, page.Impact.Images[0].Open)

	r, _ = readerAt(&fakeSummaries{}, fakeGetter{})
	page, err = r.WithImpact(imp).ForAsset(context.Background(), deployment)
	require.NoError(t, err)
	require.Nil(t, page.Impact)
	require.Equal(t, 1, imp.calls)
}

func TestImpactView_JSON(t *testing.T) {
	var none *Impact
	require.Nil(t, none.View())
	b, err := json.Marshal((&Impact{ImagesKnown: false}).View())
	require.NoError(t, err)
	require.JSONEq(t, `{"images_known":false,"images":[],"unresolved_containers":0,"omitted_images":0,"exposure_known":false}`, string(b),
		"unknown exposure has no internet_exposure key, never none")
}
