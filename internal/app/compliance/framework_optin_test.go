package compliance

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/checks"
)

func TestParseFrameworkOptIn(t *testing.T) {
	tests := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{"", nil, false},
		{"hipaa", []string{FrameworkHIPAA}, false},
		{"pci", []string{FrameworkPCIDSS}, false},
		{" HIPAA , pci ", []string{FrameworkHIPAA, FrameworkPCIDSS}, false},
		{"pci,pci", []string{FrameworkPCIDSS}, false},
		{",,", nil, false},
		{"pci-dss", nil, true},
		{"soc2", nil, true},
		{"hipaa,iso", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseFrameworkOptIn(tt.in)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrUnknownFramework)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestCompute_OptInFrameworksAreOffByDefault: PCI-DSS and HIPAA apply only
// where the estate holds cardholder data or PHI, so neither a control's tags
// nor the framework rollup names them unless COMPLIANCE_FRAMEWORKS does.
func TestCompute_OptInFrameworksAreOffByDefault(t *testing.T) {
	names := func(cov Coverage) (rollup []string, tags map[string]bool) {
		tags = map[string]bool{}
		for _, fw := range cov.Frameworks {
			rollup = append(rollup, fw.Framework)
		}
		for _, st := range cov.Controls {
			for _, fw := range st.Control.Frameworks {
				tags[fw] = true
			}
		}
		return rollup, tags
	}
	svc := NewService(fakeFindings{}, &fakeInventory{}, checks.Default(), freshAWS())
	cov, err := svc.Compute(context.Background())
	require.NoError(t, err)
	rollup, tags := names(cov)
	require.Equal(t, []string{FrameworkCIS, FrameworkSOC2}, rollup)
	require.Equal(t, map[string]bool{FrameworkCIS: true, FrameworkSOC2: true}, tags)

	cov, err = svc.WithFrameworkOptIn([]string{FrameworkHIPAA}).Compute(context.Background())
	require.NoError(t, err)
	rollup, tags = names(cov)
	require.Equal(t, []string{FrameworkCIS, FrameworkSOC2, FrameworkHIPAA}, rollup)
	require.True(t, tags[FrameworkHIPAA])
	require.False(t, tags[FrameworkPCIDSS], "only the framework named is reported")
}
