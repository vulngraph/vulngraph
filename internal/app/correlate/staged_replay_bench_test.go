package correlate

import (
	"context"
	"fmt"
	"testing"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Replays the actual private spool and decoder, excluding source construction.
// Allocation/CPU attribution complements real-database end-to-end costs.
func BenchmarkStagedReplay(b *testing.B) {
	s, err := newStagedFile(DefaultStagedViewLimits())
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	for i := range 10000 {
		a := asset.Asset{ID: fmt.Sprintf("compute-%09d", i), Type: "ec2_instance", AccountID: fmt.Sprint(i % 500),
			PublicIP: "203.0.113.1", Name: "compute-name", Metadata: map[string]string{"iam_role_arn": "arn:aws:iam::999999999999:role/shared"},
			Tags: map[string]string{"environment": "prod", "owner": "synthetic"}}
		if err := s.appendInput(s.input, a); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		count := 0
		err := s.Read(context.Background(), []string{"ec2_instance"}, nil, 2048, 2<<20, func(page []asset.Asset) error {
			count += len(page)
			return nil
		})
		if err != nil || count != 10000 {
			b.Fatalf("rows=%d err=%v", count, err)
		}
	}
}

// Replays principals as a rule that never reads identity policies does (frame
// heads only), and as one that evaluates them (whole rows).
func BenchmarkStagedPrincipalReplay(b *testing.B) {
	s, err := newStagedFile(DefaultStagedViewLimits())
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	for _, a := range iamEstate(1000, 300) {
		if a.Type == "iam_role" || a.Type == "iam_user" {
			if err := s.appendInput(s.input, a); err != nil {
				b.Fatal(err)
			}
		}
	}
	for _, project := range []bool{true, false} {
		b.Run(fmt.Sprintf("project=%t", project), func(b *testing.B) {
			b.ReportAllocs()
			before := s.stats.SpoolReadBytes
			for range b.N {
				err := s.ReadProjected(context.Background(), []string{"iam_role", "iam_user"}, nil, 2048, 2<<20, project, func([]asset.Asset) error { return nil })
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(s.stats.SpoolReadBytes-before)/float64(b.N), "spool-bytes/op")
		})
	}
}
