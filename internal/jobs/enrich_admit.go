package jobs

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// Admit compact identifiers separately from the smaller hydrated scoring pages.
// A full shard rolls back the request, so retry only a smaller raw-key prefix.
// The caller commits its cursor together with pending work; failed admissions
// never advance that prefix. Byte limits include both identifiers and sources.
func admitEnrichmentKeys(ctx context.Context, count int, inputAt func(int) (enrichwork.Input, bool), commit func(int, []enrichwork.Input) error) error {
	for start := 0; start < count; {
		size := min(enrichwork.MaxRequestRows, count-start)
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			end := start + size
			inputs := make([]enrichwork.Input, 0, size)
			payload := 0
			for i := start; i < end; i++ {
				input, wanted := inputAt(i)
				if !wanted {
					continue
				}
				bytes := len(input.ID) + len(input.Source)
				if bytes > enrichwork.MaxRequestBytes {
					return fmt.Errorf("admitEnrichmentKeys: input identifier payload exceeds 1 MiB")
				}
				if payload > enrichwork.MaxRequestBytes-bytes {
					end = i
					break
				}
				payload += bytes
				inputs = append(inputs, input)
			}
			err := commit(end, inputs)
			if err == nil {
				start = end
				break
			}
			if errors.Is(err, enrichwork.ErrFull) && end-start > enrichwork.PageRows {
				size = max(enrichwork.PageRows, (end-start)/2)
				continue
			}
			return err
		}
	}
	return nil
}
