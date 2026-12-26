package enrichwork

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

// One stranded job whose arguments name no finding used to fail the whole
// page, and paging restarts from the lowest id every sweep, so every job after
// it stayed stranded. It is poison: skipped by id, and the rest still batch.
func TestBatchStranded_SkipsPoisonJobs(t *testing.T) {
	decode := func(encoded []byte) (string, error) {
		var args struct {
			FindingID string `json:"finding_id"`
		}
		if err := json.Unmarshal(encoded, &args); err != nil {
			return "", err
		}
		return args.FindingID, nil
	}
	job := func(id int64, args string, priority int) *rivertype.JobRow {
		return &rivertype.JobRow{ID: id, EncodedArgs: []byte(args), Priority: priority}
	}
	for _, tc := range []struct {
		name       string
		jobs       []*rivertype.JobRow
		wantJobs   []int64
		wantPoison []int64
	}{
		{"all good", []*rivertype.JobRow{job(1, `{"finding_id":"a"}`, 1), job(2, `{"finding_id":"b"}`, 3)}, []int64{1, 2}, nil},
		{"undecodable first", []*rivertype.JobRow{job(1, `{not json`, 1), job(2, `{"finding_id":"b"}`, 1)}, []int64{2}, []int64{1}},
		{"empty id in the middle", []*rivertype.JobRow{job(1, `{"finding_id":"a"}`, 1), job(2, `{"finding_id":""}`, 1), job(3, `{"finding_id":"c"}`, 2)}, []int64{1, 3}, []int64{2}},
		{"missing id", []*rivertype.JobRow{job(4, `{}`, 1)}, nil, []int64{4}},
		{"every job poison", []*rivertype.JobRow{job(5, `x`, 1), job(6, `{"finding_id":""}`, 1)}, nil, []int64{5, 6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			batches, poison := batchStranded(tc.jobs, decode)
			var gotJobs []int64
			for key, ids := range batches {
				for _, id := range ids {
					var want *rivertype.JobRow
					for _, j := range tc.jobs {
						if j.ID == id {
							want = j
						}
					}
					require.NotNil(t, want)
					require.Equal(t, want.Priority, key.priority)
					found, err := decode(want.EncodedArgs)
					require.NoError(t, err)
					require.Equal(t, shardFor(found), key.shard)
				}
				gotJobs = append(gotJobs, ids...)
			}
			require.ElementsMatch(t, tc.wantJobs, gotJobs)
			var gotPoison []int64
			for _, p := range poison {
				require.Error(t, p.err)
				gotPoison = append(gotPoison, p.jobID)
			}
			require.Equal(t, tc.wantPoison, gotPoison)
		})
	}
	_, poison := batchStranded([]*rivertype.JobRow{job(7, `{"finding_id":""}`, 1)}, decode)
	require.True(t, errors.Is(poison[0].err, errEmptyFindingID))
}
