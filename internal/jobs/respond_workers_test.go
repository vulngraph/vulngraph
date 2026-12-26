package jobs

import (
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRespondWorkers(t *testing.T) {
	tests := []struct {
		name    string
		setting string
		want    int
		wantErr bool
	}{
		{"unset", "", 1, false},
		{"blank", "  ", 1, false},
		{"minimum", "1", 1, false},
		{"valid", "4", 4, false},
		{"maximum", "16", 16, false},
		{"zero", "0", 0, true},
		{"above maximum", "17", 0, true},
		{"negative", "-2", 0, true},
		{"non-numeric", "many", 0, true},
		{"fractional", "2.5", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseRespondWorkers(tt.setting)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrInvalidRespondWorkers)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestApplyRespondWorkers(t *testing.T) {
	queues := consumedQueues(nil)
	require.Equal(t, defaultRespondWorkers, queues[queueRespond].MaxWorkers)

	require.NoError(t, applyRespondWorkers(queues, 6))
	assert.Equal(t, 6, queues[queueRespond].MaxWorkers)
	assert.Equal(t, syncWorkers, queues[queueSync].MaxWorkers, "other lanes keep their counts")

	require.NoError(t, applyRespondWorkers(queues, 0))
	assert.Equal(t, 6, queues[queueRespond].MaxWorkers, "zero leaves the queue alone")

	require.ErrorIs(t, applyRespondWorkers(queues, 17), ErrInvalidRespondWorkers)
	require.ErrorIs(t, applyRespondWorkers(queues, -1), ErrInvalidRespondWorkers)

	noRespond := map[string]river.QueueConfig{queueSync: {MaxWorkers: 1}}
	require.NoError(t, applyRespondWorkers(noRespond, 4))
	assert.NotContains(t, noRespond, queueRespond, "a client without the respond lane gains none")
}
