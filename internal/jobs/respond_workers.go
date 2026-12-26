package jobs

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/riverqueue/river"
)

// ErrInvalidRespondWorkers is returned for a GRAPH_RESPOND_WORKERS value that
// is not an integer from MinRespondWorkers to MaxRespondWorkers.
var ErrInvalidRespondWorkers = errors.New("jobs: invalid GRAPH_RESPOND_WORKERS")

const (
	MinRespondWorkers = 1
	MaxRespondWorkers = 16
)

// ParseRespondWorkers resolves GRAPH_RESPOND_WORKERS. Unset or blank is
// defaultRespondWorkers; anything else must be an integer in range, never
// clamped.
func ParseRespondWorkers(setting string) (int, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return defaultRespondWorkers, nil
	}
	n, err := strconv.Atoi(setting)
	if err != nil || n < MinRespondWorkers || n > MaxRespondWorkers {
		return 0, fmt.Errorf("%w: %q is not an integer from %d to %d", ErrInvalidRespondWorkers, setting,
			MinRespondWorkers, MaxRespondWorkers)
	}
	return n, nil
}

// applyRespondWorkers sets the respond queue's MaxWorkers when this client
// consumes that queue. Zero keeps the default.
func applyRespondWorkers(queues map[string]river.QueueConfig, workers int) error {
	if workers == 0 {
		return nil
	}
	if workers < MinRespondWorkers || workers > MaxRespondWorkers {
		return fmt.Errorf("%w: %d is not an integer from %d to %d", ErrInvalidRespondWorkers, workers,
			MinRespondWorkers, MaxRespondWorkers)
	}
	if config, ok := queues[queueRespond]; ok {
		config.MaxWorkers = workers
		queues[queueRespond] = config
	}
	return nil
}
