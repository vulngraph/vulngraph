package govern

import (
	"context"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// confidenceLookups bounds the confidence lookups in flight for one queue
// read: each is one Postgres round trip.
const confidenceLookups = 8

// cachedConfidence is one key's confidence and whether it was read.
type cachedConfidence struct {
	conf memory.Confidence
	ok   bool
}

// lookupConfidence reads the confidence of every key with a resource type,
// at most confidenceLookups at once. A failed or panicking lookup is cached
// as not read (ok false), never as a zero-value success; a key without a
// resource type is absent.
func (s *Service) lookupConfidence(ctx context.Context, keys map[confKey]int) map[confKey]cachedConfidence {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, confidenceLookups)
		out = make(map[confKey]cachedConfidence, len(keys))
	)
	for k := range keys {
		if k.resourceType == "" {
			// No finding in the cluster resolved to a resource type, so the
			// key describes nothing. The ledger holds no outcome under it and
			// would answer cold start, which is a claim about a real key:
			// skip the lookup and leave the confidence unknown.
			continue
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			cached := cachedConfidence{}
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(ctx).Error().Any("panic", p).Str("action_class", k.actionClass).
						Str("resource_type", k.resourceType).Msg("govern: confidence lookup panicked; confidence unknown")
					cached = cachedConfidence{}
				}
				mu.Lock()
				out[k] = cached
				mu.Unlock()
			}()
			conf, err := s.confidence.Confidence(ctx, k.actionClass, k.resourceType)
			cached = cachedConfidence{conf: conf, ok: err == nil}
		})
	}
	wg.Wait()
	return out
}
