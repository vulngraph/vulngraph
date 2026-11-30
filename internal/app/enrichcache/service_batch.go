package enrichcache

import (
	"context"
	"fmt"
)

type batchRepo interface {
	GetBatch(context.Context, []string) (map[string]Entry, error)
	UpsertBatch(context.Context, []Entry) error
	CompleteBatch(context.Context, string, []Entry) error
	BeginBatch(context.Context, string, []ExpectedEntry) error
}

func (s *Service) GetBatch(ctx context.Context, ids []string) (map[string]Entry, error) {
	r, ok := s.repo.(batchRepo)
	if !ok {
		return nil, fmt.Errorf("GetBatch: batch cache unavailable")
	}
	return r.GetBatch(ctx, ids)
}

func (s *Service) PutBatch(ctx context.Context, entries []Entry) error {
	r, ok := s.repo.(batchRepo)
	if !ok {
		return fmt.Errorf("PutBatch: batch cache unavailable")
	}
	return r.UpsertBatch(ctx, entries)
}

func (s *Service) CompleteBatch(ctx context.Context, token string, entries []Entry) error {
	r, ok := s.repo.(batchRepo)
	if !ok {
		return fmt.Errorf("CompleteBatch: batch cache unavailable")
	}
	return r.CompleteBatch(ctx, token, entries)
}

func (s *Service) BeginBatch(ctx context.Context, token string, expected []ExpectedEntry) error {
	r, ok := s.repo.(batchRepo)
	if !ok {
		return fmt.Errorf("BeginBatch: batch cache unavailable")
	}
	return r.BeginBatch(ctx, token, expected)
}
