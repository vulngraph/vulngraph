// Command osv-corpus-record records the OSV corpus in internal/invariants/corpus
// from the public OSV.dev API. It is run by hand to refresh the recording and
// never in CI; tests replay only the checked-in files. It only reads: it sends
// /v1/querybatch and /v1/vulns/{id} requests naming the generic packages in
// plan.go, nothing else.
//
//	go run ./cmd/osv-corpus-record -out internal/invariants/corpus
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/invariants/corpus"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const (
	httpTimeout = 60 * time.Second
	maxPages    = 20
	fetchers    = 4
	maxDocBytes = 64 << 20
)

func main() {
	out := flag.String("out", "internal/invariants/corpus", "corpus directory to write")
	api := flag.String("api", "https://api.osv.dev", "OSV API base URL")
	flag.Parse()
	ctx := context.Background()
	if err := run(ctx, &recorder{client: safenet.New(httpTimeout), api: *api}, *out); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("osv-corpus-record failed")
		os.Exit(1)
	}
}

type recorder struct {
	client *http.Client
	api    string
}

func run(ctx context.Context, r *recorder, out string) error {
	recorded := time.Now().UTC().Format(time.DateOnly)
	var versioned, names []corpus.Query
	seenName := map[corpus.Key]bool{}
	for _, p := range plan {
		for _, v := range p.Versions {
			versioned = append(versioned, corpus.Query{Ecosystem: p.Wire, Name: p.Name, Version: v})
		}
		k := corpus.Key{Ecosystem: p.Wire, Name: p.Name}
		if !seenName[k] {
			seenName[k] = true
			names = append(names, corpus.Query{Ecosystem: p.Wire, Name: p.Name})
		}
	}
	if err := r.answer(ctx, versioned, maxPages); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	if err := r.answer(ctx, names, 1); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	var ids []string
	seen := map[string]bool{}
	for _, q := range versioned {
		for _, id := range q.IDs {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, ok := corpus.SourceFor(id); !ok {
			return fmt.Errorf("run: %s is from a source whose licence is not confirmed (corpus.Sources)", id)
		}
	}
	docs, err := r.hydrate(ctx, ids)
	if err != nil {
		return fmt.Errorf("run: %w", err)
	}
	var evidence []string
	for _, p := range plan {
		for _, id := range p.Evidence {
			if !seen[id] {
				evidence = append(evidence, id)
			}
		}
	}
	evidenceDocs, err := r.hydrate(ctx, evidence)
	if err != nil {
		return fmt.Errorf("run: %w", err)
	}
	if err := checkVersionsReal(docs, evidenceDocs); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	trimmed, manifest, err := trimAll(docs, ids, versioned, recorded)
	if err != nil {
		return fmt.Errorf("run: %w", err)
	}
	manifest.API = r.api
	manifest.Queries = len(versioned) + len(names)
	if err := write(out, append(versioned, names...), ids, trimmed, manifest); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	log.FromContext(ctx).Info().Int("queries", manifest.Queries).Int("records", len(ids)).Str("out", out).Msg("corpus recorded")
	return nil
}

type batchQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`
}

// answer fills each query's IDs, following page tokens up to pages pages.
// A versioned answer still holding a token at the cap is an error: the
// recording would read as complete when it is not.
func (r *recorder) answer(ctx context.Context, qs []corpus.Query, pages int) error {
	tokens := make([]string, len(qs))
	pending := make([]int, len(qs))
	for i := range qs {
		pending[i] = i
	}
	for page := 0; len(pending) > 0; page++ {
		if page == pages {
			for _, i := range pending {
				if qs[i].Version != "" {
					return fmt.Errorf("answer: %s %s %s has more than %d pages", qs[i].Ecosystem, qs[i].Name, qs[i].Version, pages)
				}
				qs[i].FirstPageOnly = true
			}
			break
		}
		batch := make([]batchQuery, len(pending))
		for j, i := range pending {
			batch[j].Package.Ecosystem, batch[j].Package.Name = qs[i].Ecosystem, qs[i].Name
			batch[j].Version, batch[j].PageToken = qs[i].Version, tokens[i]
		}
		var body struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := r.post(ctx, "/v1/querybatch", map[string]any{"queries": batch}, &body); err != nil {
			return fmt.Errorf("answer: %w", err)
		}
		if len(body.Results) != len(pending) {
			return fmt.Errorf("answer: %d results for %d queries", len(body.Results), len(pending))
		}
		var next []int
		for j, res := range body.Results {
			i := pending[j]
			for _, v := range res.Vulns {
				qs[i].IDs = append(qs[i].IDs, v.ID)
			}
			if res.NextPageToken != "" {
				tokens[i] = res.NextPageToken
				next = append(next, i)
			}
		}
		pending = next
	}
	for i := range qs {
		sort.Strings(qs[i].IDs)
		if qs[i].IDs == nil {
			qs[i].IDs = []string{}
		}
	}
	return nil
}

// hydrate reads every advisory document, fetchers at a time.
func (r *recorder) hydrate(ctx context.Context, ids []string) (map[string][]byte, error) {
	docs := make(map[string][]byte, len(ids))
	var mu sync.Mutex
	var errs []error
	work := make(chan string)
	var wg sync.WaitGroup
	for range fetchers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					log.FromContext(ctx).Error().Any("panic", rec).Msg("corpus fetch worker panicked")
					mu.Lock()
					errs = append(errs, errors.New("fetch worker panicked"))
					mu.Unlock()
				}
			}()
			for id := range work {
				doc, err := r.get(ctx, "/v1/vulns/"+url.PathEscape(id))
				mu.Lock()
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", id, err))
				} else {
					docs[id] = doc
				}
				mu.Unlock()
			}
		}()
	}
	for _, id := range ids {
		work <- id
	}
	close(work)
	wg.Wait()
	if len(errs) > 0 {
		return nil, fmt.Errorf("hydrate: %w", errors.Join(errs...))
	}
	return docs, nil
}

func (r *recorder) post(ctx context.Context, path string, payload, into any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.api+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	body, err := r.do(req)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, into)
}

func (r *recorder) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.api+path, nil)
	if err != nil {
		return nil, err
	}
	return r.do(req)
}

func (r *recorder) do(req *http.Request) ([]byte, error) {
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: status %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	return body, nil
}
