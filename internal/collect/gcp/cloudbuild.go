package gcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	cloudbuild "google.golang.org/api/cloudbuild/v1"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

// buildTrigger is a provider-neutral view of a Cloud Build trigger's inline
// configuration. Values are scanned and dropped; only names and fingerprints
// leave this file.
type buildTrigger struct {
	ID, Name string
	// Env is every step environment variable and substitution.
	Env map[string]string
	// Text is the step arguments, entrypoints and inline scripts.
	Text string
}

type cloudBuildAPI interface {
	ListTriggers(ctx context.Context, projectID string) ([]buildTrigger, error)
}

// collectCloudBuild maps build triggers to assets. plaintext_secret_env names
// the variables that hold a credential in clear and config_secrets lists the
// credentials found in step arguments; a trigger whose build lives in a file
// of the repository (no inline steps) reads as clean here, because nothing in
// the API response could hold one.
func collectCloudBuild(ctx context.Context, client cloudBuildAPI, projectID string, now time.Time) ([]asset.Asset, error) {
	triggers, err := client.ListTriggers(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("collectCloudBuild: %w", err)
	}
	var assets []asset.Asset
	for _, t := range triggers {
		if t.ID == "" {
			continue
		}
		var pairs []string
		for _, h := range contentscan.ScanText("build-step", []byte(t.Text)) {
			pairs = append(pairs, h.Rule+":"+h.Fingerprint)
		}
		assets = append(assets, asset.Asset{
			ID:        projectID + "/cloudbuild/" + t.ID,
			Name:      t.Name,
			Type:      "cloudbuild_trigger",
			Provider:  asset.ProviderGCP,
			AccountID: projectID,
			Metadata: map[string]string{
				"plaintext_secret_env": strings.Join(plaintextSecretVars(t.Env), ","),
				"config_secrets":       strings.Join(pairs, ","),
			},
			DiscoveredAt: now,
			LastSeen:     now,
		})
	}
	return assets, nil
}

func newCloudBuildClient(ctx context.Context) (cloudBuildAPI, error) {
	svc, err := cloudbuild.NewService(ctx, clientOptions(ctx)...)
	if err != nil {
		return nil, fmt.Errorf("newCloudBuildClient: %w", err)
	}
	return &realCloudBuild{svc: svc}, nil
}

type realCloudBuild struct{ svc *cloudbuild.Service }

func (r *realCloudBuild) ListTriggers(ctx context.Context, projectID string) ([]buildTrigger, error) {
	var out []buildTrigger
	err := r.svc.Projects.Triggers.List(projectID).Pages(ctx, func(page *cloudbuild.ListBuildTriggersResponse) error {
		for _, t := range page.Triggers {
			if t == nil {
				continue
			}
			out = append(out, triggerView(t))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ListTriggers: %w", err)
	}
	return out, nil
}

func triggerView(t *cloudbuild.BuildTrigger) buildTrigger {
	v := buildTrigger{ID: t.Id, Name: t.Name, Env: map[string]string{}}
	for k, val := range t.Substitutions {
		v.Env[k] = val
	}
	if t.Build == nil {
		return v
	}
	var text []string
	for k, val := range t.Build.Substitutions {
		v.Env[k] = val
	}
	for _, s := range t.Build.Steps {
		if s == nil {
			continue
		}
		for _, e := range s.Env {
			if k, val, ok := strings.Cut(e, "="); ok {
				v.Env[k] = val
			}
		}
		text = append(text, s.Entrypoint, strings.Join(s.Args, "\n"), s.Script)
	}
	v.Text = strings.Join(text, "\n")
	return v
}
