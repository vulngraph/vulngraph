package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// github_repo metadata keys describing repository security settings. Each is
// written only for a setting that was read; a null field, a forbidden or failed
// request and a cut-short list leave the key out, which a check reads as
// unknown, never as disabled.
const (
	metaSecretScanning         = "secret_scanning"
	metaSecretScanningPush     = "secret_scanning_push_protection"
	metaDependabotAlerts       = "dependabot_alerts"
	metaHasSecurityPolicy      = "has_security_policy"
	metaDeployKeysWrite        = "deploy_keys_write"
	metaAllowForking           = "allow_forking"
	settingEnabled             = "enabled"
	settingDisabled            = "disabled"
	repoSecuritySettingsConfig = "repo_security_settings"

	// deployKeysPerRepo is how many deploy keys one query reads per repo. A repo
	// with more has a cut-short list and no count: the key that matters may be on
	// the next page. GitHub counts the connection's requested node limit, not
	// what comes back: a 100-repo batch asks for 100*deployKeysPerRepo = 1,000
	// nodes, about 1 point of the 5,000 point/hour budget (a static estimate).
	deployKeysPerRepo = 10

	// securitySettingsConcurrency bounds the per-repo GET /repos/{owner}/{repo}
	// requests, as ghasConcurrency does.
	securitySettingsConcurrency = 8
)

// metaCodeSecurity is whether GitHub Code Security (code scanning on a private
// or internal repository) is on: security_and_analysis.code_security, or
// advanced_security where GitHub reports only the older umbrella.
const metaCodeSecurity = "code_security"

// repoSettingsOff reports whether the connector turns the one-request-per-repo
// security_and_analysis read off. Only "off", in any case and with surrounding
// space ignored, does.
func repoSettingsOff(cfg map[string]string) bool {
	return strings.EqualFold(strings.TrimSpace(cfg[repoSecuritySettingsConfig]), "off")
}

// collectRepoSettings reads each non-archived repo's security settings and
// returns the metadata for the ones that were observed. The caller must not
// call it without Administration: read, which every read here needs. withREST
// adds the one-request-per-repo security_and_analysis read.
func (c *Collector) collectRepoSettings(ctx context.Context, baseURL, token string, repos []repo, withREST bool) map[string]map[string]string {
	targets := make([]repo, 0, len(repos))
	for _, r := range repos {
		if r.Archived || !strings.Contains(r.FullName, "/") {
			continue
		}
		targets = append(targets, r)
	}
	out := map[string]map[string]string{}
	unread := 0
	for start := 0; start < len(targets); start += bpBatchSize {
		batch := targets[start:min(start+bpBatchSize, len(targets))]
		got, err := c.repoSettingsBatch(ctx, baseURL, token, batch)
		if err != nil {
			unread += len(batch)
			log.FromContext(ctx).Debug().Err(err).Int("repos", len(batch)).Msg("repo-settings: batch unread; keys omitted")
			continue
		}
		for name, meta := range got {
			out[name] = meta
		}
	}
	if unread > 0 {
		log.FromContext(ctx).Warn().Int("unread", unread).Int("targets", len(targets)).
			Msg("repo-settings: some repos unread; their settings are unknown")
	}
	if withREST {
		analysis, stats := c.collectSecurityAnalysis(ctx, baseURL, token, targets)
		if stats.Unread > 0 || stats.NoBlock > 0 {
			log.FromContext(ctx).Warn().Int("unread", stats.Unread).Int("no_security_and_analysis", stats.NoBlock).Int("targets", len(targets)).
				Msg("repo-settings: secret scanning and push protection unknown on some repos (request failed, or GitHub returned no security_and_analysis, which it does only to a caller that can administer the repo); set repo_security_settings to off in the connector configuration to skip this per-repo read")
		}
		for name, meta := range analysis {
			if out[name] == nil {
				out[name] = map[string]string{}
			}
			for k, v := range meta {
				out[name][k] = v
			}
		}
	}
	return out
}

type settingsResponse struct {
	Data   map[string]*settingsRepo `json:"data"`
	Errors []struct {
		Path []any `json:"path"`
	} `json:"errors"`
}

type settingsRepo struct {
	HasVulnerabilityAlertsEnabled *bool `json:"hasVulnerabilityAlertsEnabled"`
	IsSecurityPolicyEnabled       *bool `json:"isSecurityPolicyEnabled"`
	DeployKeys                    *struct {
		TotalCount *int `json:"totalCount"`
		PageInfo   struct {
			HasNextPage bool `json:"hasNextPage"`
		} `json:"pageInfo"`
		Nodes []*struct {
			ReadOnly *bool `json:"readOnly"`
		} `json:"nodes"`
	} `json:"deployKeys"`
}

func (c *Collector) repoSettingsBatch(ctx context.Context, baseURL, token string, batch []repo) (map[string]map[string]string, error) {
	var q strings.Builder
	q.WriteString("query {")
	for i, r := range batch {
		owner, name, _ := strings.Cut(r.FullName, "/")
		fmt.Fprintf(&q, " r%d: repository(owner:%q, name:%q){ hasVulnerabilityAlertsEnabled isSecurityPolicyEnabled deployKeys(first:%d){ totalCount pageInfo{ hasNextPage } nodes{ readOnly } } }",
			i, owner, name, deployKeysPerRepo)
	}
	q.WriteString(" }")
	body, err := json.Marshal(map[string]string{"query": q.String()})
	if err != nil {
		return nil, fmt.Errorf("repoSettingsBatch: encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, graphQLURL(baseURL), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("repoSettingsBatch: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	var out settingsResponse
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, fmt.Errorf("repoSettingsBatch: %w", err)
	}
	// failedFields[alias] names the fields GitHub refused; "" refuses the repo.
	failedFields := map[string]map[string]bool{}
	for _, e := range out.Errors {
		if len(e.Path) == 0 {
			return nil, fmt.Errorf("repoSettingsBatch: query rejected")
		}
		alias, _ := e.Path[0].(string)
		field := ""
		if len(e.Path) > 1 {
			field, _ = e.Path[1].(string)
		}
		if failedFields[alias] == nil {
			failedFields[alias] = map[string]bool{}
		}
		failedFields[alias][field] = true
	}
	if out.Data == nil {
		return nil, fmt.Errorf("repoSettingsBatch: query returned no data")
	}
	got := make(map[string]map[string]string, len(batch))
	for i, r := range batch {
		alias := fmt.Sprintf("r%d", i)
		d := out.Data[alias]
		failed := failedFields[alias]
		if d == nil || failed[""] {
			continue
		}
		m := map[string]string{}
		if d.HasVulnerabilityAlertsEnabled != nil && !failed["hasVulnerabilityAlertsEnabled"] {
			m[metaDependabotAlerts] = enabledWord(*d.HasVulnerabilityAlertsEnabled)
		}
		if d.IsSecurityPolicyEnabled != nil && !failed["isSecurityPolicyEnabled"] {
			m[metaHasSecurityPolicy] = strconv.FormatBool(*d.IsSecurityPolicyEnabled)
		}
		if n, ok := writeDeployKeys(d, failed["deployKeys"]); ok {
			m[metaDeployKeysWrite] = strconv.Itoa(n)
		}
		got[r.FullName] = m
	}
	return got, nil
}

// writeDeployKeys counts the deploy keys that can push. It reports false, and
// the caller writes nothing, for a connection that was refused, cut short or
// holds a key whose access was not returned: a count of what was read is not a
// count of what exists. totalCount must equal the nodes read.
func writeDeployKeys(d *settingsRepo, refused bool) (int, bool) {
	k := d.DeployKeys
	// A real empty list decodes to a non-nil slice; null or absent nodes, or a
	// total the nodes do not add up to, is a list that was not read.
	if refused || k == nil || k.PageInfo.HasNextPage || k.Nodes == nil || k.TotalCount == nil || *k.TotalCount != len(k.Nodes) {
		return 0, false
	}
	n := 0
	for _, node := range k.Nodes {
		if node == nil || node.ReadOnly == nil {
			return 0, false
		}
		if !*node.ReadOnly {
			n++
		}
	}
	return n, true
}

func enabledWord(on bool) string {
	if on {
		return settingEnabled
	}
	return settingDisabled
}

type securityStatus struct {
	Status string `json:"status"`
}

type securityAnalysisResponse struct {
	SecurityAndAnalysis *struct {
		SecretScanning               *securityStatus `json:"secret_scanning"`
		SecretScanningPushProtection *securityStatus `json:"secret_scanning_push_protection"`
		CodeSecurity                 *securityStatus `json:"code_security"`
		AdvancedSecurity             *securityStatus `json:"advanced_security"`
	} `json:"security_and_analysis"`
}

// securityReadStats counts the repos whose security_and_analysis was not
// settled: Unread failed to be read, NoBlock answered without the object.
type securityReadStats struct{ Unread, NoBlock int }

// collectSecurityAnalysis reads secret scanning and push protection from
// GET /repos/{owner}/{repo}: one request per repo, which GitHub answers with
// security_and_analysis only to a caller with admin access. A repo whose answer
// has no such object, or a status that is not enabled or disabled, is unobserved.
func (c *Collector) collectSecurityAnalysis(ctx context.Context, baseURL, token string, targets []repo) (map[string]map[string]string, securityReadStats) {
	var (
		stats securityReadStats
		mu    sync.Mutex
		wg    sync.WaitGroup
		sem   = make(chan struct{}, securitySettingsConcurrency)
		out   = map[string]map[string]string{}
	)
	for _, r := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					log.FromContext(ctx).Error().Interface("panic", rec).Str("repo", r.FullName).Msg("repo-settings: security_and_analysis read panicked; skipped")
					mu.Lock()
					stats.Unread++
					mu.Unlock()
				}
			}()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			m, outcome := c.repoSecurityAnalysis(ctx, baseURL, token, r)
			mu.Lock()
			defer mu.Unlock()
			switch outcome {
			case securityUnread:
				stats.Unread++
			case securityNoBlock:
				stats.NoBlock++
			}
			if len(m) > 0 {
				out[r.FullName] = m
			}
		}()
	}
	wg.Wait()
	return out, stats
}

type securityOutcome int

const (
	securityRead securityOutcome = iota
	securityUnread
	securityNoBlock
)

func (c *Collector) repoSecurityAnalysis(ctx context.Context, baseURL, token string, r repo) (map[string]string, securityOutcome) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/repos/"+r.FullName, nil)
	if err != nil {
		return nil, securityUnread
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	var body securityAnalysisResponse
	if err := c.doJSONLimit(req, http.StatusOK, &body, 4<<20); err != nil {
		log.FromContext(ctx).Debug().Err(err).Str("repo", r.FullName).Msg("repo-settings: security_and_analysis unread; keys omitted")
		return nil, securityUnread
	}
	sa := body.SecurityAndAnalysis
	if sa == nil {
		return nil, securityNoBlock
	}
	m := map[string]string{}
	if v, ok := observedStatus(sa.SecretScanning); ok {
		m[metaSecretScanning] = v
	}
	if v, ok := observedStatus(sa.SecretScanningPushProtection); ok {
		m[metaSecretScanningPush] = v
	}
	if v, ok := observedStatus(sa.CodeSecurity); ok {
		m[metaCodeSecurity] = v
	} else if v, ok := observedStatus(sa.AdvancedSecurity); ok {
		m[metaCodeSecurity] = v
	}
	return m, securityRead
}

func observedStatus(s *securityStatus) (string, bool) {
	if s == nil || (s.Status != settingEnabled && s.Status != settingDisabled) {
		return "", false
	}
	return s.Status, true
}
