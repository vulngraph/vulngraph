package github

import (
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Alert-read coverage on a github_repo asset: whether the repository's
// code-scanning and secret-scanning alerts were read. The repository's own
// security settings (secret_scanning: enabled) say what GitHub scans; these say
// whether Vulngraph could read what it found. A repository whose alerts were
// not read must never look clean, so unknown carries its reason.
const (
	metaCodeScanningAlerts         = asset.MetaCodeScanningAlerts
	metaCodeScanningAlertsReason   = asset.MetaCodeScanningAlertsReason
	metaSecretScanningAlerts       = asset.MetaSecretScanningAlerts
	metaSecretScanningAlertsReason = asset.MetaSecretScanningAlertsReason

	alertsRead       = "read"
	alertsUnknown    = "unknown"
	alertsNotEnabled = "not_enabled"
)

// alertRead is one repository's answer for one alert family. transient marks
// an answer this sweep could not give for a reason that says nothing about the
// repository (a rate limit, a read that never reached it): the last answer the
// repository gave stands, so coverage changes only when the repository's
// standing does, not with each sweep's budget.
type alertRead struct {
	state     string
	reason    string
	transient bool
}

// readFromSkip is the coverage a repository's alert read left. Both paths, the
// org listing and the per-repo fallback, give the same answer for the same
// repository: a listing that answered is read, whether or not the feature is on
// for it (the org listing cannot tell, and a repository with it off has nothing
// to list), and the repository's own setting says when secret scanning is off
// (repoCoverage). Advanced Security unlicensed is not_enabled on either path;
// anything else leaves the alerts unknown.
func readFromSkip(skip ghasSkip, kind ghasKind) alertRead {
	switch skip {
	case skipNone, skipNotEnabled:
		return alertRead{state: alertsRead}
	case skipUnlicensed:
		return alertRead{state: alertsNotEnabled, reason: "GitHub Advanced Security is not licensed for this repository"}
	case skipPermission:
		return alertRead{state: alertsUnknown, reason: "the GitHub App lacks " + kind.permission}
	case skipRateLimit:
		return alertRead{state: alertsUnknown, reason: "stopped by GitHub rate limits", transient: true}
	}
	return alertRead{state: alertsUnknown, reason: "the alert read failed"}
}

// archivedCodeScanning is the code-scanning coverage of an archived
// repository: its alerts are not read, since its code can no longer ship.
var archivedCodeScanning = alertRead{state: alertsUnknown, reason: "archived: code scanning alerts are not read for an archived repository"}

// notRead is the coverage of a repository no alert read reached this sweep.
var notRead = alertRead{state: alertsUnknown, reason: "not read", transient: true}

// alertCoverage records each repository's alert-read coverage during a sweep.
// It is written from the per-repo fan-out, so it is guarded.
type alertCoverage struct {
	mu   sync.Mutex
	code map[string]alertRead
	secr map[string]alertRead
}

func newAlertCoverage() *alertCoverage {
	return &alertCoverage{code: map[string]alertRead{}, secr: map[string]alertRead{}}
}

func (c *alertCoverage) set(repo string, kind ghasKind, r alertRead) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if kind == kindCodeScanning {
		c.code[repo] = r
	} else {
		c.secr[repo] = r
	}
}

// setOrg records one org-level read for every repository it answers for.
// Archived repositories are not read for code scanning.
func (c *alertCoverage) setOrg(repos []repo, kind ghasKind, r alertRead) {
	for _, rp := range repos {
		if kind == kindCodeScanning && rp.Archived {
			c.set(rp.FullName, kind, archivedCodeScanning)
			continue
		}
		c.set(rp.FullName, kind, r)
	}
}

// metadata is a repository's coverage keys. settings is the repository's
// security settings as this sweep read them, and prior its stored metadata: a
// transient answer keeps the stored coverage, and a repository nothing
// recorded and nothing stored is unknown, never read.
func (c *alertCoverage) metadata(r repo, settings, prior map[string]string) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for _, f := range []struct {
		got              map[string]alertRead
		stateKey, whyKey string
		archived         bool
		off              bool
	}{
		{c.code, metaCodeScanningAlerts, metaCodeScanningAlertsReason, r.Archived, false},
		{c.secr, metaSecretScanningAlerts, metaSecretScanningAlertsReason, false, settings[metaSecretScanning] == settingDisabled},
	} {
		read, ok := f.got[r.FullName]
		switch {
		case ok:
		case f.archived:
			read = archivedCodeScanning
		default:
			read = notRead
		}
		if read.state == alertsRead && f.off {
			read = alertRead{state: alertsNotEnabled, reason: "secret scanning is disabled for this repository"}
		}
		if read.transient && prior[f.stateKey] != "" {
			out[f.stateKey] = prior[f.stateKey]
			if why := prior[f.whyKey]; why != "" {
				out[f.whyKey] = why
			}
			continue
		}
		out[f.stateKey] = read.state
		if read.reason != "" {
			out[f.whyKey] = read.reason
		}
	}
	return out
}
