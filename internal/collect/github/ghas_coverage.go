package github

import (
	"sync"
)

// Alert-read coverage on a github_repo asset: whether this sweep read the
// repository's code-scanning and secret-scanning alerts. The repository's own
// security settings (secret_scanning: enabled) say what GitHub scans; these say
// whether Vulngraph could read what it found. A repository whose alerts were
// not read must never look clean, so unknown carries its reason.
const (
	metaCodeScanningAlerts         = "code_scanning_alerts"
	metaCodeScanningAlertsReason   = "code_scanning_alerts_reason"
	metaSecretScanningAlerts       = "secret_scanning_alerts"
	metaSecretScanningAlertsReason = "secret_scanning_alerts_reason"

	alertsRead       = "read"
	alertsUnknown    = "unknown"
	alertsNotEnabled = "not_enabled"
)

// alertRead is one repository's answer for one alert family.
type alertRead struct {
	state  string
	reason string
}

// readFromSkip is the coverage a repository's alert read left. A feature that
// is off or unlicensed is a finished answer; anything else leaves the alerts
// unknown.
func readFromSkip(skip ghasSkip, kind ghasKind) alertRead {
	switch skip {
	case skipNone:
		return alertRead{state: alertsRead}
	case skipNotEnabled:
		return alertRead{state: alertsNotEnabled, reason: kind.name + " is not enabled for this repository"}
	case skipUnlicensed:
		return alertRead{state: alertsNotEnabled, reason: "GitHub Advanced Security is not licensed for this repository"}
	case skipPermission:
		return alertRead{state: alertsUnknown, reason: "the GitHub App lacks " + kind.permission}
	case skipRateLimit:
		return alertRead{state: alertsUnknown, reason: "stopped by GitHub rate limits this sweep"}
	}
	return alertRead{state: alertsUnknown, reason: "the alert read failed this sweep"}
}

// archivedCodeScanning is the code-scanning coverage of an archived
// repository: its alerts are not read, since its code can no longer ship.
var archivedCodeScanning = alertRead{state: alertsUnknown, reason: "archived: code scanning alerts are not read for an archived repository"}

// notRead is the coverage of a repository no alert read reached.
var notRead = alertRead{state: alertsUnknown, reason: "not read this sweep"}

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

// metadata is a repository's coverage keys. A repository nothing recorded is
// unknown, never read.
func (c *alertCoverage) metadata(r repo) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for _, f := range []struct {
		got               map[string]alertRead
		stateKey, whyKey  string
		archivedCodeScans bool
	}{
		{c.code, metaCodeScanningAlerts, metaCodeScanningAlertsReason, r.Archived},
		{c.secr, metaSecretScanningAlerts, metaSecretScanningAlertsReason, false},
	} {
		read, ok := f.got[r.FullName]
		switch {
		case ok:
		case f.archivedCodeScans:
			read = archivedCodeScanning
		default:
			read = notRead
		}
		out[f.stateKey] = read.state
		if read.reason != "" {
			out[f.whyKey] = read.reason
		}
	}
	return out
}
