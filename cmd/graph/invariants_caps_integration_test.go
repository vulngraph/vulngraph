//go:build integration

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/invariants"
	"github.com/vulngraph/vulngraph/internal/invariants/estate"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

func (h *harness) capByID(t *testing.T, id string) invariants.Cap {
	t.Helper()
	for _, c := range h.cat.Caps.Caps {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("caps.yaml has no cap %s", id)
	return invariants.Cap{}
}

// capSurfaces checks every surface of a cap for one subject. over: the flag
// is set and a count over the cap reads as a floor, a number not a gap.
// Not over: every flag is clear.
func (h *harness) capSurfaces(ctx context.Context, check string, c invariants.Cap, target string, over bool, extra map[string]any) {
	for _, s := range c.Surfaces {
		call := s.Call
		call.Call = strings.ReplaceAll(call.Call, "{id}", url.PathEscape(target))
		args := map[string]any{}
		for k, v := range call.Args {
			args[k] = strings.ReplaceAll(fmt.Sprint(v), "{id}", target)
			if n, ok := v.(int); ok {
				args[k] = n
			}
		}
		for k, v := range extra {
			args[k] = v
		}
		call.Args = args
		id := check + ":" + c.ID
		h.guarded(ctx, id, func() string {
			doc, err := h.read(ctx, h.callers[invariants.CallerSession], call)
			if err != nil {
				return call.Call + ": " + err.Error()
			}
			doc = at(doc, call.Path)
			var details []string
			flag, ok := at(doc, s.Flag).(bool)
			if s.Over != "" {
				v := at(doc, s.Flag)
				flag, ok = v != nil && fmt.Sprint(v) == s.Over, v != nil
			}
			if s.Listed != "" {
				list, isList := at(doc, s.Listed).([]any)
				n, isNum := at(doc, s.Count).(float64)
				flag, ok = isList && isNum && float64(len(list)) < n, isList && isNum
			}
			switch {
			case !ok:
				details = append(details, fmt.Sprintf("%s: %s is not a bool (%v)", call.Call, s.Flag, at(doc, s.Flag)))
			case flag != over:
				details = append(details, fmt.Sprintf("%s: %s = %v at %s the cap", call.Call, s.Flag, flag, map[bool]string{true: "over", false: "exactly"}[over]))
			}
			if s.Reason != "" && over {
				if r := strings.ToLower(fmt.Sprint(at(doc, s.Reason))); strings.Contains(r, "could not be read") || strings.Contains(r, "unreadable") {
					details = append(details, fmt.Sprintf("%s: over the cap %s reads as a failed read: %q", call.Call, s.Reason, r))
				}
			}
			if s.LowerBound != "" {
				if lb, _ := at(doc, s.LowerBound).(bool); lb != over {
					details = append(details, fmt.Sprintf("%s: %s = %v", call.Call, s.LowerBound, at(doc, s.LowerBound)))
				}
			}
			if s.Count != "" {
				if _, isNum := at(doc, s.Count).(float64); !isNum {
					details = append(details, fmt.Sprintf("%s: %s = %v reads as not read, not as a count", call.Call, s.Count, at(doc, s.Count)))
				}
			}
			return strings.Join(details, "; ")
		})
	}
}

// checkDecisionCaps fills the pending decisions to exactly the scan cap (C2),
// then one past it (C1). The oldest decision, seeded first, is on the
// critical finding, and must survive the cut.
func (h *harness) checkDecisionCaps(t *testing.T, ctx context.Context) {
	t.Helper()
	c := h.capByID(t, "pending_scan_limit")
	var queue struct {
		DecisionsTotal int `json:"decisions_total"`
	}
	h.getJSON(t, ctx, h.callers[invariants.CallerSession], "/api/queue?limit=1", &queue)
	seed := c.Value - queue.DecisionsTotal
	require.Positivef(t, seed, "the estate already holds %d pending decisions, at or past the cap", queue.DecisionsTotal)
	require.Less(t, seed, estate.DecisionFindings)
	base := time.Now().Add(-48 * time.Hour)
	require.NoError(t, estate.SeedDecisions(ctx, h.reasons, 0, seed, base))
	h.capSurfaces(ctx, "C2", c, "", false, nil)
	require.NoError(t, estate.SeedDecisions(ctx, h.reasons, seed, seed+1, base))
	h.capSurfaces(ctx, "C1", c, "", true, nil)
	h.guarded(ctx, "O:oldest_must_fix_kept", func() string {
		doc, err := h.read(ctx, h.callers[invariants.CallerSession], invariants.Call{Call: "GET /api/queue?limit=200"})
		if err != nil {
			return err.Error()
		}
		if !slices.Contains(stringsAt(doc, "finding_id", "finding_ids"), estate.DecisionFindingID(0)) {
			return "the oldest pending decision, on the critical finding, is not in the queue past the scan cap"
		}
		return ""
	})
}

func (h *harness) checkRepoCaps(t *testing.T, ctx context.Context) {
	t.Helper()
	c := h.capByID(t, "repo_packages_checked")
	h.capSurfaces(ctx, "C2", c, estate.Repo2000, false, nil)
	h.capSurfaces(ctx, "C1", c, estate.Repo2001, true, nil)
}

// checkBlastCap reads the hub's walk size, then asks for exactly that many
// (C2) and one fewer (C1).
func (h *harness) checkBlastCap(t *testing.T, ctx context.Context) {
	t.Helper()
	c := h.capByID(t, "max_blast_radius")
	doc, err := h.mcp(ctx, h.callers[invariants.CallerKey], "investigate_resource", map[string]any{"identifier": estate.BlastHub, "max_blast_radius": 1000})
	if err != nil {
		h.report.Fail("C2:"+c.ID, "investigate_resource: "+err.Error())
		h.report.Fail("C1:"+c.ID, "investigate_resource: "+err.Error())
		return
	}
	n, ok := at(doc, c.Surfaces[0].Count).(float64)
	if !ok || n < 2 {
		h.report.Fail("C2:"+c.ID, fmt.Sprintf("the hub's %s is %v; the estate shares its group with %d instances", c.Surfaces[0].Count, at(doc, c.Surfaces[0].Count), estate.BlastMembers))
		return
	}
	h.capSurfaces(ctx, "C2", c, estate.BlastHub, false, map[string]any{"max_blast_radius": int(n)})
	h.capSurfaces(ctx, "C1", c, estate.BlastHub, true, map[string]any{"max_blast_radius": int(n) - 1})
}

// checkKernelComplete pages the kernel host's open findings: every synthetic
// advisory must be there, and the clean twin must carry none of them.
func (h *harness) checkKernelComplete(t *testing.T, ctx context.Context) {
	t.Helper()
	c := h.capByID(t, "kernel_advisory_pages")
	count := func(resource string) (int, error) {
		n, cursor := 0, ""
		for {
			path := "/api/findings?limit=200&resource_id=" + url.QueryEscape(resource)
			if cursor != "" {
				path += "&cursor=" + url.QueryEscape(cursor)
			}
			code, doc, err := h.get(ctx, h.callers[invariants.CallerSession], path)
			if err != nil || code != http.StatusOK {
				return n, fmt.Errorf("GET %s: %d %v", path, code, err)
			}
			n += len(invariants.Resolve(doc, "items[*]"))
			next, _ := at(doc, "next_cursor").(string)
			if next == "" {
				return n, nil
			}
			cursor = next
		}
	}
	h.guarded(ctx, "C1:"+c.ID, func() string {
		got, err := count(estate.KernelHost)
		if err != nil {
			return err.Error()
		}
		if got < estate.KernelAdvisories {
			return fmt.Sprintf("the kernel host carries %d open findings for %d advisories", got, estate.KernelAdvisories)
		}
		twin, err := count(estate.KernelTwin)
		if err != nil {
			return err.Error()
		}
		if twin >= estate.KernelAdvisories {
			return fmt.Sprintf("the fixed-kernel twin carries %d findings", twin)
		}
		return ""
	})
}

// checkOracles checks the estate's named facts.
func (h *harness) checkOracles(t *testing.T, ctx context.Context, sweep int) {
	t.Helper()
	s := h.callers[invariants.CallerSession]
	h.guarded(ctx, "O:kubernetes_uncovered", func() string {
		doc, err := h.read(ctx, s, invariants.Call{Call: "GET /api/assets/kubernetes-coverage"})
		if err != nil {
			return err.Error()
		}
		ids := stringsAt(doc, "id", "cluster_id", "asset_id")
		var missing []string
		for _, c := range []string{estate.EKSClusterA, estate.EKSClusterB} {
			if !slices.Contains(ids, c) {
				missing = append(missing, c)
			}
		}
		if len(missing) > 0 {
			return "EKS clusters with no Kubernetes connector are not listed uncovered: " + strings.Join(missing, ", ")
		}
		return ""
	})
	for _, f := range []struct{ id, asset string }{{"no_internet_edge_self_sg", estate.PublicRDS}, {"no_internet_edge_open_sg", estate.OpenSG}} {
		h.guarded(ctx, "O:"+f.id, func() string {
			doc, err := h.read(ctx, s, invariants.Call{Call: "GET /api/assets/" + url.PathEscape(f.asset)})
			if err != nil {
				return err.Error()
			}
			if reach, ok := at(doc, "internet_reach").(map[string]any); ok && reach["hops"] != nil {
				return fmt.Sprintf("%s reads internet-reachable (%v): its only group admits itself or no member uses it", f.asset, reach)
			}
			return ""
		})
	}
	h.guarded(ctx, "O:inventory_not_graph", func() string {
		_, err := h.read(ctx, s, invariants.Call{Call: "GET /api/assets/" + url.PathEscape(estate.UngraphedAsset)})
		if err != nil {
			return "an inventoried asset the graph does not load is not readable: " + err.Error()
		}
		return ""
	})
	h.guarded(ctx, "O:org_members_synced", func() string {
		doc, err := h.read(ctx, s, invariants.Call{Call: "GET /api/assets/facets"})
		if err != nil {
			return err.Error()
		}
		ids := stringsAt(doc, "id", "account_id", "value", "key")
		for _, a := range []string{estate.AccountA, estate.AccountB} {
			if !slices.Contains(ids, a) {
				return "the org's member account " + a + " has no assets in the facets"
			}
		}
		return ""
	})
	h.checkImageIsolation(ctx, sweep)
	if sweep == 2 {
		h.guarded(ctx, "O:github_drift_visible", func() string {
			doc, err := h.read(ctx, s, invariants.Call{Call: "GET /api/drift/events?since=24h"})
			if err != nil {
				return err.Error()
			}
			if !slices.Contains(stringsAt(doc, "asset_id"), estate.RepoAddedSweep2) {
				return "the repository added at sweep 2, which has no account, is not a drift event"
			}
			return ""
		})
	}
}

// checkImageIsolation: an image's open findings are exactly what scanning it
// alone produces, whatever other images exist and in whatever order they
// were listed (sweep 2 lists them reversed).
func (h *harness) checkImageIsolation(ctx context.Context, sweep int) {
	scanner := imagevuln.New(estate.ImageSource{}, imagevuln.OSVAdapter{Client: osv.NewFixtureClient(h.osvServer)})
	// One check over every image: images share package nodes, so which of
	// them reads wrong depends on which was scanned last.
	h.guarded(ctx, "O:image_isolation", func() string {
		var all []string
		for _, img := range estate.Images() {
			alone, err := scanner.ScanImage(ctx, img.Digest, img.Ref)
			if err != nil {
				return "standalone scan: " + err.Error()
			}
			// A CVE finding is on the package node the image runs, so the
			// image's findings are its own and those on each of its packages.
			want := map[string][]string{"image/" + img.Digest: nil}
			for _, a := range alone.Assets {
				if a.Type == "package" {
					want[a.ID] = nil
				}
			}
			for _, f := range alone.Findings {
				want[f.ResourceID] = append(want[f.ResourceID], f.CheckID)
			}
			var details []string
			for resource, checks := range want {
				slices.Sort(checks)
				got, err := h.openChecks(ctx, resource)
				if err != nil {
					return err.Error()
				}
				// The image node also carries what other producers raise on it
				// (its base image, its OS end of life): the scan's must be there.
				subset := resource == "image/"+img.Digest
				if d := invariants.SetDiff(slices.Compact(checks), got, subset); d != "" {
					details = append(details, fmt.Sprintf("%s: standalone scan vs stored: %s", resource, d))
				}
			}
			slices.Sort(details)
			for _, d := range details {
				all = append(all, img.Ref+" "+d)
			}
		}
		if len(all) > 0 {
			return fmt.Sprintf("sweep %d: %s", sweep, strings.Join(all, "; "))
		}
		return ""
	})
}

// openChecks are the check ids of a resource's open findings.
func (h *harness) openChecks(ctx context.Context, resource string) ([]string, error) {
	code, doc, err := h.get(ctx, h.callers[invariants.CallerSession], "/api/findings?limit=200&resource_id="+url.QueryEscape(resource))
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("findings on %s: %d %v", resource, code, err)
	}
	return invariants.Keys(doc, "items", "check_id"), nil
}

// checkD4: every open finding's resource either opens (200) or the finding
// says the resource is gone or unknown. A 404 behind an open finding sends a
// person to a page that is not there.
func (h *harness) checkD4(t *testing.T, ctx context.Context) {
	t.Helper()
	s := h.callers[invariants.CallerSession]
	seen := map[string]bool{}
	cursor := ""
	for {
		path := "/api/findings?limit=200"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		code, doc, err := h.get(ctx, s, path)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, code)
		for _, m := range invariants.Resolve(doc, "items[*]") {
			f, _ := m.Value.(map[string]any)
			res := fmt.Sprint(f["resource_id"])
			if seen[res] || res == "" {
				continue
			}
			seen[res] = true
			id := "D4:" + fmt.Sprint(f["resource_type"])
			rc, _, err := h.get(ctx, s, "/api/assets/"+url.PathEscape(res))
			switch {
			case err != nil:
				h.report.Fail(id, res+": "+err.Error())
			case rc == http.StatusOK || saysUnmeasured(f) || f["resource_state"] != nil:
				h.report.Pass(id)
			default:
				h.report.Fail(id, fmt.Sprintf("open finding %v on %s: the resource page answers %d", f["id"], res, rc))
			}
		}
		next, _ := at(doc, "next_cursor").(string)
		if next == "" || len(seen) > 20000 {
			return
		}
		cursor = next
	}
}
