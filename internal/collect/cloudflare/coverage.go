package cloudflare

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Access coverage values stored beside a hostname. "covered" means at least one
// Access application's public destination covers every path of the hostname.
// "none" means no application destination matches it and every application
// was read. Anything the collector cannot settle is "unknown", never "none".
const (
	coverageCovered = "covered"
	coverageNone    = "none"
	coverageUnknown = "unknown"
)

// accessEvidence says how much of the account's Access configuration this sync
// read. Without all of it, a hostname no destination matches may still be
// covered by an application that was not read.
type accessEvidence struct {
	complete  bool // every application list and policy read succeeded
	unmodeled bool // an application kind that can secure a hostname was skipped
}

type hostMatch int

const (
	matchNo hostMatch = iota
	matchMaybe
	matchYes
)

// accessRoute is one parsed public destination: a host pattern and a path.
type accessRoute struct {
	labels []string
	path   string
	wild   int
}

type accessApp struct {
	id        string
	routes    []accessRoute
	unmodeled bool
}

// parseDestination accepts what Cloudflare documents for an Access hostname and
// path: no scheme, port, query or fragment, and at most one wildcard per label
// and per path segment. Anything else is not modeled.
func parseDestination(uri string) (accessRoute, bool) {
	uri = strings.ToLower(strings.TrimSpace(uri))
	if uri == "" || strings.ContainsAny(uri, ":?# \\") {
		return accessRoute{}, false
	}
	host, path, _ := strings.Cut(uri, "/")
	if path != "" {
		path = "/" + path
	}
	r := accessRoute{labels: strings.Split(host, "."), path: path}
	for _, l := range r.labels {
		if l == "" || strings.Count(l, "*") > 1 {
			return accessRoute{}, false
		}
		r.wild += strings.Count(l, "*")
	}
	for _, seg := range strings.Split(path, "/") {
		if strings.Count(seg, "*") > 1 {
			return accessRoute{}, false
		}
	}
	return r, true
}

// coversEveryPath reports whether the destination protects the whole hostname.
// Cloudflare documents an empty path and a bare "/*" as the apex and all paths.
func (r accessRoute) coversEveryPath() bool {
	return r.path == "" || r.path == "/*"
}

// labelMatch matches one hostname label against a pattern label. A wildcard
// matches within one label only; label is never a wildcard (hostCoverage settles
// those as unknown). Whether a partial wildcard may match an empty
// string is not documented, so a name that fits only that way is a maybe.
func labelMatch(pattern, label string) hostMatch {
	if !strings.Contains(pattern, "*") {
		if pattern == label {
			return matchYes
		}
		return matchNo
	}
	prefix, suffix, _ := strings.Cut(pattern, "*")
	if !strings.HasPrefix(label, prefix) || !strings.HasSuffix(label, suffix) || len(label) < len(prefix)+len(suffix) {
		return matchNo
	}
	if prefix == "" && suffix == "" {
		return matchYes
	}
	if len(label) == len(prefix)+len(suffix) {
		return matchMaybe
	}
	return matchYes
}

func (r accessRoute) matchHost(host string) hostMatch {
	labels := strings.Split(host, ".")
	if len(labels) != len(r.labels) {
		return matchNo
	}
	out := matchYes
	for i, l := range labels {
		switch labelMatch(r.labels[i], l) {
		case matchNo:
			return matchNo
		case matchMaybe:
			out = matchMaybe
		}
	}
	return out
}

func accessApps(assets []asset.Asset) []accessApp {
	var apps []accessApp
	for _, a := range assets {
		if a.Type != "cloudflare_access_app" {
			continue
		}
		app := accessApp{id: a.Metadata["application_id"]}
		var dests []publicDestination
		if err := json.Unmarshal([]byte(a.Metadata["public_destinations"]), &dests); err != nil || app.id == "" || a.Metadata["routing_unobserved"] == "true" {
			app.unmodeled = true
		}
		for _, d := range dests {
			if r, ok := parseDestination(d.URI); ok {
				app.routes = append(app.routes, r)
			} else {
				app.unmodeled = true
			}
		}
		apps = append(apps, app)
	}
	return apps
}

// hostCoverage decides whether Access covers a hostname and names the
// applications whose destinations match it, ordered by fewer hostname
// wildcards, then longer literal path, then id. The order does not say which
// application Cloudflare applies to a given request.
//
// A tunnel rule's path is a regular expression and a record has no path, so
// only an application that covers every path of the hostname settles it as
// covered. A hostname matched only by path-limited applications is unknown, and
// so is one an unparsed destination or an unread application could cover.
func hostCoverage(host string, apps []accessApp, ev accessEvidence) (string, []string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.Contains(host, "*") {
		// A wildcard name also serves names the pattern of an application's
		// destination may not reach, so equality of patterns proves nothing.
		return coverageUnknown, nil
	}
	type hit struct {
		id      string
		wild    int
		literal int
	}
	var hits []hit
	full, uncertain := false, ev.unmodeled || !ev.complete
	for _, app := range apps {
		best := hit{id: app.id, wild: -1}
		for _, r := range app.routes {
			switch r.matchHost(host) {
			case matchYes:
				if lit := len(strings.ReplaceAll(r.path, "*", "")); best.wild < 0 || r.wild < best.wild || (r.wild == best.wild && lit > best.literal) {
					best.wild, best.literal = r.wild, lit
				}
				full = full || r.coversEveryPath()
				uncertain = uncertain || !r.coversEveryPath()
			case matchMaybe:
				uncertain = true
			}
		}
		if best.wild >= 0 {
			hits = append(hits, best)
		}
		uncertain = uncertain || app.unmodeled
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].wild != hits[j].wild {
			return hits[i].wild < hits[j].wild
		}
		if hits[i].literal != hits[j].literal {
			return hits[i].literal > hits[j].literal
		}
		return hits[i].id < hits[j].id
	})
	var ids []string
	for _, h := range hits {
		ids = append(ids, h.id)
	}
	switch {
	case full:
		return coverageCovered, ids
	case uncertain:
		return coverageUnknown, ids
	}
	return coverageNone, nil
}

// joinAccessCoverage records, on each proxied A, AAAA or CNAME record and on
// each tunnel ingress rule with a hostname, whether an Access application
// covers that hostname. It is evidence about configuration only: it does not
// say an origin is reachable, and a covering application may itself bypass.
func joinAccessCoverage(assets []asset.Asset, ev accessEvidence) {
	apps := accessApps(assets)
	for _, a := range assets {
		switch a.Type {
		case "dns_record":
			if a.Metadata["proxied"] != "true" || !slices.Contains([]string{"A", "AAAA", "CNAME"}, a.Metadata["type"]) {
				continue
			}
			cov, ids := hostCoverage(a.Name, apps, ev)
			a.Metadata["access_coverage"] = cov
			a.Metadata["access_application_ids"] = encodeIDs(ids)
		case "cloudflare_tunnel":
			raw, ok := a.Metadata["ingress"]
			if !ok {
				continue
			}
			var rules []ingressRule
			if err := json.Unmarshal([]byte(raw), &rules); err != nil {
				continue
			}
			for i, r := range rules {
				if r.Hostname != "" {
					rules[i].AccessCoverage, rules[i].AccessApplicationIDs = hostCoverage(r.Hostname, apps, ev)
				}
			}
			if out, err := json.Marshal(rules); err == nil {
				a.Metadata["ingress"] = string(out)
			}
		}
	}
}

func encodeIDs(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	out, _ := json.Marshal(ids)
	return string(out)
}
