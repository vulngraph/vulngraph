package asset

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FieldChange is one field-level difference between two versions of an asset —
// the unit of the per-field change log that powers the drift timeline.
type FieldChange struct {
	AssetID     string
	Field       string // "public_ip", "name", "tag:<k>", "meta:<k>"
	OldValue    string
	NewValue    string
	ConnectorID string
	ChangedAt   time.Time
}

// HistoryGapField is the change-log field of a gap row: a sweep changed the
// asset but its changes were not diffed (HistoryGap). Rows older than a gap
// may no longer be current, so a history holding one is incomplete.
const HistoryGapField = "history_gap"

// HistoryGap is the change-log row recording that a sweep's changes to an
// asset were not recorded, and why (NewValue).
func HistoryGap(assetID, reason string) FieldChange {
	return FieldChange{AssetID: assetID, Field: HistoryGapField, NewValue: reason}
}

// FirstRecorded reports a tag or metadata row from no value: the first time
// a sync recorded the key. That is as often a collector that newly gathers
// it (a tag read added for a resource type) as a change to the resource, so
// every surface shows it as first recorded, never as a change.
func FirstRecorded(c FieldChange) bool {
	if c.Field == "name" {
		return PlaceholderName(c.AssetID, c.OldValue)
	}
	return c.OldValue == "" && (strings.HasPrefix(c.Field, "meta:") || strings.HasPrefix(c.Field, "tag:"))
}

// placeholderIDName matches the ids a collector also writes as the name when
// the resource has none: the AWS EC2-family resources the collector names
// nameTag(tags, id) (an instance, volume, snapshot, VPC, subnet, network ACL,
// transit gateway, Elastic IP allocation, spot fleet request, VPN connection
// or Client VPN endpoint, all keyed by their bare id). placeholderIDTail
// matches the ids whose tail is the fallback: an EFS or FSx file system is
// keyed by its ARN and named its "fs-…" id until it has a Name tag (efsName,
// fsxName); an AWS account "aws:<number>" is named by its number until its
// alias is read (accountAsset).
var (
	placeholderIDName = regexp.MustCompile(`^(i|vol|snap|vpc|subnet|acl|tgw|eipalloc|sfr|vpn|cvpn-endpoint)-[0-9a-f]+$`)
	placeholderIDTail = regexp.MustCompile(`^(?:aws:([0-9]{12})|arn:aws[a-z-]*:(?:elasticfilesystem|fsx):[a-z0-9-]+:[0-9]{12}:file-system/(fs-[0-9a-f]+))$`)
)

// PlaceholderName reports whether name is no name at all for the asset with
// this id: empty, or the fallback its collector writes when the resource has
// no name (placeholderIDName). Replacing it is the first time a name was
// recorded, never a rename. A name that merely equals some other id's tail
// is a real name.
func PlaceholderName(id, name string) bool {
	if name == "" {
		return true
	}
	if name == id && placeholderIDName.MatchString(id) {
		return true
	}
	m := placeholderIDTail.FindStringSubmatch(id)
	return m != nil && (m[1] == name || m[2] == name)
}

// HistoryComplete reports whether a change history holds no gap row.
func HistoryComplete(changes []FieldChange) bool {
	return !slices.ContainsFunc(changes, func(c FieldChange) bool { return c.Field == HistoryGapField })
}

// DiffFields returns the field-level changes between an old and new version of
// the same asset. Core fields are compared directly; tags and metadata are
// compared key-by-key (added, removed, or changed keys all produce a change).
// IDs are assumed equal — callers diff the same asset across two syncs.
func DiffFields(old, next Asset) []FieldChange {
	var out []FieldChange
	add := func(field, ov, nv string) {
		if ov != nv {
			out = append(out, FieldChange{
				AssetID: next.ID, Field: field,
				OldValue: capChangeValue(ov), NewValue: capChangeValue(nv),
			})
		}
	}

	add("name", old.Name, next.Name)
	add("region", old.Region, next.Region)
	add("endpoint", old.Endpoint, next.Endpoint)
	add("public_ip", old.PublicIP, next.PublicIP)
	add("private_ip", old.PrivateIP, next.PrivateIP)
	add("domain", old.Domain, next.Domain)

	for k, ov := range diffMaps(old.Tags, next.Tags) {
		add("tag:"+k, ov[0], ov[1])
	}
	for k, ov := range diffMaps(old.Metadata, next.Metadata) {
		if carriedUnknown(k, next) || !loggedMetadataKey(k) || NotAChange("meta:"+k, ov[0], ov[1]) {
			continue
		}
		add("meta:"+k, ov[0], ov[1])
	}

	// Stable order so a multi-field change always logs the same way.
	sort.Slice(out, func(i, j int) bool { return out[i].Field < out[j].Field })
	return out
}

// NotAChange reports whether a change-log row records no change to the
// resource: a re-stamped observation (ObservationOnlyChange) or a clock
// counter that only ticked (ClockTickChange). The change log neither writes
// nor serves such a row.
func NotAChange(field, oldValue, newValue string) bool {
	return ObservationOnlyChange(field, oldValue, newValue) || ClockTickChange(field, oldValue, newValue)
}

// clockCounterKeys are metadata keys a collector derives from the clock at
// read time ("days since"): an unchanged resource's value rises by a day every
// day. Configured periods (retention, rotation, expiry) are not among them.
var clockCounterKeys = []string{
	"aa_last_used_days", "access_key_age_days", "access_key_last_used_days", "access_key_max_idle_days",
	"age_days", "created_days", "current_version_age_days", "key_age_days", "key_last_used_days",
	"key_last_used_observed_days", "last_used_days", "observed_days", "password_last_used_days",
	"sa_last_auth_days", "sa_last_auth_observed_days",
}

// ClockTickChange reports whether a change-log field is a clock counter
// (clockCounterKeys) that only rose: "Created (days ago) 454 -> 455" is the
// day passing, not a change. A counter that fell (a key used again, rotated,
// a resource recreated), or moved from the -1 never sentinel or from no value,
// is an event and stays.
func ClockTickChange(field, oldValue, newValue string) bool {
	key, ok := strings.CutPrefix(field, "meta:")
	if !ok || !slices.Contains(clockCounterKeys, key) {
		return false
	}
	ov, errOld := strconv.Atoi(oldValue)
	nv, errNew := strconv.Atoi(newValue)
	return errOld == nil && errNew == nil && ov >= 0 && nv > ov
}

// ObservationOnlyChange reports whether a change-log field's old and new
// values differ only in an embedded observed_at: an organization observation
// re-stamped by an unchanged sweep (ObservationStampedMetadataKeys). Such a
// row is a sighting, not a change, and the change log neither writes nor
// serves it.
func ObservationOnlyChange(field, oldValue, newValue string) bool {
	key, ok := strings.CutPrefix(field, "meta:")
	if !ok || !slices.Contains(ObservationStampedMetadataKeys, key) || oldValue == newValue {
		return false
	}
	return hashMetadata(map[string]string{key: oldValue})[key] == hashMetadata(map[string]string{key: newValue})[key]
}

// unloggedChangeFields are the change-log fields of the unlogged metadata
// keys. Rows an earlier version wrote for them (credentials) stay in storage
// until the TTL drops them; the change-log read leaves them out.
func unloggedChangeFields() []string {
	out := make([]string, len(unloggedMetadataKeys))
	for i, k := range unloggedMetadataKeys {
		out[i] = "meta:" + k
	}
	return out
}

// changeValueCap bounds a stored old/new value in the change log.
//
// The change log is a responder-facing timeline — one reader, selectChangeLog,
// behind the asset detail page, which renders the newest 100 rows — and it
// never feeds scoring or correlation. It does not need whole values: a field
// like meta:permissions can carry a large expanded-permission blob that
// differs on every observation, and nothing renders that as a timeline entry
// anyway. 1 KiB keeps values readable for a human scanning what changed,
// which is the whole job of this table.
const changeValueCap = 1024

// capChangeValue truncates an oversized change-log value, appending its true length
// and a digest of the full value.
//
// The digest is what keeps the log honest under truncation: two different oversized
// values must remain distinguishable to someone reading old_value against new_value,
// or a capped row would imply "nothing changed" when plenty did.
//
// DiffFields compares the UNCAPPED values and caps only on the way into storage. That
// is not because capping first would break detection — the digest happens to keep
// capped values distinct too — but because change detection should not depend on the
// collision-resistance of a truncated hash, and there is no reason to hash a value
// that did not change.
func capChangeValue(v string) string {
	if len(v) <= changeValueCap {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("%s…[%dB sha256:%x]", v[:changeValueCap], len(v), sum[:4])
}

// carriedUnknown reports whether metadata key k, absent from next, is a
// carried fact next's writer does not know rather than one it removed. The
// stored row may carry facts (Service.carryForward) that a workload's or an
// image scan's row never has: their absence there is unknown, not a change.
// in_registry_as_of and provider_as_of only ever exist on a carried row, so a
// source's own row lacking them is no change either.
func carriedUnknown(k string, next Asset) bool {
	if _, present := next.Metadata[k]; present {
		return false
	}
	if UnknownWhenAbsent(next.Type, k) {
		return true
	}
	switch k {
	case MetaInRegistryAsOf, MetaProviderAsOf:
		return true
	case MetaInRegistry, MetaPushedAt:
		return next.Type == "container_image" && next.Metadata[MetaInRegistry] != "true"
	}
	return false
}

// unknownWhenAbsentKeys are, per asset type, the metadata keys a collector
// writes only for a value it read: a forbidden or failed request, or a sync
// cut short by its time budget, leaves the key out, and every check reads the
// absence as unknown. So the change log never records such a key as removed
// ("enabled → ∅" read as Dependabot turned off). The GitHub collector pins its
// keys to this list (internal/collect/github).
var unknownWhenAbsentKeys = map[string][]string{
	"github_repo": {
		"secret_scanning", "secret_scanning_push_protection", "dependabot_alerts", "has_security_policy",
		"deploy_keys_write", "allow_forking", "code_security",
		"review_missing", "review_admins_exempt", "review_stale_kept", "force_push_allowed",
		"status_checks_missing", "ruleset_bypass_present",
		"ruleset_coverage", "ruleset_rule_types", "ruleset_bypass_actors",
	},
	"github_app_installation": {"third_party_high_risk_write", "third_party_all_repos_write", "third_party_suspended"},
}

// UnknownWhenAbsent reports whether metadata key k of an asset of this type
// is written only when read, so its absence means not read, never removed.
func UnknownWhenAbsent(assetType, k string) bool {
	return slices.Contains(unknownWhenAbsentKeys[assetType], k)
}

// UnreadPriorValue is the old value of a change-log row whose prior value is
// unknown: a key written only when read (UnknownWhenAbsent) that the change
// log holds no earlier read of. It is never "" so the row never reads as
// first recorded.
const UnreadPriorValue = "(not read)"

// UnreadBefore returns the change-log fields ("meta:<key>") of the keys next
// read that old lacks only because an earlier sync did not read them
// (UnknownWhenAbsent). Diffed against old's "" they would read as first
// recorded, hiding a change from the value last read (enabled, unread,
// disabled): their old value is the last one the change log holds.
func UnreadBefore(old, next Asset) []string {
	var out []string
	for _, k := range unknownWhenAbsentKeys[next.Type] {
		_, inOld := old.Metadata[k]
		if _, inNext := next.Metadata[k]; inNext && !inOld {
			out = append(out, "meta:"+k)
		}
	}
	return out
}

// WithLastRead returns old with the last-read values (by change-log field)
// of the keys it lacks, to diff next against. old is never modified.
func WithLastRead(old Asset, last map[string]string) Asset {
	if len(last) == 0 {
		return old
	}
	meta := maps.Clone(old.Metadata)
	if meta == nil {
		meta = map[string]string{}
	}
	for field, v := range last {
		if k, ok := strings.CutPrefix(field, "meta:"); ok {
			if _, present := meta[k]; !present {
				meta[k] = v
			}
		}
	}
	old.Metadata = meta
	return old
}

// diffMaps returns the union of keys whose values differ between two maps,
// mapped to [oldValue, newValue]. A missing key reads as "".
func diffMaps(old, next map[string]string) map[string][2]string {
	changed := map[string][2]string{}
	for k, nv := range next {
		if ov, ok := old[k]; !ok || ov != nv {
			changed[k] = [2]string{old[k], nv}
		}
	}
	for k, ov := range old {
		if _, ok := next[k]; !ok {
			changed[k] = [2]string{ov, ""}
		}
	}
	return changed
}
