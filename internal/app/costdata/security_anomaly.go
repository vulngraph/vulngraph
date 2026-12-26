package costdata

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
)

// SecurityInput is what the security spend rules read: every enabled AWS
// connector with its last service and usage outcomes, the stored usage rows,
// and the first day each account shows any spend.
type SecurityInput struct {
	Now        time.Time
	Run        RunState
	Connectors []ConnectorRef
	Collect    map[string]CollectStatus
	Usage      map[string]UsageStatus
	Rows       []UsageSnapshot
	// FirstSeen is each account's first day with any stored spend
	// (cost_snapshots, every service). An account absent from it has its
	// first usage row as its first day.
	FirstSeen map[string]time.Time
	// Seen is every usage type with stored spend in any account of an
	// enabled connector, judged or not: the regions the organization uses.
	Seen []UsageTypeSeen
}

// usageStaleAfter is how old a connector's newest usage day may be before its
// usage reads as stale: collection runs every 6 hours and Cost Explorer's
// newest day is yesterday, so three days means collection stopped.
const usageStaleAfter = 72 * time.Hour

// DetectSecurityAnomalies judges each account's Bedrock and EC2 instance
// spend on the newest th.EvalDays days against the days before them.
//
// Nothing missing reads as clean: a connector whose usage was never read,
// whose usage query failed or was refused, or whose newest usage day is
// stale is listed unknown with the reason, and an account with fewer than
// th.MinBaselineDays days of history is listed unknown rather than judged.
func DetectSecurityAnomalies(in SecurityInput, th SecurityThresholds) SecurityReport {
	rep := SecurityReport{Thresholds: th}
	if in.Run.Known && !in.Run.Enabled {
		rep.Status, rep.Reason = SecurityNotEnabled, "not enabled: cost collection is switched off (COST_COLLECT_DISABLED or OFFLINE_MODE)"
		return rep
	}
	if len(in.Connectors) == 0 {
		rep.Status, rep.Reason = SecurityUnknown, "no enabled AWS connector"
		return rep
	}

	evaluated := map[string]UsageStatus{}
	for _, c := range in.Connectors {
		cs := connectorSecurityStatus(c, in.Collect[c.ID], in.Usage[c.ID], in.Now)
		rep.Connectors = append(rep.Connectors, cs)
		if cs.Status == SecurityEvaluated {
			evaluated[c.ID] = in.Usage[c.ID]
		}
	}

	accounts := pickAccountRows(in.Rows, evaluated)
	judged := map[string]*accountUsage{}
	for _, acct := range slices.Sorted(maps.Keys(accounts)) {
		a := accounts[acct]
		first, ok := in.FirstSeen[acct]
		if !ok || a.firstRow.Before(first) {
			first = a.firstRow
		}
		a.setWindow(first, th.EvalDays)
		if a.baselineDays < th.MinBaselineDays {
			rep.Accounts = append(rep.Accounts, SecurityAccountStatus{
				AccountID: acct, Status: SecurityUnknown, HistoryDays: a.baselineDays, FirstSeenDay: first,
				Reason: fmt.Sprintf("baseline too short: %d days of history before the evaluated days, need %d", a.baselineDays, th.MinBaselineDays),
			})
			continue
		}
		judged[acct] = a
	}
	rep.AccountsEvaluated = len(judged)

	orgRegions := newRegionUse(in, th.AllowedRegions)
	rep.RegionRulesStatus, rep.RegionRulesReason = SecurityEvaluated, ""
	if !orgRegions.complete {
		rep.RegionRulesStatus, rep.RegionRulesReason = SecurityUnknown,
			"unusual-region rules not run: "+orgRegions.incomplete+", so no region can be called unused"
	}
	rep.OrgRegions = orgRegions.regionsBefore(earliestEval(judged))
	for _, acct := range slices.Sorted(maps.Keys(judged)) {
		a := judged[acct]
		rep.Anomalies = append(rep.Anomalies, bedrockRules(a, orgRegions, th)...)
		rep.Anomalies = append(rep.Anomalies, ec2Rules(a, orgRegions, th)...)
	}
	slices.SortFunc(rep.Anomalies, func(x, y SecurityAnomaly) int {
		return cmp.Or(strings.Compare(x.AccountID, y.AccountID), strings.Compare(x.Family, y.Family),
			strings.Compare(x.Region+x.RegionCode, y.Region+y.RegionCode), strings.Compare(x.Rule, y.Rule), strings.Compare(x.Subject, y.Subject))
	})
	rep.Status, rep.Reason = overallStatus(rep)
	return rep
}

// connectorSecurityStatus says whether a connector's usage rows can be judged.
func connectorSecurityStatus(c ConnectorRef, cs CollectStatus, us UsageStatus, now time.Time) SecurityConnectorStatus {
	out := SecurityConnectorStatus{ConnectorID: c.ID, Name: c.Name, Status: SecurityUnknown, WindowStart: us.WindowStart, WindowEnd: us.WindowEnd}
	switch {
	case cs.Outcome == OutcomePermissionDenied || us.Outcome == OutcomePermissionDenied:
		out.Status, out.Reason = SecurityNotEnabled, "not enabled: missing permission "+RequiredIAMPermission
	case us.Outcome == "":
		out.Reason = "usage by usage type not collected yet"
	case !us.Answered():
		out.Reason = "usage query failed (" + us.Outcome + "): " + OutcomeDetail(us.Outcome)
	case now.Sub(us.WindowEnd) > usageStaleAfter:
		out.Reason = "usage is stale: newest collected day is " + us.WindowEnd.Format(time.DateOnly)
	default:
		out.Status = SecurityEvaluated
	}
	return out
}

func overallStatus(rep SecurityReport) (string, string) {
	var evaluated, notEnabled int
	for _, c := range rep.Connectors {
		switch c.Status {
		case SecurityEvaluated:
			evaluated++
		case SecurityNotEnabled:
			notEnabled++
		}
	}
	switch {
	case notEnabled == len(rep.Connectors):
		return SecurityNotEnabled, "not enabled: missing permission " + RequiredIAMPermission
	case evaluated == 0:
		return SecurityUnknown, "no connector's usage could be judged; see connectors"
	case rep.AccountsEvaluated == 0 && len(rep.Accounts) > 0:
		return SecurityUnknown, "no account has enough history to judge; see accounts"
	case evaluated < len(rep.Connectors) || len(rep.Accounts) > 0:
		return SecurityPartial, "some connectors or accounts could not be judged; see connectors and accounts"
	case rep.RegionRulesStatus != SecurityEvaluated:
		return SecurityPartial, rep.RegionRulesReason
	}
	return SecurityEvaluated, ""
}

// accountUsage is one account's usage rows from the connector chosen for it,
// as daily cost and quantity per usage type.
type accountUsage struct {
	connectorID string
	window      UsageStatus
	firstRow    time.Time
	rows        []UsageSnapshot

	evalStart, baselineStart time.Time
	baselineDays             int
}

// pickAccountRows groups the evaluated connectors' rows (inside each one's
// window) by account. An account two connectors read (a management account
// and the member's own) is read from the one whose window ends latest, ties
// to the lower connector id, so it is never counted twice.
func pickAccountRows(rows []UsageSnapshot, evaluated map[string]UsageStatus) map[string]*accountUsage {
	choice := map[string]string{}
	for _, r := range rows {
		w, ok := evaluated[r.ConnectorID]
		if !ok || !inWindow(r.PeriodDate, w) {
			continue
		}
		prev, seen := choice[r.AccountID]
		if !seen || betterWindow(r.ConnectorID, w, prev, evaluated[prev]) {
			choice[r.AccountID] = r.ConnectorID
		}
	}
	out := map[string]*accountUsage{}
	for _, r := range rows {
		w := evaluated[r.ConnectorID]
		if choice[r.AccountID] != r.ConnectorID || !inWindow(r.PeriodDate, w) {
			continue
		}
		a := out[r.AccountID]
		if a == nil {
			a = &accountUsage{connectorID: r.ConnectorID, window: w, firstRow: r.PeriodDate}
			out[r.AccountID] = a
		}
		if r.PeriodDate.Before(a.firstRow) {
			a.firstRow = r.PeriodDate
		}
		a.rows = append(a.rows, r)
	}
	return out
}

func inWindow(d time.Time, w UsageStatus) bool {
	return !d.Before(w.WindowStart) && !d.After(w.WindowEnd)
}

func betterWindow(id string, w UsageStatus, prevID string, prev UsageStatus) bool {
	if !w.WindowEnd.Equal(prev.WindowEnd) {
		return w.WindowEnd.After(prev.WindowEnd)
	}
	return id < prevID
}

// setWindow fixes the evaluated days (the newest evalDays of the window) and
// the baseline (every earlier window day from the account's first day).
func (a *accountUsage) setWindow(first time.Time, evalDays int) {
	evalDays = max(evalDays, 1)
	a.evalStart = a.window.WindowEnd.AddDate(0, 0, -(evalDays - 1))
	a.baselineStart = a.window.WindowStart
	if first.After(a.baselineStart) {
		a.baselineStart = first
	}
	a.baselineDays = max(0, daysBetween(a.baselineStart, a.evalStart))
}

func daysBetween(from, to time.Time) int {
	return int(to.Sub(from).Hours() / 24)
}

func (a *accountUsage) inBaseline(d time.Time) bool {
	return !d.Before(a.baselineStart) && d.Before(a.evalStart)
}

func (a *accountUsage) inEval(d time.Time) bool { return !d.Before(a.evalStart) }

// usageSeries is a subject's daily cost and quantity, and the usage types in it.
type usageSeries struct {
	family, subject    string
	region, regionCode string
	regionKnown        bool
	daily, qty         map[time.Time]float64
	baselineSum        float64
	usageCost          map[string]float64
	evalDay            time.Time
	evalCost, evalQty  float64
}

func newUsageSeries(family, subject string, ut UsageType) *usageSeries {
	code := ut.RegionCode
	if ut.RegionKnown {
		code = ""
	}
	return &usageSeries{
		family: family, subject: subject, region: ut.Region, regionCode: code, regionKnown: ut.RegionKnown,
		daily: map[time.Time]float64{}, qty: map[time.Time]float64{}, usageCost: map[string]float64{},
	}
}

func (s *usageSeries) add(a *accountUsage, r UsageSnapshot) {
	s.daily[r.PeriodDate] += r.CostUSD
	s.qty[r.PeriodDate] += r.UsageQty
	if a.inBaseline(r.PeriodDate) {
		s.baselineSum += r.CostUSD
	}
	if a.inEval(r.PeriodDate) {
		s.usageCost[r.UsageType] += r.CostUSD
	}
}

// finish picks the costliest evaluated day.
func (s *usageSeries) finish(a *accountUsage) {
	for d, v := range s.daily {
		if a.inEval(d) && (v > s.evalCost || v == s.evalCost && d.After(s.evalDay)) {
			s.evalDay, s.evalCost, s.evalQty = d, v, s.qty[d]
		}
	}
}

// key is the series' region and subject. A known region is keyed by name, so
// an unprefixed EC2 usage type (us-east-1) and a USE1- one are one series.
func (s *usageSeries) key() string {
	if s.regionKnown {
		return s.region + "|" + s.subject
	}
	return "?" + s.regionCode + "|" + s.subject
}

// anomaly renders a fired rule.
func (s *usageSeries) anomaly(a *accountUsage, acct, rule, threat, reason string) SecurityAnomaly {
	types := slices.Collect(maps.Keys(s.usageCost))
	sort.Slice(types, func(i, j int) bool {
		if s.usageCost[types[i]] != s.usageCost[types[j]] {
			return s.usageCost[types[i]] > s.usageCost[types[j]]
		}
		return types[i] < types[j]
	})
	out := SecurityAnomaly{
		Rule: rule, Threat: threat, Family: s.family, Subject: s.subject, AccountID: acct,
		Region: s.region, RegionCode: s.regionCode, RegionKnown: s.regionKnown, UsageTypes: types,
		Reason: reason, AmountUSD: s.evalCost, UsageQty: s.evalQty,
		BaselineKnown: s.baselineSum > 0, BaselineDays: a.baselineDays,
		BaselineStart: a.baselineStart, BaselineEnd: a.evalStart.AddDate(0, 0, -1),
		ObservedDate: s.evalDay, EvalStart: a.evalStart, EvalEnd: a.window.WindowEnd,
		Provisional: s.evalDay.Equal(a.window.WindowEnd),
	}
	if out.BaselineKnown {
		out.BaselineUSD = s.baselineSum / float64(a.baselineDays)
	}
	return out
}

func (s *usageSeries) mean(a *accountUsage) float64 { return s.baselineSum / float64(a.baselineDays) }

// regionLabel names a series' region for a reason sentence.
func (s *usageSeries) regionLabel() string {
	switch {
	case s.regionKnown:
		return s.region
	case s.regionCode != "":
		return "an unknown region (usage-type prefix " + s.regionCode + ")"
	}
	return "an unknown region (no usage-type prefix)"
}

// group folds an account's rows of one family into series keyed by keyOf; a
// row keyOf rejects is skipped.
func group(a *accountUsage, family string, keyOf func(UsageType) (string, bool)) map[string]*usageSeries {
	out := map[string]*usageSeries{}
	for _, r := range a.rows {
		if r.Family != family {
			continue
		}
		ut := ParseUsageType(family, r.UsageType)
		subject, ok := keyOf(ut)
		if !ok {
			continue
		}
		s := newUsageSeries(family, subject, ut)
		if prev, found := out[s.key()]; found {
			s = prev
		} else {
			out[s.key()] = s
		}
		s.add(a, r)
	}
	for _, s := range out {
		s.finish(a)
	}
	return out
}

func sortedSeries(m map[string]*usageSeries) []*usageSeries {
	out := make([]*usageSeries, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, m[k])
	}
	return out
}

// regionUse is where the organization spends: the first day each region
// (and each unrecognised usage-type prefix) had EC2 or Bedrock spend in any
// account of an enabled connector, judged or not, plus the allowlist. It is
// complete only when every enabled connector's usage has been read: a region
// only an unread connector uses would otherwise read as unused.
type regionUse struct {
	allowed    map[string]bool
	region     map[string]time.Time
	prefix     map[string]time.Time
	complete   bool
	incomplete string
}

func newRegionUse(in SecurityInput, allowed []string) regionUse {
	u := regionUse{allowed: map[string]bool{}, region: map[string]time.Time{}, prefix: map[string]time.Time{}, complete: true}
	for _, r := range allowed {
		u.allowed[r] = true
	}
	for _, s := range in.Seen {
		ut := ParseUsageType(s.Family, s.UsageType)
		m, key := u.prefix, ut.RegionCode
		if ut.RegionKnown {
			m, key = u.region, ut.Region
		}
		if first, ok := m[key]; !ok || s.FirstDay.Before(first) {
			m[key] = s.FirstDay
		}
	}
	var unread []string
	for _, c := range in.Connectors {
		if !in.Usage[c.ID].Answered() {
			unread = append(unread, cmp.Or(c.Name, c.ID))
		}
	}
	if len(unread) > 0 {
		u.complete = false
		u.incomplete = "the usage of " + strings.Join(unread, ", ") + " has not been read"
	}
	return u
}

// usedBefore reports whether a series' region (or, when unknown, its
// usage-type prefix) had spend somewhere in the organization before day.
func (u regionUse) usedBefore(s *usageSeries, day time.Time) bool {
	if s.regionKnown && u.allowed[s.region] {
		return true
	}
	m, key := u.prefix, s.regionCode
	if s.regionKnown {
		m, key = u.region, s.region
	}
	first, ok := m[key]
	return ok && first.Before(day)
}

// regionsBefore lists the known regions used before day, and the allowlist.
func (u regionUse) regionsBefore(day time.Time) []string {
	out := maps.Clone(u.allowed)
	for r, first := range u.region {
		if !day.IsZero() && first.Before(day) {
			out[r] = true
		}
	}
	return slices.Sorted(maps.Keys(out))
}

// earliestEval is the first evaluated day of any judged account.
func earliestEval(judged map[string]*accountUsage) time.Time {
	var out time.Time
	for _, a := range judged {
		if out.IsZero() || a.evalStart.Before(out) {
			out = a.evalStart
		}
	}
	return out
}

// unusualRegion reports a series in a region the organization had no spend
// in before the account's evaluated days (the account's own baseline among
// them). An unrecognised usage-type prefix is judged the same way, on
// the prefix, and says so. Nothing is reported when the region use is
// incomplete.
func unusualRegion(a *accountUsage, s *usageSeries, u regionUse, rule, threat, what string) (SecurityAnomaly, bool) {
	if !u.complete || u.usedBefore(s, a.evalStart) {
		return SecurityAnomaly{}, false
	}
	day := s.evalDay.Format(time.DateOnly)
	where := "in " + s.region + ", a region with no EC2 or Bedrock spend anywhere in the organization before the evaluated days and not in COST_SECURITY_ALLOWED_REGIONS"
	if !s.regionKnown {
		prefix := s.regionCode
		if prefix == "" {
			prefix = "none"
		}
		where = "in an unknown region (prefix " + prefix + "), which had no spend anywhere in the organization before the evaluated days"
	}
	return s.anomaly(a, accountOf(a), rule, threat, fmt.Sprintf("%s of %s on %s %s", usd(s.evalCost), what, day, where)), true
}

func usd(v float64) string { return fmt.Sprintf("$%.2f", v) }

// bedrockRules judges Bedrock spend per region: a first appearance in the
// account or the region, a spike over the region's baseline, and a region the
// organization does not otherwise use.
func bedrockRules(a *accountUsage, orgRegions regionUse, th SecurityThresholds) []SecurityAnomaly {
	regions := group(a, UsageFamilyBedrock, func(UsageType) (string, bool) { return "", true })
	accountBaseline := false
	for _, s := range regions {
		accountBaseline = accountBaseline || s.baselineSum > 0
	}
	acct := accountOf(a)
	var out []SecurityAnomaly
	for _, s := range sortedSeries(regions) {
		if s.evalCost < th.MinDailyUSD {
			continue
		}
		day := s.evalDay.Format(time.DateOnly)
		switch {
		case !accountBaseline:
			out = append(out, s.anomaly(a, acct, RuleBedrockNoBaseline, ThreatLLMjacking, fmt.Sprintf(
				"%s of Amazon Bedrock spend in %s on %s; the account had no Bedrock spend in the %d-day baseline", usd(s.evalCost), s.regionLabel(), day, a.baselineDays)))
		case s.baselineSum == 0:
			out = append(out, s.anomaly(a, acct, RuleBedrockNoBaseline, ThreatLLMjacking, fmt.Sprintf(
				"%s of Amazon Bedrock spend in %s on %s; the account uses Bedrock elsewhere but had none in this region in the %d-day baseline", usd(s.evalCost), s.regionLabel(), day, a.baselineDays)))
		case s.evalCost >= th.SpikeMultiple*s.mean(a):
			out = append(out, s.anomaly(a, acct, RuleBedrockSpike, ThreatLLMjacking, fmt.Sprintf(
				"%s of Amazon Bedrock spend in %s on %s, %.1f× the baseline daily mean of %s", usd(s.evalCost), s.regionLabel(), day, s.evalCost/s.mean(a), usd(s.mean(a)))))
		}
		if an, ok := unusualRegion(a, s, orgRegions, RuleBedrockUnusualRegion, ThreatLLMjacking, "Amazon Bedrock spend"); ok {
			out = append(out, an)
		}
	}
	return out
}

// ec2Rules judges EC2 instance spend: per region a spike over baseline and a
// region the organization does not use; per watched instance family and per
// large instance type, a first appearance in the account.
func ec2Rules(a *accountUsage, orgRegions regionUse, th SecurityThresholds) []SecurityAnomaly {
	acct := accountOf(a)
	var out []SecurityAnomaly
	for _, s := range sortedSeries(group(a, UsageFamilyEC2, func(UsageType) (string, bool) { return "", true })) {
		if s.evalCost < th.MinDailyUSD {
			continue
		}
		day := s.evalDay.Format(time.DateOnly)
		if s.baselineSum > 0 && s.evalCost >= th.SpikeMultiple*s.mean(a) {
			out = append(out, s.anomaly(a, acct, RuleEC2Spike, ThreatCryptomining, fmt.Sprintf(
				"%s of EC2 instance spend (%.0f usage hours) in %s on %s, %.1f× the baseline daily mean of %s", usd(s.evalCost), s.evalQty, s.regionLabel(), day, s.evalCost/s.mean(a), usd(s.mean(a)))))
		}
		if an, ok := unusualRegion(a, s, orgRegions, RuleEC2UnusualRegion, ThreatCryptomining, "EC2 instance spend"); ok {
			out = append(out, an)
		}
	}

	watched := map[string]bool{}
	for _, c := range th.InstanceClasses {
		watched[c] = true
	}
	families := group(a, UsageFamilyEC2, func(ut UsageType) (string, bool) {
		return ut.InstanceFamily, ut.InstanceFamily != "" && watched[ut.InstanceClass]
	})
	out = append(out, firstAppearances(a, acct, families, RuleEC2NewFamily, "instance family", th)...)
	types := group(a, UsageFamilyEC2, func(ut UsageType) (string, bool) {
		return ut.InstanceType, ut.Large && !watched[ut.InstanceClass]
	})
	return append(out, firstAppearances(a, acct, types, RuleEC2NewLargeType, "large instance type", th)...)
}

// firstAppearances reports each subject with evaluated spend over the floor
// and no spend in any region of the account's baseline.
func firstAppearances(a *accountUsage, acct string, bySeries map[string]*usageSeries, rule, noun string, th SecurityThresholds) []SecurityAnomaly {
	seen := map[string]bool{}
	for _, s := range bySeries {
		if s.baselineSum > 0 {
			seen[s.subject] = true
		}
	}
	var out []SecurityAnomaly
	for _, s := range sortedSeries(bySeries) {
		if seen[s.subject] || s.evalCost < th.MinDailyUSD {
			continue
		}
		out = append(out, s.anomaly(a, acct, rule, ThreatCryptomining, fmt.Sprintf(
			"%s of EC2 %s %s spend (%.0f usage hours) in %s on %s; the account ran no %s in the %d-day baseline",
			usd(s.evalCost), noun, s.subject, s.evalQty, s.regionLabel(), s.evalDay.Format(time.DateOnly), s.subject, a.baselineDays)))
	}
	return out
}

func accountOf(a *accountUsage) string {
	if len(a.rows) == 0 {
		return ""
	}
	return a.rows[0].AccountID
}
