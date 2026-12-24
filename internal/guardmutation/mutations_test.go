package guardmutation

// The mutation catalogue and the inventory check that keeps it honest.
//
// This file is deliberately NOT build-tagged: TestEveryDiscoveredGuardIsMutatedOrExempt
// runs in the normal unit suite, so adding a structural guard without deciding
// how it will be verified fails CI immediately, even when the (slow) mutation
// job is not run. The driver that actually applies these mutations lives in
// harness_test.go behind the `guardmutation` tag.
//
// The catalogue is a table of exact old/new strings rather than patch files or
// a build-tag-gated alternate implementation: the working tree stays the
// single source of truth, the harness requires each Old string to occur
// exactly once, and drift shows up as a loud harness error naming the
// mutation rather than a silent skip or a `git apply` failure. A table also
// stays readable in a diff, which matters because each row is an assertion
// about what a guard is FOR.
//
// Mutating a *_test.go file is legitimate — and marked — when the thing the
// guard protects IS a hand-maintained list that lives in the test (allRules).
// Everything else mutates production source.

// Mutation reintroduces the bug one guard exists to prevent.
type Mutation struct {
	// Guard is the test function that must fail once this mutation is applied.
	Guard string
	// Pkg is the package pattern to run it in.
	Pkg string
	// File is repo-relative.
	File string
	// Old must occur EXACTLY ONCE in File; New replaces it.
	Old string
	New string
	// Why states the bug being reintroduced, in the guard's own terms.
	Why string
	// MutatesTest marks a mutation that edits the guard's own test file,
	// because the artefact the guard protects is a list declared there.
	MutatesTest bool
}

// mutations is the catalogue. One row per guard; two guards may share a
// mutation when the same defect is what both exist to catch, and each row is
// still applied and verified independently.
var mutations = []Mutation{
	{
		Guard: "TestWithStoredProvenance_FreshDeclarationKeysWin", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/partial_provenance.go",
		Old:  "edges[i] = freshDeclaration(mergeDuplicate(st, edges[i]), edges[i])",
		New:  "edges[i] = mergeDuplicate(st, edges[i])",
		Why:  "a partial that re-runs the workflow declaration serves the stored, superseded workflow_path and coverage until the next full sweep",
	},
	{
		Guard: "TestRun_NeverExpandsThroughSentinels", Pkg: "./internal/app/explore",
		File: "internal/app/explore/service.go",
		Old:  "\t\t\t\tif !graphschema.IsSentinelNode(n.ID, n.Type) {\n",
		New:  "\t\t\t\tif !graphschema.IsSentinelNode(\"\", \"\") {\n",
		Why:  "a spec traversal walks into the shared internet node and out to every exposed asset, so one instance's blast radius reads as the whole internet-facing estate",
	},
	{
		Guard: "TestSeededSentinelsAreSchemaSentinels", Pkg: "./internal/app/graphstore",
		File: "internal/graphschema/blast.go",
		Old:  "\t\tstrings.HasPrefix(id, DataClassIDPrefix)\n",
		New:  "\t\tstrings.HasPrefix(id, \"\\x00\")\n",
		Why:  "a data-class node returned without a type is expanded by a traversal, which walks into every store holding that class",
	},
	{
		Guard: "TestGraphQuery_BlastRadiusIsTheBlastWalk", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_graph_query.go",
		Old:  "\t\tcase blastQuestion.MatchString(q) && len(spec.Seed.IDs) == 1:\n",
		New:  "\t\tcase false:\n",
		Why:  "graph_query answers a blast-radius question with a spec walk, not get_asset_context's, so the two tools give one asset two radii",
	},
	{
		Guard: "TestGraphQuery_BlastRadiusUnmeasuredIsNotEmpty", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_graph_query.go",
		Old:  "\t\tresp.Warnings = []string{\"the blast radius of \" + id + \" was not measured (blast.blast_radius_reason): no node list is an unknown radius, not an empty one\"}\n",
		New:  "",
		Why:  "an unmeasured blast radius comes back as an empty node list with nothing saying it is unknown",
	},
	{
		Guard: "TestGraphQuery_RelationshipQuestionLeavesTheSpecPath", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_graph_query.go",
		Old:  "\t\tcase relationshipSpec(spec) && cypher != nil:\n",
		New:  "\t\tcase false:\n",
		Why:  "a relationship question seeded by type returns every asset of the type beside the few edges among them",
	},
	{
		Guard: "TestGraphQuery_BlastRadiusWithoutOneSeedWarns", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_graph_query.go",
		Old:  "\tif blastQuestion.MatchString(question) {\n",
		New:  "\tif false {\n",
		Why:  "a blast-radius question answered by a spec traversal reads as the blast radius with nothing saying it is another walk",
	},
	{
		Guard: "TestFilterWarnings", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "!confirmedQuestion.MatchString(q) && queryTokens(filterText)[\"exposed\"]\n",
		New:  "!confirmedQuestion.MatchString(q) && false\n",
		Why:  "an exposure question answered by exposed = 1 keeps only the confirmed tier with no warning, so possible-tier load balancers vanish",
	},
	{
		Guard: "TestCypherPromptExposureMeansEveryTier", Pkg: "./internal/reason",
		File: "internal/reason/translate.go",
		Old:  "Q: show all internet-exposed assets with high risk\nA: MATCH (a:Asset)-[r:ExposedToInternet]",
		New:  "Q: show all internet-exposed assets with high risk\nA: MATCH (a:Asset {exposed: 1})-[r:ExposedToInternet]",
		Why:  "the translator is shown exposed = 1 for an internet-exposed question and writes queries that miss every possible-tier asset",
	},
	{
		Guard: "TestCypherPromptWorldOpenViasMatchSchema", Pkg: "./internal/reason",
		File: "internal/reason/translate.go",
		Old:  "const worldOpenVias = `['aws_sg_world_open', 'azure_nsg_world_open', 'gcp_firewall_open']`",
		New:  "const worldOpenVias = `['aws_sg_world_open', 'azure_nsg_world_open']`",
		Why:  "a world-open GCP firewall rule is not in the translator's evidence, so a 0.0.0.0/0 question misses every GCP instance it opens",
	},
	{
		Guard: "TestWorldOpenViasMatchSchema", Pkg: "./internal/app/correlate",
		File: "internal/graphschema/exposure.go",
		Old:  "var WorldOpenExposureVias = []string{\"aws_sg_world_open\", \"azure_nsg_world_open\", \"gcp_firewall_open\"}",
		New:  "var WorldOpenExposureVias = []string{\"aws_sg_world_open\", \"azure_nsg_world_open\"}",
		Why:  "a world-open via a producer writes is missing from the schema's list, so its exposures never read as world-open",
	},
	{
		Guard: "TestPartialCorrelate_KeepsProvenanceItDidNotRederive", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service.go",
		Old:  "\tedges, err = s.withStoredProvenance(ctx, dedupe(edges))\n",
		New:  "\tedges, err = dedupe(edges), nil\n",
		Why:  "a repository sync re-derives federated access from the trust policy alone and overwrites the merged gh_workflow+trust_policy row",
	},
	{
		Guard: "TestPartialCorrelate_KeepsProvenanceItDidNotRederive", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service_staged.go",
		Old:  "\t\t\tif edges, err = s.withStoredProvenance(ctx, edges); err != nil {\n",
		New:  "\t\t\tif edges, err = edges, error(nil); err != nil {\n",
		Why:  "the staged partial correlate overwrites a merged provenance with the one rule it re-ran",
	},
	{
		Guard: "TestWithStoredProvenance_SameDerivationIsReplaced", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/partial_provenance.go",
		Old:  "if !ok || !addsProvenance(edges[i].Properties[\"provenance\"], st.Properties[\"provenance\"]) {",
		New:  "if !ok {",
		Why:  "a stale stored row of the same derivation outranks the fresh one and its old grade is carried forward",
	},
	{
		Guard: "TestPartialCorrelate_StoredReadFailureWritesNothing", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/partial_provenance.go",
		Old:  "\t\t\tif err != nil {\n\t\t\t\treturn nil, fmt.Errorf(\"withStoredProvenance: %w\", err)\n\t\t\t}\n",
		New:  "\t\t\tif err != nil {\n\t\t\t\t_ = fmt.Errorf(\"%w\", err)\n\t\t\t\tcontinue\n\t\t\t}\n",
		Why:  "a failed read of the stored link writes the single-producer row it exists to prevent",
	},
	{
		Guard: "TestBlastRadiusDeepReturnsTheReachCount", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries_chains.go",
		Old:  "RETURN n, n.id AS id, reach\n",
		New:  "RETURN n\n",
		Why:  "blast_radius_deep ranks by a reach count it never returns",
	},
	{
		Guard: "TestBlastRadiusDeepReturnsTheReachCount", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_query.go",
		Old:  "\tif len(res.Rows) > 0 {\n\t\tout.Columns, out.Rows = res.Columns, res.Rows\n\t}\n",
		New:  "",
		Why:  "a named query's promised scalar (a reach count, an expired flag) is dropped on the way out",
	},
	{
		Guard: "TestExpiringCertsListsExpiredFlagged", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries.go",
		Old:  "  AND cert.days_until_expiry <= 14\n",
		New:  "  AND cert.days_until_expiry <= 14\n  AND cert.days_until_expiry >= 0\n",
		Why:  "an expired certificate, the worse outage, is hidden from the expiring-certificates query",
	},
	{
		Guard: "TestHighRiskRolesUsesThePageBand", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries.go",
		Old:  "WHERE r.score >= 81\n",
		New:  "WHERE r.score >= 80\n",
		Why:  "the named high-risk-roles query and the catalogue's answer one question with two thresholds",
	},
	{
		Guard: "TestFullBlastRadiusDocMatchesTheWalk", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries_chains.go",
		Old:  "|HasRole|HoldsSecret|",
		New:  "|HoldsSecret|",
		Why:  "the documented blast-radius Cypher leaves out a relationship the walk follows (an instance profile's role)",
	},
	{
		Guard: "TestScoreDescriptionsSayGraphRisk", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries.go",
		Old:  "\t\tDescription: \"Top 25 assets by graph risk score.\" + graphRiskNote,\n",
		New:  "\t\tDescription: \"Top 25 assets by risk score\",\n",
		Why:  "a score ranking reads as the worst finding's score rather than the propagated graph risk",
	},
	{
		Guard: "TestSyncWork_UsesTheBackfillChecksFingerprint", Pkg: "./internal/jobs",
		File: "internal/jobs/sync.go",
		Old:  "\tchecksFP := w.backfillChecksFingerprint()\n",
		New:  "\tchecksFP := w.checks.Fingerprint()\n",
		Why:  "a CIEM logic change never reaches the backfill fingerprint, so open privesc findings on unchanged assets are never reconciled",
	},
	{
		Guard: "TestCanonicalTablesMatchMigrations", Pkg: "./migrations/clickhouse",
		File: "migrations/clickhouse/precise_versions_canonical.go",
		Old:  "INDEX idx_edge_type edge_type TYPE set(128) GRANULARITY 1", New: "INDEX idx_edge_type edge_type TYPE set(64) GRANULARITY 1",
		Why: "a fresh install recreates graph_edges from a definition that no longer matches migration 2",
	},
	{Guard: "TestChangeCasesCoverInventoryConnectors", Pkg: "./internal/jobs", File: "internal/jobs/change_cases_test.go", Old: "\t{\n\t\tkind: connector.TypeAzure, provider: \"azure\", assetType: \"security_group\",\n\t\tfield: \"ingress\", before: `[{\"protocol\":\"tcp\",\"from_port\":22,\"to_port\":22,\"cidrs\":[\"*\"],\"access\":\"allow\",\"priority\":100}]`, after: \"[]\",\n\t\tconfig:    map[string]string{\"subscription_id\": \"test-subscription\"},\n\t\tcheck:     \"azure-nsg-ssh-not-open-internet\",\n\t\tbenchmark: \"cis-azure-foundations\", control: \"7.2\",\n\t},", New: "", Why: "removing Azure from the exercised cases leaves a public inventory connector without lifecycle coverage", MutatesTest: true},
	{
		Guard: "TestFetch_IntegrityAndSemanticValidationAreSeparate", Pkg: "./internal/intel/updateinfo",
		File: "internal/intel/updateinfo/updateinfo.go",
		Old:  "if err := u.validate(); err != nil {", New: "if err := u.validate(); false && err != nil {",
		Why: "a matching transport checksum must not make an unread security record authoritative",
	},
	{
		Guard: "TestRegistryScan_UnreadPackageIdentityEmitsCoverageFinding", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "lang, gap = pre.InventoriedPackages(), pre.LanguageGap()",
		New:  "lang, gap = languagePackages(ctx, root, maxGoProbeBytes)\n\t\tlang = append(lang, pre.InventoriedPackages()...)",
		Why:  "walking an already-inventoried virtual filesystem must not report healthy registry images as incomplete",
	},
	{
		Guard: "TestCypherLintCorpusIsClean", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries.go",
		Old:  "MATCH (app)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})",
		New:  "MATCH (app)-[:ExposedToInternet]->(:Asset {id: 'internet'})",
		Why: "a K8sWorkload matched over the Asset-sourced ExposedToInternet table returns zero rows with no error; " +
			"the corpus lint is what catches a shipped query typed against the wrong rel table",
	},
	{
		Guard: "TestExposureQueryFailureCannotMeanNotExposed", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/repo_cypher.go",
		Old:  "return false, fmt.Errorf(\"internetReachable: query: %w\", err)", New: "return false, nil",
		Why: "the exposure-query helper must distinguish a failed query from measured non-exposure",
	},
	{
		Guard: "TestIncompleteEPSSCannotReplaceScores", Pkg: "./internal/intel/epss",
		File: "internal/intel/epss/epss.go",
		Old:  "return nil, fmt.Errorf(\"parseCSV: invalid probability %q for %s\", rec[1], id)", New: "continue",
		Why: "dropping malformed score rows must not replace a known catalog with partial low-risk evidence",
	},
	{
		Guard: "TestMalformedDistroFeedCannotResolveFindings", Pkg: "./internal/jobs",
		File: "internal/intel/updateinfo/updateinfo.go",
		Old:  "if err := u.validate(); err != nil {", New: "if err := u.validate(); false && err != nil {",
		Why: "a malformed security advisory must not license fixed resolutions for a release",
	},
	{
		Guard: "TestBatchPreparationStopsAtItsBudgetWithoutPassingUnscoredFindings", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_batch.go",
		Old:  "\t\tif i > 0 && !b.clock().Before(stop) {\n",
		New:  "\t\tif false && i > 0 && !b.clock().Before(stop) {\n",
		Why:  "an enrich_batch page prepares every finding whatever the deadline, fails whole on it, and the retry prepares the same page again",
	},
	{
		Guard: "TestBatchPreparationStopsAtItsBudgetWithoutPassingUnscoredFindings", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_batch.go",
		Old:  "\t\t\tdone = inputIndex(inputs, f.ID)\n",
		New:  "\t\t\tdone = len(inputs)\n",
		Why:  "a cut page reports its unprepared findings done, so they are acknowledged without ever being scored",
	},
	{
		Guard: "TestPageFitsKeepsTheScoringReserve", Pkg: "./internal/jobs/enrichwork",
		File: "internal/jobs/enrichwork/worker.go",
		Old:  "\treturn deadline.Sub(now()) >= pageReserve\n",
		New:  "\treturn deadline.Sub(now()) >= 0\n",
		Why:  "an enrich_batch job starts a page with seconds left, the deadline cuts it, and River retries the same rows",
	},
	{
		Guard: "TestNestedManifestFailuresReachScanCoverage", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/pkginventory/langpackages.go",
		Old:  "return nil, fmt.Errorf(\"parse %s: installed package identity could not be read\", p)", New: "return nil, nil",
		Why: "malformed installed manifests must not clear language-inventory coverage findings",
	},
	{
		Guard: "TestResponseContractMalFeedTransientFailureMustRemainRetryable", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/malfeed.go",
		Old:  "if fetchErr != nil {", New: "if false && fetchErr != nil {",
		Why: "a failed advisory download must not advance the feed checkpoint past unread data",
	},
	{
		Guard: "TestResponseContractGuardDutyHydrationMustCoverListedIDs", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "if len(pending) > 0 {", New: "if false && len(pending) > 0 {",
		Why: "incomplete batch details must not license provider closure of listed threats",
	},
	{
		Guard: "TestResponseContractManifestReadFailureMustDegradeScan", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/imagevuln.go",
		Old:  "incomplete = joinNotes(incomplete, inv.OSGap)", New: "_ = inv.OSGap",
		Why: "a package parser error after a useful prefix must reach the scan coverage result",
	},
	{
		Guard: "TestResponseContractMalformedResourcePolicyCannotProveNotPublic", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/resourcepolicy.go",
		Old:  "return publicAccessUnknown", New: "return asset.PublicAccessNone",
		Why: "unread resource policies must not publish a clean public-access or posture verdict",
	},
	{
		Guard: "TestPublicResourceAccess", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/resourcepolicy.go",
		Old:  "access = publicAccessUnknown", New: "access = asset.PublicAccessNone",
		Why: "an open-ended grant behind an undecodable condition is unread, not closed",
	},
	{
		Guard: "TestResponseContractGHASPageCapAndNullMustReportIncomplete", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "return all, closed, causes, cov", New: "return all, closed, partialCauses{}, cov",
		Why: "incomplete alert reads must propagate through the collector's aggregate coverage",
	},
	{
		Guard: "TestRecordSyncDoesNotStampSuccessAfterPressureCancellation", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_record.go",
		Old:  "runErr = syncOutcome(ctx, runErr)", New: "_ = syncOutcome(ctx, runErr)",
		Why: "a detached outcome write must not stamp success after pressure interrupted the sync tail",
	},
	{
		Guard: "TestPressureWakesHeavyWaiterWithoutReleasingUncooperativeWork", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\tdefer c.notifyLocked()\n", New: "",
		Why: "waiting heavy jobs must observe pressure without waiting for an uncooperative active job to release",
	},
	{
		Guard: "TestPressureDeferredHeavyDoesNotReserveAnEmptySlot", Pkg: "./internal/worklimit",
		File: "internal/worklimit/wait.go",
		Old:  "\tdelete(c.waiting, ticket)\n", New: "",
		Why: "a snoozed job cannot leave a drain reservation that blocks useful work while no live heavy waiter exists",
	},
	{
		Guard: "TestHeavyAdmissionBesideLightWork", Pkg: "./internal/worklimit",
		File: "internal/worklimit/headroom.go",
		Old:  "\tif limit <= 0 {\n\t\treturn 0, false\n\t}\n", New: "\tif limit <= 0 {\n\t\treturn 1 << 62, true\n\t}\n",
		Why: "a worker with no measurable memory limit must not count as having plenty of headroom for a heavy phase",
	},
	{
		Guard: "TestHeavyAdmissionBesideLightWork", Pkg: "./internal/worklimit",
		File: "internal/worklimit/headroom.go",
		Old:  "\treturn known && room >= c.reserveFor(class)+lightAllowance\n", New: "\t_, _ = room, known\n\treturn true\n",
		Why: "a heavy phase admitted beside light work without measured headroom can push the worker past its memory pause mark",
	},
	{
		Guard: "TestDecideHasItsOwnAdmissionClass", Pkg: "./internal/jobs",
		File: "internal/jobs/capacity.go",
		Old:  "\tcase \"decide\":\n\t\treturn worklimit.Decide, true\n", New: "",
		Why: "a decision shares the enrichment class's slots again and waits behind every unclassified job kind",
	},
	{
		Guard: "TestDecideRunsBesideHeavyPhaseWhereLightAllowanceDoesNot", Pkg: "./internal/worklimit",
		File: "internal/worklimit/headroom.go",
		Old:  "\tif class == Decide {\n", New: "\tif false && class == Decide {\n",
		Why: "a decision is charged the full light allowance and is held where its own small allowance fits",
	},
	{
		Guard: "TestListDecisions_ConfidenceReason", Pkg: "./internal/app/respond",
		File: "internal/app/respond/domain.go",
		Old:  "\tif d.SampleCount == nil {\n\t\treturn memory.ReasonUnknown\n\t}\n\treturn memory.ReasonFor(memory.Band(d.ConfidenceBand), *d.SampleCount > 0)",
		New:  "\tn := 0\n\tif d.SampleCount != nil {\n\t\tn = *d.SampleCount\n\t}\n\treturn memory.ReasonFor(memory.Band(d.ConfidenceBand), n > 0)",
		Why:  "a decision row that does not carry its sample count reads as a cold start instead of unknown",
	},
	{
		Guard: "TestSummary_DefaultPriceFromStoredProvenance", Pkg: "./internal/app/llmusage",
		File: "internal/app/llmusage/service.go",
		Old:  "\t\tif l.DefaultPricedCalls > 0 {\n\t\t\tdefaulted[l.Model] = true",
		New:  "\t\tif _, known := s.prices.Lookup(l.Model); !known {\n\t\t\tdefaulted[l.Model] = true",
		Why:  "spend charged at the default price before LLM_PRICES named the model disappears from the report",
	},
	{
		Guard: "TestQueue_UnresolvedResourceTypeIsUnknownNotColdStart", Pkg: "./internal/app/govern",
		File: "internal/app/govern/service.go",
		Old:  "\t\tif k.resourceType == \"\" {\n", New: "\t\tif false && k.resourceType == \"\" {\n",
		Why: "a cluster whose findings did not resolve to a resource type is labelled cold start instead of unknown",
	},
	{
		Guard: "TestQueueResponse_ReasonWithoutKnownConfidenceIsUnknown", Pkg: "./internal/app/govern",
		File: "internal/app/govern/handler.go",
		Old:  "\t\tif !it.ConfidenceKnown || reason == \"\" {\n", New: "\t\tif reason == \"\" {\n",
		Why: "a queue item whose confidence lookup is not known still shows the reason it carries",
	},
	{
		Guard: "TestChargedCost_DefaultPriced", Pkg: "./internal/app/llmusage",
		File: "internal/app/llmusage/service.go",
		Old:  "\t\tcase reqCost == cost && reqKnown:\n", New: "\t\tcase false && reqKnown:\n",
		Why: "a cost a table price accounts for is reported as charged at the default price on a tie",
	},
	{
		Guard: "TestChargedCost_DefaultPriced", Pkg: "./internal/app/llmusage",
		File: "internal/app/llmusage/service.go",
		Old:  "\tif cost == 0 {\n\t\tdefaulted = false\n\t}\n", New: "",
		Why: "a call that cost nothing lists its model under default_price_used_for_models with no spend",
	},
	{
		Guard: "TestUnknownTelemetryAdmitsNothing", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  " || now.Sub(c.status.ObservedAt) > 2*time.Second {\n\t\treturn deferWork(\"resource pressure", New: " {\n\t\treturn deferWork(\"resource pressure",
		Why: "a stale memory reading must not be treated as current headroom when admitting work",
	},
	{
		Guard: "TestLaterLightWorkBesideWaitingHeavyPhase", Pkg: "./internal/worklimit",
		File: "internal/worklimit/headroom.go",
		Old:  "\t\t\tneed = max(need, c.reserveFor(class))\n", New: "\t\t\tneed = max(need, 0*c.reserveFor(class))\n",
		Why: "light work that ignores a draining heavy phase keeps taking its memory, so the heavy phase never starts",
	},
	{
		Guard: "TestWaitingLightWorkPrecedesLaterHeavyPhase", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\tif other.order < ticket.order && other.order < passFrom {\n", New: "\t\t\tif false && other.order < ticket.order && other.order < passFrom {\n",
		Why: "heavy phases that overtake earlier light waiters starve light work when they arrive back to back",
	},
	{
		Guard: "TestLiveWaitIsNotCountedAsDeferral", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\tswitch cause {\n", New: "\t\tc.status.Deferred++\n\t\tswitch cause {\n",
		Why: "counting every retry of a live wait as a deferral reports Postgres churn that is not happening and hides real deferrals",
	},
	{
		Guard: "TestHeavyWaitingForHeavyDoesNotReportThrottled", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\tcase causeOrdering:\n", New: "\t\tcase -1:\n",
		Why: "reporting a plain wait for earlier work as throttled tells an operator memory or CPU is limiting when nothing is",
	},
	{
		Guard: "TestPhaseThatBuildsNothingRecordsNoPeak", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\t\tif c.heavyChecked {\n", New: "\t\t\t\tif true {\n",
		Why: "a graph phase that skips its rebuild would record a tiny peak and make the reservation look smaller than the graph",
	},
	{
		Guard: "TestMeasuredPeakNeverFalls", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "c.peak[class] = max(c.peak[class], c.heavyPeak)", New: "c.peak[class] = c.heavyPeak",
		Why: "a later small build must not lower what the class is known to need",
	},
	{
		Guard: "TestSharedPhaseDrainsLightWorkInsteadOfFailing", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\tif lease && len(c.active) > 1 {\n", New: "\t\tif false && lease && len(c.active) > 1 {\n",
		Why: "a graph build admitted beside light work that lacks headroom would fail, spend a River attempt and report capacity_blocked instead of waiting for the light work",
	},
	{
		Guard: "TestSharedPhaseDrainsLightWorkInsteadOfFailing", Pkg: "./internal/worklimit",
		File: "internal/worklimit/headroom.go",
		Old:  "\t\tif c.heavyDraining {\n", New: "\t\tif false && c.heavyDraining {\n",
		Why: "light work admitted while a build waits for headroom keeps the build from ever fitting",
	},
	{
		Guard: "TestPressureCancelsLightWorkBeforeSharedHeavyPhase", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\tspare := false\n\t\t\tif c.heavy != \"\" {\n", New: "\t\t\tspare := false\n\t\t\tif false {\n",
		Why: "the cancel mark would cancel a graph build beside light work together with it and spend the build's attempt",
	},
	{
		Guard: "TestDrainThatLightWorkOutlastsDefersWithoutNoHeadroom", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "return fmt.Errorf(\"%w: light work did not finish in time for the replacement to fit\", ErrDeferred)", New: "return fmt.Errorf(\"%w: %w: light work did not finish\", ErrDeferred, ErrNoHeadroom)",
		Why: "a drain that light work outlasts would spend one of the graph job's two attempts and report capacity_blocked",
	},
	{
		Guard: "TestDrainStopsBeforeThePhaseDeadline", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "drainUntil = minTime(drainUntil, deadline.Add(-c.buildReserve))", New: "_ = deadline",
		Why: "a drain that runs into the job deadline leaves the build no time and fails it with a bare deadline error",
	},
	{
		Guard: "TestPressureSpareEndsWhenCancelledLightWorkDoesNotReturn", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "id != c.heavyID && !cancelled {", New: "id != c.heavyID && (true || !cancelled) {",
		Why: "a light lease that was cancelled but never returns would spare the heavy phase for as long as pressure lasts",
	},
	{
		Guard: "TestUnknownTelemetryInHeadroomCheckIsCounted", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\tc.status.Deferred++\n\t\t\tc.mu.Unlock()\n\t\t\treturn fmt.Errorf(\"%w: native allocation headroom is unknown\"", New: "\t\t\tc.mu.Unlock()\n\t\t\treturn fmt.Errorf(\"%w: native allocation headroom is unknown\"",
		Why: "a headroom check refused for unknown telemetry is returned for a retry without being counted",
	},
	{
		Guard: "TestLostDrainMakesNextAdmissionDrain", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "c.drainFloor[c.heavy] = max(additional, 0) + max(0, lastUsed-c.heavyBase)", New: "_, _ = additional, lastUsed",
		Why: "a build that lost its drain is admitted again beside the same light work, re-reads the load set and loses again",
	},
	{
		Guard: "TestLostDrainMakesNextAdmissionDrain", Pkg: "./internal/worklimit",
		File: "internal/worklimit/headroom.go",
		Old:  "max(c.reserve[class], c.peak[class], c.drainFloor[class])", New: "max(c.reserve[class], c.peak[class])",
		Why: "the floor left by a lost drain would not raise the next reservation, so admission would not drain",
	},
	{
		Guard: "TestDeadlineDuringDrainDefersAndRemembersTheLoss", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\t\tloseDrain()\n\t\t\t\treturn c.countedAdmissionError(err)\n", New: "\t\t\t\treturn err\n",
		Why: "a deadline that ends a drain would return a bare context error, spend a River attempt and forget what the build needed",
	},
	{
		Guard: "TestDrainCompletionRebasesThePeakBaseline", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "c.heavyBase -= drainStartUsed - used", New: "c.heavyBase = used + 0*drainStartUsed",
		Why: "rebasing to the current usage drops the build's own load-set memory from its measured peak",
	},
	{
		Guard: "TestReleaseForgetsPressureCancelledLease", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\tdelete(c.pressureCancelled, id)\n", New: "",
		Why: "cancelled leases accumulate for the life of the process",
	},
	{
		Guard: "TestDrainFloorIsOneShot", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\t\tif !c.heavyLost {\n\t\t\t\t\tdelete(c.drainFloor, class)\n\t\t\t\t}\n", New: "",
		Why: "a floor left by a lost drain outlives phases that skip the rebuild and keeps deferring every graph admission beside light work",
	},
	{
		Guard: "TestDrainFloorSurvivesAnotherLoss", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\tc.heavyLost = true\n", New: "",
		Why: "a build that loses its drain again would clear the floor on release and be admitted beside the same light work",
	},
	{
		Guard: "TestDrainRebaseDiscardsPeakInflatedByLightWork", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\t\tc.heavyPeak = max(0, used-c.heavyBase)\n", New: "",
		Why: "the peak keeps the growth of light work seen while the build waited, overstating what the class needs",
	},
	{
		Guard: "TestRefreshPublishesInReadOrder", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\tc.refreshMu.Lock()\n\tdefer c.refreshMu.Unlock()\n", New: "",
		Why: "an older sample published after a newer one puts freed memory back, and a headroom check refuses a build that fits",
	},
	{
		Guard: "TestDrainRebasePeakIsNeverNegative", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "c.heavyPeak = max(0, used-c.heavyBase)", New: "c.heavyPeak = used - c.heavyBase",
		Why: "a baseline above current usage would record a negative peak",
	},
	{
		Guard: "TestKeyedClaimIsChargedAgainstHeadroom", Pkg: "./internal/worklimit",
		File: "internal/worklimit/headroom.go",
		Old:  " - c.lightPending - c.reserved, true", New: " - c.lightPending, true",
		Why: "a sync that last held hundreds of MiB would be charged only the light allowance when a heavy phase is admitted beside it",
	},
	{
		Guard: "TestDeferralsAfterAdmissionAreCounted", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\tc.countDeferral()\n\t\treturn context.Cause(workCtx)\n", New: "\t\treturn context.Cause(workCtx)\n",
		Why: "work cancelled by memory pressure is returned to the queue without being counted as a deferral",
	},
	{
		Guard: "TestCapacityMiddlewareDefersBeforeCollectorAndPreservesRealErrors", Pkg: "./internal/jobs",
		File: "internal/jobs/capacity.go",
		Old:  "\t\terr = m.controller.RunKeyedBefore(ctx, class, latestStart, heldKey(job), inner)\n",
		New:  "\t\t_, _ = class, latestStart\n\t\terr = inner(ctx)\n",
		Why:  "bypassing admission lets a collector allocate its complete Result while resource pressure says to wait",
	},
	{
		Guard: "TestNativeHeadroomRefusalPreservesServingGraphAndRetry", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_sync.go",
		Old:  "\tif err := s.replacementHeadroom(ctx, sourceRows); err != nil {\n\t\treturn err\n\t}\n",
		New:  "",
		Why:  "starting an unadmitted native replacement can kill the worker and replace the serving graph despite a refused allocation",
	},
	{
		Guard: "TestPressureCancellationCannotBecomeSuccessAndPanicReleasesAdmission", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\tif errors.Is(context.Cause(workCtx), ErrDeferred) {\n\t\tc.countDeferral()\n\t\treturn context.Cause(workCtx)\n\t}\n",
		New:  "\t_ = errors.Is(context.Cause(workCtx), ErrDeferred)\n",
		Why:  "a dependency that returns nil after pressure cancellation must not acknowledge incomplete work as completed",
	},
	{
		Guard: "TestGitHubInvestigationsReturnExactPaths", Pkg: "./internal/app/graphstore",
		File: "internal/graphschema/examples.json",
		Old:  "coalesce(scope.coverage, 'unknown') AS coverage",
		New:  "coalesce(scope.coverage, 'complete') AS coverage",
		Why:  "presents an unresolved GitHub App token target as completely observed in the evidence table",
	},
	{
		Guard: "TestReposCIAssumesRolesMatchesMergedWorkflowProvenance", Pkg: "./internal/app/graphstore",
		File: "internal/graphschema/examples.json",
		Old:  "WHERE e.provenance CONTAINS 'gh_workflow'",
		New:  "WHERE e.provenance IN ['gh_workflow', 'gh_workflow+live']",
		Why:  "a workflow-declared role its trust policy also admits drops out of repos-ci-assumes-roles once its provenance is merged",
	},
	{
		Guard: "TestDedupe_MergesWorkflowProvenanceIntoTrustPolicyEdge", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service.go",
		Old:  "\t\tif outranks(e, out[i]) {\n\t\t\tout[i] = mergeDuplicate(e, out[i])\n\t\t} else {\n\t\t\tout[i] = mergeDuplicate(out[i], e)\n\t\t}\n",
		New:  "\t\tif confidenceRank[e.Properties[\"confidence\"]] > confidenceRank[out[i].Properties[\"confidence\"]] {\n\t\t\tout[i] = e\n\t\t}\n",
		Why:  "the first rule's derivation of a repo → role link wins whole, so a workflow-declared role reads provenance trust_policy and loses its workflow path",
	},
	{
		Guard: "TestDedupe_MergesWorkflowProvenanceIntoTrustPolicyEdge", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service.go",
		Old:  "\treturn b.Properties[\"confidence\"] == confidenceDeclared && a.Properties[\"confidence\"] != confidenceDeclared\n",
		New:  "\treturn false\n",
		Why:  "a workflow declaration that ran first becomes the base of the merged link, so an exact trust-policy grant reads confidence declared",
	},
	{
		Guard: "TestStagedEdges_MergeWorkflowProvenance", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo_staged.go",
		Old:  "\t\t\tif !wins && !k8s && mergeKeyOf(edge) == stored.merge {\n",
		New:  "\t\t\tif !wins && !k8s {\n",
		Why:  "the staged sweep drops a duplicate it has already indexed, so at estate scale the workflow's provenance never reaches graph_edges",
	},
	{
		Guard: "TestCompactFrameKeepsOriginalContextAdmissionCharge", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service_staged.go",
		Old:  "PageRows: 2000", New: "PageRows: 2048",
		Why: "splits each correlation publication page into two database writes instead of matching the writer row bound",
	},
	{
		Guard: "TestStagedReplayDoesNotCopyTheRowIndex", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo_staged_refs.go",
		Old:  "stagedCursor{refs: refs}", New: "stagedCursor{refs: append([]stagedInputRef(nil), refs...)}",
		Why: "copies the whole selected row index before delivering a bounded page",
	},
	{
		Guard: "TestEveryStagedRuleHasProducerStopBoundary", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/correlation_types_test.go",
		Old:  "\tDNSPointsTo{},\n", New: "\tcountingRule{},\n",
		Why: "registers a slice-only producer that cannot stop before accumulating its output", MutatesTest: true,
	},
	{
		Guard: "TestUndeclaredExposedExampleListsTheDeclarableTypes", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/tf_ownership.go",
		Old:  "\t\"api_gateway\":           true,\n", New: "\t\"api_gateway\":           true,\n\t\"kinesis_stream\": true,\n",
		Why: "starts declaring a type the undeclared-exposed-assets question never lists, hiding every exposed one",
	},
	{
		Guard: "TestPublicAccessUnknownLiteral", Pkg: "./internal/app/graphstore",
		File: "internal/checks/checks.go",
		Old:  `const publicAccessUnknown = "unknown"`, New: `const publicAccessUnknown = "unread"`,
		Why: "drifts the checks' copy of the unknown tier, so an unread or undecodable resource policy reads as evaluated-clean and closes its finding",
	},
	{
		Guard: "TestResourcePolicyChecksLeaveUnknownUnevaluated", Pkg: "./internal/checks",
		File: "internal/checks/checks.go",
		Old:  `return a.Metadata["public_access"] != publicAccessUnknown`, New: `return true`,
		Why: "an undecodable resource policy reads as evaluated-clean and closes the open public-policy finding",
	},
	{
		Guard: "TestEvaluabilityHooksAreAnalysable", Pkg: "./internal/checks",
		File: "internal/checks/breadth.go",
		Old:  "\tConclusive: publicAccessObserved,\n", New: "\tConclusive: func(a asset.Asset) bool { m := a.Metadata; return m[\"public_access\"] != publicAccessUnknown },\n",
		Why: "a hook that reads metadata through an alias gets a short derived key set, and compliance projects its evidence away",
	},
	{
		Guard: "TestRequiredKeysGeneratedIsCurrent", Pkg: "./internal/checks",
		File: "internal/checks/required_keys_gen.go",
		Old:  `"gcp-cloudrun-unauthenticated":                     {"invoker_public", "public", "public_access"},`,
		New:  `"gcp-cloudrun-unauthenticated":                     {"public", "public_access"},`,
		Why:  "a stale generated hook-key set drops invoker_public, and compliance reads an unread Cloud Run invoker binding as evaluated",
	},
	{
		Guard: "TestReducedEvidenceAgreesWithTheFullAsset", Pkg: "./internal/app/compliance",
		File: "internal/checks/required_keys_gen.go",
		Old:  `"gcp-cloudrun-unauthenticated":                     {"invoker_public", "public", "public_access"},`,
		New:  `"gcp-cloudrun-unauthenticated":                     {"public", "public_access"},`,
		Why:  "a short hook-key set strips invoker_public from the compliance sample, which then counts an unread invoker binding as evaluated",
	},
	{
		Guard: "TestCloudSQLPublicIPLeavesUnknownUnevaluated", Pkg: "./internal/checks",
		File: "internal/checks/breadth.go",
		Old:  "\tConclusive: publicAccessObserved,\n", New: "",
		Why: "a Cloud SQL instance returned without its IP configuration reads public=false as evaluated-clean and closes the public-IP finding",
	},
	{
		Guard: "TestEveryConnectorTypeIsDocumented", Pkg: "./internal/app/connector",
		File: "docs/connecting.md",
		Old:  "## Oracle Cloud Infrastructure\n", New: "## Another provider\n",
		Why: "a connector a user can create has no section in the connecting guide, so it ships with no setup instructions",
	},
	{
		Guard: "TestEveryMCPToolIsDocumented", Pkg: "./internal/app/mcp",
		File: "frontend/src/routes/Mcp.tsx",
		Old:  `name: "get_drift_analysis"`, New: `name: "get_drift_analysis_removed"`,
		Why: "a registered MCP tool is missing from the in-app MCP page, so users are never told it exists",
	},
	{
		Guard: "TestEveryMCPToolIsDocumented", Pkg: "./internal/app/mcp",
		File: "docs/agent-access.md",
		Old:  "| `list_drift_analyses` | The advisory LLM analyses", New: "| `list_drift_analyses_removed` | The advisory LLM analyses",
		Why: "the agent-access guide's tool table loses a registered MCP tool and keeps a name that is not one, so the guide is wrong in both directions",
	},
	{
		Guard: "TestEveryMCPToolDeclaresAnnotations", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_suppress.go",
		Old:  "\t\tAnnotations: annDestructiveWrite,\n", New: "\t\tAnnotations: annRead,\n",
		Why: "the admin-gated suppress_finding says readOnlyHint, so a client that trusts the hint runs a suppression as a read",
	},
	{
		Guard: "TestEveryMCPToolDeclaresAnnotations", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_note.go",
		Old:  "\t\tAnnotations: annWrite,\n", New: "",
		Why: "add_note is listed with no hints, so a client that treats a tool without hints as a read takes the admin write for one",
	},
	{
		Guard: "TestEveryMCPToolDeclaresAnnotations", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_agent.go",
		Old:  "\t\tName:        \"claim_work_item\",\n\t\tAnnotations: annDestructiveWrite,\n",
		New:  "\t\tName:        \"claim_work_item\",\n\t\tAnnotations: annRead,\n",
		Why:  "claim_work_item, gated on the analyst role in agentwork rather than in the handler, says readOnlyHint although it takes a lease",
	},
	{
		Guard: "TestEveryMCPToolDeclaresAnnotations", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_inventory.go",
		Old:  "\t\tAnnotations: annDestructiveWrite,\n", New: "\t\tAnnotations: annRead,\n",
		Why: "submit_package_inventory, gated by key scope rather than role, says readOnlyHint although it replaces the key's inventory",
	},
	{
		Guard: "TestEveryMCPToolDeclaresAnnotations", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_cloud.go",
		Old:  "\t\tName:        \"execute_action\",\n\t\tAnnotations: annCloudChange,\n",
		New:  "\t\tName:        \"execute_action\",\n\t\tAnnotations: annWrite,\n",
		Why:  "execute_action says it is a non-destructive write inside Vulngraph, so a client does not warn before a cloud change",
	},
	{
		Guard: "TestEveryMCPToolDeclaresAnnotations", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_suppress.go",
		Old:  "\t\tAnnotations: annDestructiveWrite,\n", New: "\t\tAnnotations: annWrite,\n",
		Why: "suppress_finding says destructiveHint false, so a client treats hiding a finding as a purely additive write",
	},
	{
		Guard: "TestAnnotationClassValues", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/annotations.go",
		Old:  "annCloudChange = toolAnnotations{DestructiveHint: true, OpenWorldHint: true}",
		New:  "annCloudChange = toolAnnotations{OpenWorldHint: true}",
		Why:  "the cloud-change class loses destructiveHint while every tool still names it, so execute_action reads as a non-destructive write",
	},
	{
		Guard: "TestEveryMCPToolDeclaresAnnotations", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_cloud.go",
		Old:  "\t\t\tName:        \"live_aws_describe\",\n\t\t\tAnnotations: annLiveRead,\n",
		New:  "\t\t\tName:        \"live_aws_describe\",\n\t\t\tAnnotations: annRead,\n",
		Why:  "live_aws_describe says openWorldHint false, so a client takes a live AWS call for a read of Vulngraph's own data",
	},
	{
		Guard: "TestInventoryReconcilesShippedWorkloads", Pkg: "./internal/perfassurance",
		File: "docs/performance/workloads.json",
		Old:  `"mcp:get_disk_scan_status"`, New: `"mcp:missing_disk_scan_status"`,
		Why: "drops a shipped optional MCP operation from the workload denominator while leaving a stale membership",
	},
	{
		Guard: "TestQueryCostBudgetsRejectEachRegression", Pkg: "./internal/perfassurance",
		File: "internal/perfassurance/query.go",
		Old:  "if peak > b.MemoryBytes {", New: "if false {",
		Why: "allows an over-budget query allocation to pass the deterministic cost gate",
	},

	{
		Guard: "TestCancelledInventoryCannotOverwriteHistory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "if err := ctx.Err(); err != nil {\n\t\treturn nil, fmt.Errorf(\"observation interrupted: %w\", err)",
		New:  "if err := ctx.Err(); false {\n\t\treturn nil, fmt.Errorf(\"observation interrupted: %w\", err)",
		Why:  "lets an interrupted history lookup publish an inventory version with a replacement first-observed timestamp",
	},
	{
		Guard: "TestEnrichCancellationCannotPublishDegradedOutput", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/service.go",
		Old:  "if err := ctx.Err(); err != nil {\n\t\treturn preparedEnrichment{}, fmt.Errorf(\"Enrich: evaluation interrupted: %w\", err)",
		New:  "if err := ctx.Err(); false {\n\t\treturn preparedEnrichment{}, fmt.Errorf(\"Enrich: evaluation interrupted: %w\", err)",
		Why:  "allows a canceled evaluation to appear successful to batch preparation",
	},

	{
		Guard: "TestListKeysQueryJoinsOnlyWhenNeeded", Pkg: "./internal/app/finding",
		File: "internal/app/finding/repo.go",
		Old:  "if needsEnrichment {", New: "if needsEnrichment || true {",
		Why: "restores a full enrichment join for pages whose filters and ordering do not use enrichment",
	},
	// ── compose stack ───────────────────────────────────────────────────
	{
		Guard: "TestComposeSecretsAreGeneratedAndScoped", Pkg: "./cmd/graph",
		File: "deploy/docker-compose/docker-compose.yml",
		Old:  "        source: secrets-postgres\n        target: /secrets\n",
		New:  "        source: secrets-app\n        target: /secrets\n",
		Why: "the postgres container reads the app's secrets volume, so a compromised datastore holds " +
			"the credential encryption key — each container must see only the file generated for it",
	},
	{
		Guard: "TestComposeInitSecretsAddsRPCSecretOnUpgrade", Pkg: "./cmd/graph",
		File: "deploy/docker-compose/init-secrets.sh",
		Old:  "grep -q '^GRAPH_RPC_SECRET=' \"$root/app/env\" && exit 0",
		New:  "exit 0",
		Why: "an existing compose stack keeps its generated app secrets, so without the upgrade step it never " +
			"gets GRAPH_RPC_SECRET and serve cannot authenticate to the worker's graph RPC",
	},
	// ── goroutine safety ────────────────────────────────────────────────
	{
		Guard: "TestNoUnrecoveredGoroutines_RepoWide", Pkg: "./internal/obs",
		File: "internal/intel/osv/osv.go",
		Old: "\t\tgo func() {\n" +
			"\t\t\tdefer wg.Done()\n",
		New: "\t\tgo func() {\n" +
			"\t\t\t_ = id\n" +
			"\t\t\tdefer wg.Done()\n",
		Why: "a statement before the leading run of defers leaves the recover unregistered " +
			"for the code that runs first — the exact shape of the eight github fan-outs this guard closed",
	},
	{
		Guard: "TestNoUnrecoveredGoroutines", Pkg: "./cmd/graph",
		File: "cmd/graph/serve.go",
		Old:  "\tgo func() {\n\t\tdefer func() {\n\t\t\tif rec := recover(); rec != nil {\n\t\t\t\tlog.FromContext(ctx).Error().Any(\"panic\", rec).Msg(\"serve goroutine panicked\")",
		New:  "\tgo func() {\n\t\t_ = ctx\n\t\tdefer func() {\n\t\t\tif rec := recover(); rec != nil {\n\t\t\t\tlog.FromContext(ctx).Error().Any(\"panic\", rec).Msg(\"serve goroutine panicked\")",
		Why:  "cmd/graph's stricter form: the recover must be the FIRST statement, so a panic in the statement above it kills the pod",
	},

	// ── cost-collection observability ───────────────────────────────────
	{
		Guard: "TestCostCollectWorker_ListFailureIsCountedAndReturned", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old: "\t\tw.metrics.ObserveCostCollect(\"connector_list_error\")\n" +
			"\t\tlog.FromContext(ctx).Error().Err(err).Msg(\"cost collect: connector list failed; no cost data will be collected this cycle\")\n",
		New: "\t\tlog.FromContext(ctx).Error().Err(err).Msg(\"cost collect: connector list failed; no cost data will be collected this cycle\")\n",
		Why: "dropping the metric from an early return keeps this integration dark: cost data is silently " +
			"empty when the role lacks ce:GetCostAndUsage while the UI renders \"No cost anomalies\", " +
			"because a bare return leaves no counter and no log to contradict it",
	},
	{
		Guard: "TestCostCollectWorker_LogsNameTheFix", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\t\t\tStr(\"required_permission\", costdata.RequiredIAMPermission).\n",
		New:  "",
		Why: "a denial logged without naming ce:GetCostAndUsage is not actionable — the permission is granted " +
			"nowhere in the repo, so the operator cannot derive the fix from \"AccessDenied\" alone",
	},

	// ── ClickHouse memory headroom ──────────────────────────────────────
	{
		Guard: "TestScanAssetsBoundsAggregationMemory", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo.go",
		Old: "\tctx = r.ch.WithQuerySettings(ctx, map[string]any{\n" +
			"\t\t\"max_bytes_before_external_group_by\": loadViewSpillBytes,\n" +
			"\t})\n",
		New: "\t_ = ctx\n",
		Why: "deleting the spill setting is the natural 'simplify this' edit — the query passes every " +
			"test and every small-corpus run without it, and only on a large corpus does the unbounded " +
			"GROUP BY exceed the server memory limit and get killed",
	},
	{
		Guard: "TestCHCacheCeilingsLeaveRoomForQueries", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/values.yaml",
		Old:  "markCacheBytes: \"536870912\"         # 512Mi — primary marks; highest-value cache",
		New:  "markCacheBytes: \"2147483648\"         # 512Mi — primary marks; highest-value cache",
		Why: "raising the mark-cache ceiling without raising maxServerMemoryBytes to match is the " +
			"shape of ClickHouse's own upstream defaults (5 GiB mark cache, which knows nothing " +
			"about max_server_memory_usage) — the caches are charged to the same tracker as " +
			"queries, so an unbudgeted cache ceiling leaves a shrinking, unpredictable share for " +
			"SELECTs and kills even small queries with no symptom pointing at the cache",
	},

	// ── coverage derivation (docs/COVERAGE.md) ──────────────────────────
	{
		Guard: "TestProviderScopeCoversEveryDeclaredProvider", Pkg: "./internal/app/coverage",
		File: "internal/app/coverage/domain.go",
		Old:  "\t{Provider: \"azure\", Weighted: false,",
		New:  "\t{Provider: \"azurex\", Weighted: false,",
		Why: "ProviderScopes is the one hand-declared list in the coverage package; an asset.Provider that " +
			"nobody classified silently drops a whole cloud out of the generated coverage document",
	},
	{
		Guard: "TestLineageStagesReferenceTheRegistries", Pkg: "./internal/app/coverage",
		File: "internal/app/coverage/domain.go",
		Old:  "Kind: StageEdgeSrc, EdgeType: \"depends_on\"",
		New:  "Kind: StageEdgeSrc, EdgeType: \"depends_upon\"",
		Why: "a lineage stage naming an edge type that graphschema no longer declares measures nothing and " +
			"renders a confident zero — the failure this document exists to end",
	},
	{
		Guard: "TestScoringSeedsAreRegisteredNonReachTypes", Pkg: "./internal/app/coverage",
		File: "internal/app/coverage/domain.go",
		Old:  "var ScoringSeedEdgeTypes = []string{\"exposed_to_internet\"}",
		New:  "var ScoringSeedEdgeTypes = []string{\"can_assume\"}",
		Why: "a seed that is actually a Reach movement edge makes the graph axis assert on the wrong thing: " +
			"every type with a lateral edge would read as reachable by the internet-hops BFS",
	},
	{
		Guard: "TestEvidenceRuleAnswersOnlyForChecksThatProduceTheCategory", Pkg: "./internal/app/coverage",
		File: "internal/app/coverage/service.go",
		Old:  "= i.evidenceRule(c.Source, c.Type)",
		New:  "= i.evidenceRule(\"cspm\", \"misconfiguration\")",
		Why: "answering the evidence axis with some other concern's checks is the defect the check_id join closed: " +
			"six categories carry github_repo among their resource types, and all six were told to emit branch_protection — " +
			"branch protection has nothing to do with unreadable Terraform state",
	},
	{
		Guard: "TestSuppressorKeysAreNotEvidenceGaps", Pkg: "./internal/app/coverage",
		File: "internal/app/coverage/evidencekeys.go",
		Old: "\t\tif !c.Evaluable(probe) {\n" +
			"\t\t\treturn true // some value of the absent key would have fired it\n" +
			"\t\t}\n\t}\n\treturn false",
		New: "\t\tif !c.Evaluable(probe) {\n" +
			"\t\t\treturn true // some value of the absent key would have fired it\n" +
			"\t\t}\n\t}\n\treturn true",
		Why: "treating every required key as evidence-bearing reports a SUPPRESSOR's absence as missing data and " +
			"advises the collector to emit it — ns_psa_enforce is absent on every pod by design, and emitting it " +
			"would switch three k8s checks OFF where they fire today",
	},

	{
		Guard: "TestUnfirablePredicateExemptsNoKey", Pkg: "./internal/app/coverage",
		File: "internal/app/coverage/evidencekeys.go",
		Old:  "\tif !firable(c, assetType) {",
		New:  "\tif false {",
		Why: "without the firability gate, a predicate that cannot fire on a probe at all — because it also reads a " +
			"structural asset field, or compares against a constant keyscan could not lift into ProbeValues — has every " +
			"key silently classified as a suppressor. That excuses checks such as aws-lambda-public-access " +
			"even when no collected asset carries their key: a real gap turned invisible",
	},

	// ── asset inventory liveness ────────────────────────────────────────
	{
		Guard: "TestAssetReadersApplyLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_list.go",
		Old:  "\tpreds := []pred{{cond: inventoryReadCond}}",
		New:  "\tpreds := []pred{{cond: \"1\"}}",
		Why:  "the derived-state view must still apply inventory liveness before listing, filtering and pagination",
	},
	{
		Guard: "TestAssetReadersApplyLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "\tWHERE ` + inventoryReadCond + `\n\tGROUP BY GROUPING SETS",
		New:  "\tGROUP BY GROUPING SETS",
		Why: "a UI-facing asset read without the liveness gate reports the cemetery as inventory — asset rows are " +
			"not deleted until their 180-day TTL, only left un-restamped. The Assets page then reports several times more assets " +
			"than the graph, built from the same table WITH the gate, holds",
	},
	{
		Guard: "TestAssetReadersApplyLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/drift.go",
		Old:  "WHERE first_discovered_at >= now() - INTERVAL ? SECOND\n  AND ` + inventoryReadCond + `\n",
		New:  "WHERE first_discovered_at >= now() - INTERVAL ? SECOND\n",
		Why:  "an asset reader outside repo.go without the gate: the drift feed reports dead pods and IaC declarations as new assets",
	},
	{
		Guard: "TestAssetReadersApplyLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/drift.go",
		Old:  "  AND e.synced_at >= now() - INTERVAL ? SECOND\n  AND ` + inventoryReadCond + `\n",
		New:  "  AND e.synced_at >= now() - INTERVAL ? SECOND\n",
		Why:  "a reader that reaches assets through JOIN, not FROM, without the gate: the drift feed reports dead pods and IaC declarations as new exposures",
	},
	{
		Guard: "TestAssetReadersApplyLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/drift.go",
		Old:  "    argMax(toUInt8(` + inventoryReadCond + `), synced_at) AS inventory,\n",
		New:  "    toUInt8(1) AS inventory,\n",
		Why:  "the Postgres-backed drift feed (the one serve uses) marks every asset as inventory, so dead pods and IaC declarations are listed",
	},
	{
		Guard: "TestAssetReadersApplyLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_facets.go",
		Old:  "\t\tFROM assets FINAL WHERE ` + inventoryReadCond + `)\n\tGROUP BY GROUPING SETS ((provider), (type), (kind), (account_id), (region), ())",
		New:  "\t\tFROM assets FINAL)\n\tGROUP BY GROUPING SETS ((provider), (type), (kind), (account_id), (region), ())",
		Why:  "the filter chips count dead pods and IaC declarations, so a kind or account chip promises rows the list does not show",
	},
	{
		Guard: "TestAssetReadersApplyLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_facets.go",
		Old:  "\tWHERE ` + inventoryReadCond + ` AND mapContains(cur_tags, ?)",
		New:  "\tWHERE mapContains(cur_tags, ?)",
		Why:  "the tag autocomplete offers values only deleted resources carry",
	},
	{
		Guard: "TestSearchIndexExpressionsMatchMigration", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_list.go",
		Old:  "tagPairsExpr = `arrayMap((k, v) -> concat(k, '=', v)",
		New:  "tagPairsExpr = `arrayMap((k, v) -> concat(k, ':', v)",
		Why:  "the tag filter probes an expression no index was built on, so every tag search reads the table instead of the index",
	},
	{
		Guard: "TestList_RiskOrderAppliesInventoryFilters", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_list.go",
		Old:  "\t\tif in[rr.ResourceID] {\n",
		New:  "\t\tif true || in[rr.ResourceID] {\n",
		Why:  "the provider chip shows as applied in Riskiest while the ranking ignores it",
	},
	{
		Guard: "TestEveryEmittedTypeHasAKind", Pkg: "./internal/app/asset",
		File: "internal/app/asset/domain_kind.go",
		Old:  "\t\t\"human_identity\", \"identity\", ",
		New:  "\t\t\"identity\", ",
		Why:  "a type a collector writes with no kind falls among Cloud & infrastructure: people from Identity Center lead the Riskiest resources",
	},
	{
		Guard: "TestNonInventoryTypesCoversEveryDeclaredProducer", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "\t\"declared_image_build\",\n\t\"declared_image_commit\",\n\t\"declared_k8s_workload\",",
		New:  "\t\"declared_image_commit\",\n\t\"declared_k8s_workload\",",
		Why: "an IaC declaration type missing from NonInventoryTypes is counted as a resource we own AND " +
			"double-counts the real resource it declares — declared_image_build and declared_cloud_identity " +
			"were exactly that gap, parsed YAML/TF declarations shown as the Assets page's blank-provider pill",
	},
	{
		Guard: "TestNonInventoryTypesCoversEveryDeclaredProducer", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "\t\"declared_image_build\",\n\t\"declared_image_commit\",\n\t\"declared_k8s_workload\",",
		New:  "\t\"declared_image_build\",\n\t\"declared_k8s_workload\",",
		Why:  "an image's commit check is a record about a tag, not a resource: counted as inventory it adds a phantom asset per checked image",
	},

	// ── router, correlate load view, periodic registry ──────────────────
	{
		Guard: "TestLoadViewProjectsAllReadMetadataKeys", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo.go",
		Old:  "\"network\", \"network_tags\", \"nic_nsgs\", \"nsg_ids\",",
		New:  "\"network\", \"network_tags\", \"nsg_ids\",",
		Why:  "a key the Azure NSG rule reads drops out of the load view's projection, so every VM reads nic_nsgs as \"\" and loses its NSG edges",
	},
	{
		Guard: "TestCorrelationTypesHasNoUnusedTypes", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo.go",
		Old:  "\t\"iam_role\",\n",
		New:  "\t\"iam_role\", \"mutation_unused_type\",\n",
		Why:  "the view loads a type no rule reads, and every sweep pays to fetch and decode it for nothing",
	},
	{
		Guard: "TestAdminGatedRoutes_ParsesTheRouter", Pkg: "./internal/httpsrv",
		File: "internal/httpsrv/server.go",
		Old:  "\"POST /api/findings/{id}/suppress\", authH.RequireAuth(auth.RequireRole(auth.RoleAdmin, h.Suppress.Suppress)))",
		New:  "\"POST /api/findings/{id}/suppress\", authH.RequireAuth(h.Suppress.Suppress))",
		Why:  "a write route loses its admin gate and drops out of the derived set the 403 integration test walks",
	},
	{
		Guard: "TestEveryPeriodicIsASingleton", Pkg: "./internal/jobs",
		File: "internal/jobs/osv.go",
		Old:  "return periodicSingletonOpts(queueEnrich, 3)",
		New:  "return river.InsertOpts{Queue: queueEnrich}",
		Why:  "every leader election stacks another copy of refresh_osv, and River's 25 default attempts hold the slot for days",
	},

	// ── check evaluability ──────────────────────────────────────────────
	{
		Guard: "TestNoCheckFiresOnEmptyMetadata", Pkg: "./internal/checks",
		File: "internal/checks/hygiene.go",
		Old:  "return observedNone(a, \"association_id\") &&\n\t\t\tobservedNone(a, \"instance_id\") &&\n\t\t\tobservedNone(a, \"network_interface_id\")",
		New:  "return a.Metadata[\"association_id\"] == \"\" &&\n\t\t\ta.Metadata[\"instance_id\"] == \"\" &&\n\t\t\ta.Metadata[\"network_interface_id\"] == \"\"",
		Why:  "an Elastic IP whose collector read nothing would be reported as unassociated",
	},
	{
		Guard: "TestUnresolvedComparandsHaveTableProbes", Pkg: "./internal/checks",
		File: "internal/checks/aws_app_integration.go",
		Old:  "\t\treturn a.Metadata[\"public_access\"] == asset.PublicAccessConfirmed\n\t},\n\tTableProbes: []string{asset.PublicAccessConfirmed},\n\tConclusive:  publicAccessObserved,\n}",
		New:  "\t\treturn a.Metadata[\"public_access\"] == asset.PublicAccessConfirmed\n\t},\n\tConclusive:  publicAccessObserved,\n}",
		Why:  "an EventBridge bus whose policy could not be read leaves public_access out, and the public-bus finding closes as fixed",
	},

	// ── alert rules (internal/obs/alerts_test.go) ───────────────────────
	{
		Guard: "TestAlertRulesAreWellFormed", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "          severity: warning\n        annotations:\n          summary: \"graph: {{ $value }} {{ $labels.edge_type }} relationships silently dropped (type mismatch)\"",
		New:  "          severity: warning\n          team: security\n        annotations:\n          summary: \"graph: {{ $value }} {{ $labels.edge_type }} relationships silently dropped (type mismatch)\"",
		Why:  "a rule hardcodes a routing label, so the operator's alerts.labels value for it is ignored and that one alert routes somewhere else",
	},
	{
		Guard: "TestAlertRoutingLabelsReachEveryRule", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/templates/vmrule.yaml",
		Old:  "{{- $_ := set . \"labels\" (merge (dict) (.labels | default dict) $alertLabels) }}\n",
		New:  "{{- $_ := set . \"labels\" (.labels | default dict) }}\n",
		Why:  "alerts.labels never reaches the fired alerts, so every alert falls through to Alertmanager's default receiver",
	},
	{
		Guard: "TestAlertRulesReferenceOnlyEmittableMetrics", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "(max_over_time(graph_engine_edge_dangling_over_budget{namespace",
		New:  "(max_over_time(graph_engine_edge_dangling_over_budget_total{namespace",
		Why:  "an alert on a metric name nothing emits evaluates to an empty vector forever and never fires, which reads as healthy",
	},
	{
		Guard: "TestAlertAnnotationsNameRealMetrics", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "(graph_engine_edge_expired_share_step_delta shows the signed change)",
		New:  "(graph_engine_edge_expired_share_step_deltas shows the signed change)",
		Why:  "an annotation that names a metric which does not exist sends the person paged to a query that returns nothing",
	},
	{
		Guard: "TestEveryEmittedMetricIsAlertedOnOrConsciouslyNot", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "max_over_time(graph_engine_edge_dangling_over_budget{namespace=\"__NAMESPACE__\", component=\"worker\"}[30m])) > 0",
		New:  "max_over_time(graph_engine_edge_type_rows{namespace=\"__NAMESPACE__\", component=\"worker\", outcome=\"label_mismatch\"}[30m])) > 0",
		Why:  "the worker's dangling-budget verdict would be emitted with no rule reading it and no contextOnly entry saying why",
	},
	{
		Guard: "TestEdgeParityAlertExcludesEndpointAbsent", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "component=\"worker\", outcome=\"label_mismatch\"}[30m])) > 0\n        for: 30m",
		New:  "component=\"worker\", outcome=~\"label_mismatch|endpoint_absent\"}[30m])) > 0\n        for: 30m",
		Why:  "summing endpoint_absent (permanent expected attrition) into the label-mismatch alarm makes it fire on every build",
	},
	{
		Guard: "TestMustFixCoverageAlertExcludesNuclei", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "source!=\"nuclei\", state=\"blank\"}[10m]))",
		New:  "state=\"blank\"}[10m]))",
		Why:  "nuclei's blank ratio is near 100% by design, so counting it fires the must-fix coverage alert permanently",
	},
	{
		Guard: "TestRulesHeaderNamesEveryCriticalRule", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "except the two\n# outage rules, GraphServeNotReady and GraphWorkerOrScannerNotReady, which are\n",
		New:  "except the one\n# outage rule, GraphServeNotReady, which is\n",
		Why:  "an operator wiring Alertmanager routes from the header leaves a critical rule off the on-call route",
	},
	{
		Guard: "TestNoAbsentFeedAlertTargetsAFeedOffByDefault", Pkg: "./internal/jobs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "feed=\"epss\"})\n        for: 26h",
		New:  "feed=\"epss\"})\n          or absent(graph_feed_last_success_timestamp_seconds{namespace=\"__NAMESPACE__\", component=\"worker\", feed=\"scc\"})\n        for: 26h",
		Why:  "the always-rendered never-refreshed alert waits for the SCC feed, which runs only with config.sccOrgId set, so it fires forever on every install without SCC",
	},
	{
		Guard: "TestEveryGraphContainerFollowsPullPolicy", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/deployment-serve.yaml",
		Old:  "          imagePullPolicy: {{ .Values.image.pullPolicy }}\n          args: [\"migrate\"]",
		New:  "          args: [\"migrate\"]",
		Why:  "with pullPolicy Always on a moving tag, migrate runs the node's cached build while serve pulls the new one, so new serve code starts on an unmigrated schema",
	},

	// ── graph edge freshness / registry ─────────────────────────────────
	{
		Guard: "TestDanglingBudgetAlertReadsTheWorkerVerdict", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "max_over_time(graph_engine_edge_dangling_over_budget{namespace=\"__NAMESPACE__\", component=\"worker\"}[30m])) > 0",
		New:  "max_over_time(graph_engine_edge_type_rows{namespace=\"__NAMESPACE__\", component=\"worker\", outcome=\"endpoint_expired\"}[30m])) > 0",
		Why: "alarming on endpoint_expired is the permanently-firing alarm this rule set already had to un-break once: " +
			"absent rows are dominated by edges to pods dead past the liveness cut, " +
			"and re-deriving the per-type budget in PromQL puts a second copy of a declared graphschema number in a dashboard",
	},
	{
		Guard: "TestExpiredShareStepAlertReadsTheWorkerVerdict", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "max_over_time(graph_engine_edge_expired_share_step_change{namespace=\"__NAMESPACE__\", component=\"worker\"}[30m])) > 0",
		New:  "max_over_time(graph_engine_edge_type_rows{namespace=\"__NAMESPACE__\", component=\"worker\", outcome=\"endpoint_expired\"}[30m])) > 0",
		Why: "alarming on a LEVEL of endpoint_expired instead of the worker's step-change verdict is exactly the " +
			"permanently-firing shape this alert exists to avoid — endpoint_expired sits near 100% of some edge " +
			"types' drops by design, and re-deriving the per-type step budget in PromQL puts a second copy of a " +
			"declared graphschema number (ExpiredShareStepBudget) in a dashboard",
	},
	{
		Guard: "TestAlertRulesWrapInstantVectorsAgainstRestartGap", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "max by (namespace, edge_type) (max_over_time(graph_engine_edge_type_rows{namespace=\"__NAMESPACE__\", component=\"worker\", outcome=\"label_mismatch\"}[30m])) > 0",
		New:  "max by (namespace, edge_type) (graph_engine_edge_type_rows{namespace=\"__NAMESPACE__\", component=\"worker\", outcome=\"label_mismatch\"}) > 0",
		Why: "an unwrapped instant-vector comparison on a component=\"worker\" gauge with for: >= 30m has its pending " +
			"clock silently reset by every routine graph-worker redeploy (replicas:1, maxSurge:0 — a genuine total " +
			"scrape gap), the same class an earlier fix only partially closed",
	},
	{
		Guard: "TestEngineColdStartGatedAlertsUseWidenedWindow", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "max_over_time(graph_engine_identity_zero_hop{namespace=\"__NAMESPACE__\", component=\"worker\"}[30m])) > 0",
		New:  "max_over_time(graph_engine_identity_zero_hop{namespace=\"__NAMESPACE__\", component=\"worker\"}[10m])) > 0",
		Why: "graph_engine_identity_zero_hop is absent, not zero, until the worker's first the graph engine build completes " +
			"after a restart, which can take tens of minutes on a cold start under ClickHouse pressure. Narrowing the " +
			"window back to the file's 10m default doesn't bridge that gap, it just moves the restart-gap bug " +
			"this whole change exists to fix from \"pending clock resets\" to \"window closes empty\"",
	},
	{
		Guard: "TestGraphEdgesReadersApplyFreshness", Pkg: "./internal/graphschema",
		File: "internal/app/finding/risk.go",
		Old:  "WHERE e.edge_type = 'runs_package' AND ` + graphschema.EdgeFreshnessCond + `\n",
		New:  "WHERE e.edge_type = 'runs_package'\n",
		Why: "a graph_edges reader that drops the freshness filter resurrects topology that no longer exists " +
			"(edges are never deleted, only left un-restamped until TTL)",
	},
	{
		Guard: "TestFrontendVMTypesMatch", Pkg: "./internal/app/asset",
		File: "internal/app/asset/packages_of.go",
		Old:  "\"azure_vm\": true, \"oci_instance\": true,",
		New:  "\"azure_vm\": true,",
		Why: "a VM type the backend rolls package findings up for but the page does not ask about shows no " +
			"findings card for that host, so its package findings are never shown",
	},
	{
		Guard: "TestPublicManagedProducersAreListed", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/domain.go",
		Old:  "\t\tcase \"oci_instance\":\n",
		New:  "\t\tcase \"oci_instance\", \"oci_load_balancer\":\n",
		Why: "a new publicManaged producer type that the tier test does not list can emit an exposure " +
			"with no explicit tier and nothing would notice",
	},
	{
		Guard: "TestExposureProducerTypesAreDeclaredEvaluated", Pkg: "./internal/app/correlate",
		File: "internal/graphschema/exposure.go",
		Old:  "\t\"azure_sql_database\", \"azure_function\",\n",
		New:  "\n",
		Why: "a type an exposure producer reads but the evaluated set omits is never recomputed by a targeted " +
			"sync, and the asset API would report it exposure-free after a sweep that never looked",
	},
	{
		Guard: "TestWriteStampIsTakenInsideTheBatchCallback", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "\t\terr := r.ch.Batch(ctx, insertEdges, func(b driver.Batch) error {\n\t\t\tnow := r.writeStamp()\n",
		New:  "\t\tnow := r.writeStamp()\n\t\terr := r.ch.Batch(ctx, insertEdges, func(b driver.Batch) error {\n",
		Why: "an edge chunk stamped before it waits for the ClickHouse semaphore can be minutes older than its insert, " +
			"and the exposure none answer reads that stamp as written before the sweep's view",
	},
	{
		Guard: "TestRegistryConsistency", Pkg: "./internal/graphschema",
		File: "internal/graphschema/graphschema.go",
		Old:  "{Name: \"ContainsData\", From: NodeAsset, To: NodeDataClass, Loaded: true,",
		New:  "{Name: \"ContainsData\", From: NodeAsset, To: NodeDataClass, Loaded: false,",
		Why:  "a synced edge type feeding an unloaded rel with no DropReason is the silent drop the registry gate exists to make impossible",
	},
	{
		Guard: "TestRegistryConsistency", Pkg: "./internal/graphschema",
		File: "internal/graphschema/graphschema.go",
		Old:  "{Type: \"can_assume\", Rel: \"CanAssume\", Tier: TierCritical, Reach: true, Weight: 0.8, Dir: DirBoth,",
		New:  "{Type: \"can_assume\", Rel: \"CanAssume\", Tier: TierCritical, Reach: true, Weight: 0.8, Dir: DirForward,",
		Why: "can_assume is a capability edge: risk score is blast radius, so the principal must inherit the " +
			"privilege of the role it can assume. Declaring it forward credits the admin role at the END of a " +
			"privesc chain and leaves the weakly-held role at the start — the remediation target — unelevated",
	},
	{
		Guard: "TestClaimEdgeTypesAreNeverWalked", Pkg: "./internal/graphschema",
		File: "internal/graphschema/graphschema.go",
		Old:  "{Type: \"claims_identity\", Tier: TierUnsynced, Claim: true, Dir: DirForward,",
		New:  "{Type: \"claims_identity\", Tier: TierUnsynced, Weight: defaultWeight, Dir: DirForward,",
		Why: "an annotation the role's trust policy refuses is not an identity the workload runs as: registered as an " +
			"ordinary edge type it is walked forward by the blast radius and carries a risk weight",
	},
	{
		Guard: "TestExecutesAs_RefusedClaimIsNotReachableThroughTheServiceAccount", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/executes_as.go",
		Old:  "\t\t\t\t\tedgeType = EdgeClaimsIdentity\n",
		New:  "\t\t\t\t\tedgeType = EdgeExecutesAs\n",
		Why: "a ServiceAccount in dev annotated with a prod-admin role that admits only prod:admin must not put that " +
			"role within reach: emitted as executes_as, the refused claim is a Reach edge like a confirmed one",
	},
	{
		Guard: "TestBFSRiskDoesNotFlowBackwards", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/bfs.go",
		Old: "\t\tswitch graphschema.DirectionFor(e.EdgeType) {\n" +
			"\t\tcase graphschema.DirForward:\n",
		New: "\t\tswitch graphschema.DirBoth {\n" +
			"\t\tcase graphschema.DirForward:\n",
		Why: "indexing both ends of every edge is the shipped defect: an asset inherited risk from principals and " +
			"resources that cannot reach it (a role raised the instances attached to it, an account hub handed its " +
			"worst asset's score to every sibling), and the post-BFS score drives enrich → must-fix → respond",
	},
	{
		// Same mutation as the row above, verified separately: this guard derives
		// the expected adjacency for every registered type from DirectionFor, so it
		// catches a buildAdjIndex that stops honouring the registry — but NOT a
		// broken DirectionFor, since both sides would move together. The row above,
		// which hardcodes can_assume, is the half that covers that.
		Guard: "TestBuildAdjIndexHonoursRegistryDirections", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/bfs.go",
		Old: "\t\tswitch graphschema.DirectionFor(e.EdgeType) {\n" +
			"\t\tcase graphschema.DirForward:\n",
		New: "\t\tswitch graphschema.DirBoth {\n" +
			"\t\tcase graphschema.DirForward:\n",
		Why: "the index must stay derived from the registry: a declared direction that buildAdjIndex ignores is " +
			"the declare-once-derive-everywhere principle failing in the one consumer whose output feeds automated action",
	},
	{
		Guard: "TestReachAndInheritTypesAreCritical", Pkg: "./internal/graphschema",
		File: "internal/graphschema/graphschema.go",
		Old:  "{Type: \"runs_image\", Rel: \"RunsImage\", Tier: TierCritical, Inherit: true,",
		New:  "{Type: \"runs_image\", Rel: \"RunsImage\", Tier: TierBulk, Inherit: true,",
		Why: "an Inherit type in the capped bulk tier is starved to zero rows by the shared 500k LIMIT after ORDER BY edge_type — " +
			"exactly the earlier defect that emptied inheritAdj and disabled every containment demotion",
	},
	{
		Guard: "TestRegistryDerivationsMatchLegacy", Pkg: "./internal/app/graphstore",
		File: "internal/graphschema/graphschema.go",
		Old:  "{Type: \"runs_container\", Rel: \"RunsContainer\", Tier: TierCritical, Inherit: true,",
		New:  "{Type: \"runs_container\", Rel: \"RunsContainer\", Tier: TierBulk, Inherit: true,",
		Why:  "a registry edit that changes what the graph engine loads/traverses must break the conscious pin, not slide through",
	},
	// The label-promotion class guard, and the guard on ITS input. The class has
	// recurred repeatedly, including with the class guard already in the tree,
	// because the guard only checks the triples it is handed. So both
	// halves are catalogued: the assertion, and the completeness of its input.
	{
		Guard: "TestProducerEdgeLabelsMatchRelTables", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/repo.go",
		// One tab, not two: the reroute chain moved from inside buildEdgeRows loop
		// into relTableForEdge when the streaming CSV writer needed to share it.
		Old: "\t} else if e.EdgeType == \"federated_access\" && NodeLabelFor(e.SrcType) == NodeAsset {\n",
		New: "\t} else if e.EdgeType == \"federated_access\" && NodeLabelFor(e.SrcType) == \"NeverMatches\" {\n",
		Why: "removing a reroute sends a producer's rows to a rel table whose declared endpoints do not match the " +
			"labels those asset types promote to — the graph engine discards every one with no error, no warning and no metric",
	},
	{
		Guard: "TestProducerEdgesCoverEveryLoadedEdgeType", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/producer_label_test.go",
		Old: "\t{\"member_of\", \"human_identity\", \"sso_group\", \"collect/okta/okta.go:127\"},\n" +
			"\t{\"member_of\", \"sso_group\", \"sso_group\", \"collect/okta/okta.go:202\"},\n",
		New: "",
		Why: "an edge type absent from producerEdges is never label-checked at all — the hole that lets the class " +
			"recur with the class guard already in place",
		MutatesTest: true,
	},
	{
		Guard: "TestExportJSONIsFresh", Pkg: "./internal/graphschema",
		File: "frontend/src/generated/graph-schema.json",
		Old:  "\"runs_image\"",
		New:  "\"runs_imagez\"",
		Why:  "the committed frontend derivation drifting from the registry — a frontend reading a stale edge-type set, silently",
	},
	{
		Guard: "TestStarterRules_ParseAndMatchSyntheticSamples", Pkg: "./internal/scanner/contentscan",
		File: "docs/malware-rules/cryptominers.yar",
		Old:  "    3 of them\n",
		New:  "    1 of them\n",
		Why:  "the option-vocabulary rule fires on a single common word, so any document that mentions an algorithm is reported as malware",
	},
	{
		Guard: "TestStarterRules_SurfaceAsMalwareHits", Pkg: "./internal/scanner/contentscan",
		File: "docs/malware-rules/cryptominers.yar",
		Old:  "$pools and $stratum and (",
		New:  "$pools and $rig and (",
		Why:  "a pool configuration rule that can no longer match the configuration it describes, so a miner's config file reads as clean",
	},
	{
		Guard: "TestAttackCoveragePageIsCurrent", Pkg: "./cmd/attack-gen",
		File: "docs/attack-coverage.md",
		Old:  "\n### `T1530` Data from Cloud Storage\n",
		New:  "\n### `T1530` Data from Cloud Storages\n",
		Why:  "the ATT&CK coverage page drifting from the mapping — a page that names a technique or check the mapping no longer holds",
	},
	{
		Guard: "TestMarkdownDocIsCurrent", Pkg: "./internal/graphschema",
		File: "docs/graph-schema.md",
		Old:  "\n### IamRole\n",
		New:  "\n### IamRoles\n",
		Why:  "the human schema reference drifting from the registry agents read — a doc that names a label the graph lacks",
	},
	{
		Guard: "TestExportExamplesJSONIsFresh", Pkg: "./internal/graphschema",
		File: "frontend/src/generated/cypher-examples.json",
		Old:  "\"id\": \"iam-roles-owner\"",
		New:  "\"id\": \"iam-roles-owner-stale\"",
		Why:  "the console's example library drifting from the catalogue agents are shown — two copies that disagree, silently",
	},
	{
		Guard: "TestExportBandsJSONIsFresh", Pkg: "./internal/app/enrich",
		File: "frontend/src/generated/score-bands.json",
		Old:  "\"min_score\": 50",
		New:  "\"min_score\": 31",
		Why:  "the frontend's band boundaries drifting from enrich's thresholds — a finding the server bands monitor shown and filtered as medium",
	},

	// ── CSPM benchmark matrix (ADR 090) ─────────────────────────────────
	{
		Guard: "TestPublishedCatalogueIsCurrent", Pkg: "./internal/checks/coveragedoc",
		File: "docs/benchmarks.json",
		Old:  `"schema_version": 1`,
		New:  `"schema_version": 2`,
		Why:  "a published catalogue changing independently of the generator",
	},
	{
		Guard: "TestCoverageDocIsCurrent", Pkg: "./internal/checks/coveragedoc",
		File: "docs/cspm-coverage.md",
		Old:  "| CIS Kubernetes Benchmark | 2.1.0 |",
		New:  "| CIS Kubernetes Benchmark | 2.0.0 |",
		Why:  "the published coverage document drifting from the matrices it claims to render",
	},
	// ── reasoning eval golden sets (ADR 038) ────────────────────────────
	{
		Guard: "TestGoldenSetSizesMatchDocs", Pkg: "./internal/reason",
		File: "docs/capabilities.md",
		Old:  "The adjudicator set (8 cases)",
		New:  "The adjudicator set (10 cases)",
		Why:  "the docs stating a golden set larger than the one the code runs, the only quantitative claim it makes about LLM judgement",
	},
	// ── benchmark freshness and framework rollup (ADR 092, 093) ─────────
	{
		Guard: "TestMatricesMatchUpstreamSnapshot", Pkg: "./internal/checks/benchmarks",
		File: "internal/checks/benchmarks/testdata/sources/acknowledged.yaml",
		Old:  "    \"5.10.4\": \"In kube-bench gke-1.9.0 only. The matrix pins CIS GKE 2.0.0 (IDs from Tenable's audit listing, ADR 090), which kube-bench does not publish yet.\"\n",
		New:  "",
		Why:  "an upstream control the matrix has no row for going unexplained — coverage drift hiding instead of failing CI",
	},
	{
		Guard: "TestFrameworkFilesAreCanonical", Pkg: "./internal/checks/frameworks",
		File: "internal/checks/frameworks/nist_800_53_r5.yaml",
		Old:  "{id: \"AC-2\", title:",
		New:  "{id: \"AC-2\",  title:",
		Why:  "a hand edit to a generated mapping file that the next regeneration would silently revert",
	},
	{
		Guard: "TestRollupRequirement", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_requirements.go",
		Old:  "st.UnjoinedSourceChecks > 0 || evaluated == 0:",
		New:  "st.UnjoinedSourceChecks > 0:",
		Why:  "a requirement with nothing evaluated (no inventory) reading as passing — absence of findings over nothing looked at counted as compliance",
	},
	{
		Guard: "TestControlState", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service.go",
		Old:  "if ev.evaluated[id] && !ev.stale[id] {",
		New:  "if ev.evaluated[id] {",
		Why:  "a control passing on inventory its cloud's stale or partially failing connector can no longer vouch for",
	},
	{
		Guard: "TestControlState", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service.go",
		Old:  "case inScope == 0 && len(c.CheckIDs) > 0:",
		New:  "case n == 0 && len(c.CheckIDs) > 0:",
		Why:  "an in-scope control nothing could assess (a stale cloud, unread evidence) filed as out of scope, so the gap it is disappears from view",
	},
	{
		Guard: "TestCompute_OptInFrameworksAreOffByDefault", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service.go",
		Old:  "return slices.Contains(s.optIn, fw)",
		New:  "return true",
		Why:  "a control tagged and rolled up under HIPAA or PCI-DSS on an estate nobody said holds PHI or cardholder data",
	},
	{
		Guard: "TestCompute_IntendedExceptionSetsAResourceAside", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_exceptions.go",
		Old:  "		if e.Expired(now) {\n			continue\n		}",
		New:  "		if e.Expired(now) && false {\n			continue\n		}",
		Why:  "an intended exception that has expired still setting its resource aside, so a control nobody re-reviewed keeps not failing",
	},
	{
		Guard: "TestCompute_IntendedExceptionSetsAResourceAside", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_exceptions.go",
		Old:  "unnamed := !read || cr.Unnamed || len(cr.Resources) == 0",
		New:  "unnamed := !read || len(cr.Resources) == 0",
		Why:  "a control passing once its named resources are marked intended while a finding naming no resource still fails it",
	},
	{
		Guard: "TestMarkIntended", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_exceptions.go",
		Old:  "	if !slices.Contains(sets[checkID].Resources, resourceID) {",
		New:  "	if !slices.Contains(sets[checkID].Resources, resourceID) && false {",
		Why:  "an exception made for a resource the check does not fail on, set aside in advance for whatever later lands on it",
	},
	{
		Guard: "TestCompute_AnExceptionCoversOneCheck", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_exceptions.go",
		Old:  "			if _, set := exc[id][r]; set {",
		New:  "			set := false\n			for _, m := range exc {\n				_, in := m[r]\n				set = set || in\n			}\n			if set {",
		Why:  "an exception marked for one check (public-read) also hiding a later, different failure (public-write) of the same resource",
	},
	{
		Guard: "TestControlResources", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_drilldown.go",
		Old:  "f := finding.Filter{CheckID: checkID, SortByScore: true, LiveOnly: true, Limit: limit, Cursor: cursor}",
		New:  "f := finding.Filter{CheckID: checkID, SortByScore: true, Limit: limit, Cursor: cursor}",
		Why:  "a control's drill-down listing the repository that declares a resource, or a resource verified gone, as a failing resource the control's state never counted",
	},
	{
		Guard: "TestControlResources", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_drilldown.go",
		Old:  "fc.Resources, fc.ResourcesKnown, fc.Intended = ce.remaining[checkID], !ce.unknown[checkID], ce.intendedByCheck[checkID]",
		New:  "fc.Resources, fc.ResourcesKnown, fc.Intended = ev.byCheck[checkID].Resources, !ce.unknown[checkID], ce.intendedByCheck[checkID]",
		Why:  "the drill-down counting resources an exception sets aside that the control's own count leaves out, so the two surfaces disagree",
	},
	{
		Guard: "TestListKeysQueryLiveOnly", Pkg: "./internal/app/finding",
		File: "internal/app/finding/repo.go",
		Old:  "		baseConds = append(baseConds, \"f.source != '\"+SourceIaC+\"'\")\n",
		New:  "",
		Why:  "a live-only finding list (the compliance drill-down) serving IaC declarations as failing resources",
	},
	{
		Guard: "TestPageRequirements_FailingFirstSurvivesAStateChange", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/handler_paging.go",
		Old:  "return r > rank || r == rank && pos[reqs[i].ID] > at",
		New:  "return r+rank >= 0 && i > at",
		Why:  "a failing-first page skipping a requirement because one served earlier changed state and shifted the re-sorted list",
	},
	{
		Guard: "TestCoverageResponse_MapsEveryFieldAndKeepsListsLists", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/handler_exceptions.go",
		Old:  "	if showCreators {\n		r.CreatedBy = e.CreatedBy",
		New:  "	if true {\n		r.CreatedBy = e.CreatedBy",
		Why:  "an API key, an agent over MCP or the chat reading the email of the person who made an exception",
	},
	{
		Guard: "TestControlResources", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_drilldown.go",
		Old:  "	chk, ok := s.registry.ByID(fnd.CheckID)\n	if !ok || !known {\n		return out\n	}",
		New:  "	if true {\n		return out\n	}\n	chk, ok := s.registry.ByID(fnd.CheckID)\n	if !ok || !known {\n		return out\n	}",
		Why:  "a failing resource shown with only the check's title, never the inventory values (the open ingress rule) that fail it",
	},
	{
		Guard: "TestCompute_UnassessedChecksSayWhatIsMissing", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service.go",
		Old:  "		if ev.evaluated[id] {\n			u.Reason = GapStaleCloud\n		}",
		New:  "",
		Why:  "a check withheld only by a stale cloud reported as missing evidence, sending a person to fix permissions that are fine",
	},
	{
		Guard: "TestCompute_FailingControlsNameTheirChecksAndResources", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_exceptions.go",
		Old:  "ce.failing[id], ce.remaining[id], ce.unknown[id] = true, rc.Resources, !read || rc.Unnamed || rc.Resources == 0",
		New:  "ce.failing[id], ce.remaining[id], ce.unknown[id] = true, rc.Resources, !read",
		Why:  "a failing check whose findings name no resource reported as failing on zero resources",
	},
	{
		Guard: "TestCompute_StaleCloudEvidenceIsNotPassing", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service.go",
		Old:  "ev.provider[id], ev.stale[id] = string(p), ce.Stale",
		New:  "ev.provider[id], ev.stale[id] = string(p), ce.Stale && false",
		Why:  "the default get_compliance ignoring cloud evidence health, so a stale AWS estate reads CIS-AWS-2.1 as passing while the framework view reports aws stale",
	},
	{
		Guard: "TestCloudEvidence", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_evidence.go",
		Old:  "\tconnector.TypeDemo: {\"aws\", \"github\"},\n",
		New:  "\tconnector.TypeDemo: {\"aws\"},\n",
		Why:  "inventory a configured connector refreshes reading as unrefreshed, so its controls can never be assessed",
	},
	{
		Guard: "TestCSVSafe", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/handler.go",
		Old:  "strings.ContainsRune(\"=+-@\\t\\r\", rune(s[0]))",
		New:  "strings.ContainsRune(\"=@\", rune(s[0]))",
		Why:  "an auditor CSV cell starting with + - tab or CR evaluated as a formula when opened in a spreadsheet",
	},
	{
		Guard: "TestRollupPartialMappingIsNeverPassing", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_requirements.go",
		Old:  "len(st.UnevaluatedChecks) > 0 || st.UnjoinedSourceChecks > 0 ||",
		New:  "len(st.UnevaluatedChecks) > 0 ||",
		Why:  "a requirement passing on the fraction of its source evidence graph happens to have controls for",
	},
	{
		Guard: "TestFrameworkRollupPartialEvidenceIsUnknown", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_requirements.go",
		Old:  "\t\tif !chk.Evaluable(a) {\n\t\t\treturn evUnevaluated\n\t\t}\n\t\tev = evEvaluated",
		New:  "\t\tif chk.Evaluable(a) {\n\t\t\treturn evEvaluated\n\t\t}\n\t\tev = evUnevaluated",
		Why:  "one evaluable sample vouching for live assets of the same type that were never observed",
	},
	{
		Guard: "TestBenchmarkMatricesAreWellFormed", Pkg: "./internal/checks",
		File: "internal/checks/benchmarks/cis_aws_foundations_v7.1.0.yaml",
		Old:  "check_ids: [aws-ec2-no-iam-role]",
		New:  "check_ids: [aws-ec2-no-iam-rolez]",
		Why:  "a control claiming coverage from a check ID the registry does not have — a renamed check leaving coverage nothing provides",
	},
	{
		Guard: "TestCISControlsAgreeWithBenchmarkMatrix", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/domain.go",
		Old:  "\"CIS-AWS-4.1\": fwExposureNoCIS",
		New:  "\"CIS-AWS-4.1\": fwExposure",
		Why:  "a compliance control rolling up under CIS for a check (EC2 public IP) that no CIS AWS recommendation is evidenced by",
	},

	// ── reachability: the exposure tier ─────────────────────────────────
	//
	// Two guards, two opposite failure modes, one property. `possible` grades how
	// well an exposure is PROVEN; previously it decided whether the
	// exposed_to_internet edge was written at all, so every serverless entry point
	// whose collector cannot prove unauthenticated access sat at infinite distance
	// from the internet with its whole downstream subtree. The fix has to keep
	// pulling in both directions at once: the edge must exist (or the BFS is blind
	// again) and it must not read as observed exposure (or every unproven cloud function
	// starts asserting one).
	{
		Guard: "TestInternetHopsSeedTier", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/reach.go",
		Old:  "const possibleSeedDepth = 1",
		New:  "const possibleSeedDepth = 0",
		Why: "collapsing the tiers at the seed: an unproven, authorizer-gated entry point gets the same +18 " +
			"direct-exposure weight as an observed open path, which floods the page band with inference",
	},
	// The fidelity gate. Both guards exist to catch the SAME defect — a gate
	// that notices a degraded load set and publishes it anyway — from the two sides it
	// can regress from, so they share one mutation, which the harness applies and
	// verifies once per guard. Deleting the return is not a hypothetical shape: it is
	// what asset.AllEdgesForSync once did (set BulkPassFailed, log a warning,
	// carry on) when ClickHouse ran out of memory, publishing a graph missing a
	// large share of its edges and nodes while graph_engine_reach_complete read 1.
	{
		Guard: "TestSyncFromSources_AbandonsADegradedRebuild", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_sync.go",
		Old:  "\t\treturn fmt.Errorf(\"SyncFromSources: %w: %s\", ErrRebuildRefused, verdict.Reason)\n",
		New:  "\t\t_ = verdict.Reason // logged and continued\n",
		Why: "the gate degrades to a log line: the refusal branch falls through and the candidate is built, " +
			"swapped in and snapshotted, which is the failure itself — off-side build plus atomic swap is " +
			"only a safety property if something actually throws the candidate away",
	},
	{
		Guard: "TestFidelityGateAbandonsBeforeAnySideEffect", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_sync.go",
		Old:  "\t\treturn fmt.Errorf(\"SyncFromSources: %w: %s\", ErrRebuildRefused, verdict.Reason)\n",
		New:  "\t\t_ = verdict.Reason // logged and continued\n",
		Why: "same defect from the source side: with no return, every publishing side effect below the gate " +
			"runs on a load set the gate just rejected, and the correlate job reports success",
	},
	{
		Guard: "TestNodeRowsExposedIsConfirmedOnly", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/node_rows.go",
		Old: "\t\tif asset.ExposureEdgeTier(e.Properties) != asset.PublicAccessConfirmed {\n" +
			"\t\t\tcontinue\n\t\t}\n",
		New: "",
		Why: "the possible tier asserting observed exposure: `exposed` labels the node in the UI and " +
			"is the independent witness the adjudicator corroborates a demotion against",
	},
	{
		Guard: "TestToxicCombo_JoinsReachableWorkloadToItsIdentity", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/reach.go",
		Old:  "\ts.ToxicCombo = o.toxicCombo(id, rollup)\n",
		New:  "\ts.ToxicCombo = s.Exposed && s.PrivescCount > 0\n",
		Why: "the original defect: both halves read off one node, but privesc lands on the principal and " +
			"exposure never does, so the flag is 0 on every node and every `toxic_combo = 1` query is empty",
	},
	{
		Guard: "TestToxicCombo_JoinsReachableWorkloadToItsIdentity", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/toxic_combo.go",
		Old:  "\t\tif h, ok := hops[e.SrcID]; !ok || h < 0 || h > toxicMaxHops {\n",
		New:  "\t\tif h, ok := hops[e.SrcID]; !ok || h != 0 {\n",
		Why: "the workload half narrowed back to direct exposure: the pods behind ingress → service and the " +
			"ECS services behind a load balancer, the workloads that actually run as roles, never qualify",
	},
	{
		Guard: "TestToxicCombo_JoinsReachableWorkloadToItsIdentity", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/toxic_combo.go",
		Old:  "\t\t\tsaHop[e.SrcID] = append(saHop[e.SrcID], e.DstID)\n\t\t\tcontinue\n",
		New:  "\t\t\tsaHop[e.SrcID] = append(saHop[e.SrcID], e.DstID)\n",
		Why:  "a reachable ServiceAccount becomes a candidate itself, so the identity carries the flag its pod should",
	},
	{
		Guard: "TestToxicCombo_CypherAndSignalRefresh", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_signal_delta.go",
		Old:  "\t\t\tov.toxicCombo(id, s.lastSignals) == toxic {\n",
		New:  "\t\t\ttrue {\n",
		Why: "a role gaining or losing its privesc path rewrites only the role's row; the workloads that run " +
			"as it keep serving the previous toxic_combo until the next full rebuild",
	},
	{
		Guard: "TestToxicCombo_CypherAndSignalRefresh", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_signal_delta.go",
		Old:  "\t\t\tif !inCurrent && !inLast {\n",
		New:  "\t\t\tif false && !inCurrent && !inLast {\n",
		Why: "a reachable workload with no rollup row of its own is never revisited when its role gains a " +
			"privesc path, so the graph engine keeps serving toxic_combo = 0 on it",
	},
	{
		Guard: "TestToxicCombo_CypherAndSignalRefresh", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_signal_delta.go",
		Old:  "\t\tif s.lastSignals[id] == current[id] && ov.toxicCombo(id, s.lastSignals) != ov.toxicCombo(id, current) {\n",
		New:  "\t\tif false && s.lastSignals[id] == current[id] && ov.toxicCombo(id, s.lastSignals) != ov.toxicCombo(id, current) {\n",
		Why: "The graph engine is rewritten but the signal cache NodeSignals serves keeps the old toxic_combo for every " +
			"workload whose own rollup row did not change",
	},
	{
		Guard: "TestInternetReachability_ManagedPublic", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/domain.go",
		Old: "\t\t\t// since nothing counts an edge that was never created.\n" +
			"\t\t\tif a.Metadata[\"public\"] == \"true\" {",
		New: "\t\t\t// since nothing counts an edge that was never created.\n" +
			"\t\t\tif a.Metadata[\"public_access\"] == asset.PublicAccessPossible {\n\t\t\t\tbreak\n\t\t\t}\n\t\t\tif a.Metadata[\"public\"] == \"true\" {",
		Why: "restoring the original defect — a scoring tier governing graph construction, so a real share of " +
			"api_gateway, lambda_function and cloud_function assets get no BFS seed and the loss is invisible downstream",
	},
	{
		Guard: "TestInternetReachability_AWSDualStackPerFamily", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/secgroups.go",
		Old:  "if !cidrset.Cover(cidrset.Parse(r.CIDRs), world) || !checks.PortAddressed(r.Protocol) {",
		New:  "if !cidrset.CoversWorld(r.CIDRs) || !checks.PortAddressed(r.Protocol) {",
		Why:  "a rule open only to ::/0 marks an instance's IPv4 address confirmed internet-exposed",
	},
	{
		Guard: "TestSecurityGroupAllows_SelfReferenceIsASelfLoop", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/secgroups.go",
		Old:  "\t\t\t\tif ref == \"\" {\n",
		New:  "\t\t\t\tif ref == \"\" || ref == sg.ID {\n",
		Why:  "a self-referencing rule, the one rule that lets an SG's members reach each other, is dropped",
	},
	{
		Guard: "TestInternetReachability_AzureUnreadNSGOrSKU", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/azure_nsg.go",
		Old:  "\tcase \"standard\", \"standardv2\":\n",
		New:  "\tcase \"standard\", \"standardv2\", \"\":\n",
		Why:  "a public NIC with no NSG and an unread public IP SKU reads as closed rather than possibly exposed",
	},
	{
		Guard: "TestInternetReachability_AzureUnreadNSGOrSKU", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/azure_nsg.go",
		Old:  "\t\tif !ok {\n\t\t\tunknown = true\n",
		New:  "\t\tif !ok {\n",
		Why:  "an NSG missing from the view reads as absent, so what the read NSGs leave open is reported as confirmed",
	},

	// ── collect: the deletion signal's completeness claim ───────────────
	{
		Guard: "TestCompletedEnumerationsHaveASingleWriter", Pkg: "./internal/collect",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\tresult.MarkComplete(region+\"/\"+family, types, n)",
		New: "\t\tresult.CompletedEnumerations = append(result.CompletedEnumerations,\n" +
			"\t\t\tcollect.ScopeEnumeration{Scope: region + \"/\" + family, Types: types, Count: n})",
		Why: "a hand-rolled append bypasses MarkComplete's validation, so an empty scope key or an unenumerated " +
			"type can be recorded as proven coverage — the one input a future enforce mode would delete real inventory on",
	},

	// ── correlate: the load/scan seam ───────────────────────────────────
	{
		Guard: "TestCorrelationTypesCoverEveryRuleAndGraphSwitch", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo.go",
		Old:  "\t\"aws_scp_set\",\n",
		New:  "",
		Why: "a type NewGraph indexes but correlationTypes never loads: the index is always empty and nothing errors — " +
			"how the org-level cap was silently never applied",
	},
	{
		Guard: "TestRulesDeclareTheTypesTheyReadFromTheGraph", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/iam_permissions.go",
		Old:  "return []string{\"iam_role\", \"iam_user\", \"gcp_service_account\", \"aws_scp_set\"}",
		New:  "return []string{\"iam_role\", \"iam_user\", \"gcp_service_account\"}",
		Why:  "a rule that READS a type through the Graph without DECLARING it gets an empty index on every PartialCorrelate and silently drops that cap",
	},
	{
		Guard: "TestAllRulesListIsComplete", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/correlation_types_test.go",
		Old:  "\tHumanIdentityFederation{},\n",
		New:  "",
		Why: "allRules is the hand-maintained list every other correlate guard is built on; " +
			"an omission makes those guards pass vacuously",
		MutatesTest: true,
	},
	{
		Guard: "TestCorrelateScanOrderMatchesSelectOrder", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo_view_query.go",
		Old:  "tuple(name,type,account_id,public_ip,private_ip,domain,tags,",
		New:  "tuple(type,name,account_id,public_ip,private_ip,domain,tags,",
		Why:  "tuple position and scan position must agree; same-typed swaps silently corrupt matching fields",
	},
	{
		Guard: "TestCorrelateSeedSelectMatchesScanOrder", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo.go",
		Old:  "const loadByIDs = `SELECT id, argMax(type, synced_at), argMax(account_id, synced_at)",
		New:  "const loadByIDs = `SELECT id, argMax(account_id, synced_at), argMax(type, synced_at)",
		Why:  "activation seed scan is positional; swapping type and account silently changes rule activation",
	},

	// ── River job routing ───────────────────────────────────────────────
	{
		Guard: "TestChartScheduleEnvCheckCoversPeriodicConfig", Pkg: "./internal/jobs",
		File: "scripts/check-chart-schedule-env.sh",
		Old:  " INTEL_OSV_DISABLED ",
		New:  " ",
		Why:  "a feed switch missing from the CI env check can be set on one leader-electable pod only, so the feed runs or not by which pod leads",
	},
	{
		Guard: "TestAllJobArgsMatchesDeclaredKinds", Pkg: "./internal/jobs",
		File: "internal/jobs/routing.go",
		Old:  "\t\tOptimizeAssetsArgs{},\n",
		New:  "",
		Why:  "allJobArgs drives the real routing table; a kind missing from it drops out of the routing AND out of every queue guard",
	},
	{
		Guard: "TestEveryJobRoutesToARegisteredQueue", Pkg: "./internal/jobs",
		File: "internal/jobs/optimize.go",
		Old:  "\t\tQueue: queueMaintain,\n",
		New:  "\t\tQueue: \"\",\n",
		Why:  "an empty Queue lands on River's unregistered `default` lane: the job reads as scheduled and nothing ever runs it",
	},
	{
		Guard: "TestEveryKindIsConsumedBySomePod", Pkg: "./internal/jobs",
		File: "internal/jobs/optimize.go",
		Old:  "\t\tQueue: queueMaintain,\n",
		New:  "\t\tQueue: \"\",\n",
		Why:  "the mirror property: a kind no pod consumes strands `available` forever",
	},
	{
		Guard: "TestEachPodOnlyConsumesQueuesItCanWork",
		Pkg:   "./internal/jobs",
		File:  "internal/jobs/diskscan.go",
		Old:   "\t\tQueue:       queueDiskScan,\n",
		New:   "\t\tQueue:       queueEnrich,\n",
		Why:   "River fetches by QUEUE alone: a pod consuming a lane that carries a kind it cannot work locks those jobs and errors them at MaxAttempts 1 instead of leaving them for the pod that can",
	},
	{
		Guard: "TestEveryQueueDeclaresItsConcurrency", Pkg: "./internal/jobs",
		File: "internal/jobs/routing.go",
		Old:  "\tqueueGraph:      graphWorkers,\n",
		New:  "",
		Why:  "an unlisted queue silently takes consumedQueues' fallback of one worker — how splitting a lane changes concurrency nobody chose",
	},
	{
		Guard: "TestHeavyScanLanesAreSerial", Pkg: "./internal/jobs",
		File: "internal/jobs/routing.go",
		Old:  "\tqueueContentScan: heavyScanWorkers,\n",
		New:  "\tqueueContentScan: 4,\n",
		Why:  "a heavy-scan lane above one worker multiplies the memory-bound worker pod's concurrent scan budget past its memory limit",
	},
	{
		Guard: "TestEveryJobKindHasAProducer", Pkg: "./internal/jobs",
		File: "internal/jobs/periodic.go",
		Old:  "\t\t\t\treturn OptimizeAssetsArgs{}, scheduledOn(",
		New:  "\t\t\t\targs := OptimizeAssetsArgs{}\n\t\t\t\treturn args, scheduledOn(",
		Why: "a registered worker with no producer: the code compiles, the queue is consumed, river_job never sees a row, " +
			"and the capability reads as shipped",
	},
	{
		Guard: "TestWorkerWiresEveryJobsDep",
		Pkg:   "./internal/jobs",
		File:  "cmd/graph/worker.go",
		Old:   "\t\tDriftAnalysis: driftAnalysis,\n",
		New:   "",
		Why:   "a Deps field the binary forgets to pass silently disables the worker gated on it — Deps.Profiles was exactly this",
	},
	{
		Guard: "TestOnlyScoreWritersCallRecordDirectly", Pkg: "./internal/jobs",
		File: "internal/jobs/scc.go",
		Old:  "if err := w.findings.RecordObserved(ctx, found); err != nil {",
		New:  "if err := w.findings.Record(ctx, found); err != nil {",
		Why: "a producer that calls Record instead of RecordObserved bypasses carry-forward-enrichment and clobbers " +
			"score/must_fix_class/enriched_at on any re-observation of an existing finding — the exact defect that " +
			"generalizing RecordObserved's carry-forward was meant to close off by construction",
	},
	{
		Guard: "TestAllJobKindsRescuable", Pkg: "./internal/jobs",
		File: "internal/jobs/rescue.go",
		Old:  "\t\trescueEntry[OptimizeAssetsArgs](&OptimizeAssetsWorker{}),\n",
		New:  "",
		Why:  "a kind with no rescue-only registration is permanently DISCARDED by any leader pod that does not work it",
	},

	// ── enrich logic versioning ─────────────────────────────────────────
	{
		Guard: "TestLogicVersionDrivesTheFingerprintPrefix", Pkg: "./internal/app/enrichcache",
		File: "internal/app/enrichcache/fingerprint.go",
		Old:  "\tb.WriteString(LogicVersion)\n\tb.WriteByte('\\n')\n\twriteFingerprintBody(&b, in)",
		New:  "\twriteFingerprintBody(&b, in)",
		Why:  "if Fingerprint stops prefixing with LogicVersion, bumping the version invalidates nothing and the gate keeps serving stale scores",
	},

	// ── must-fix class contract ─────────────────────────────────────────
	{
		Guard: "TestAdjudicationBacklogSQLMirrorsNeedsAdjudication", Pkg: "./internal/app/belief",
		File: "internal/app/belief/repo.go",
		Old:  "AND fe.must_fix_class IN ('', 'elevated', 'routine')",
		New:  "AND fe.must_fix_class IN ('', 'elevated')",
		Why: "an adjudicatable must-fix class missing from the backlog cursor's IN list makes the sweep select " +
			"nothing while the Go gate still says adjudicate — how `routine` (the majority class) would have " +
			"silently emptied the adjudicator's whole population",
	},
	{
		Guard: "TestNoInlineCtxErrCancellationChecks", Pkg: "./internal/app/belief",
		File: "internal/app/belief/sweep.go",
		Old:  "\t\tif isContextCancellation(ctx) {\n\t\t\tres.Deferred += len(sorted) - i\n",
		New:  "\t\tif ctx.Err() != nil {\n\t\t\tres.Deferred += len(sorted) - i\n",
		Why: "a call site checks cancellation inline again, free to drift from the helper " +
			"TestIsContextCancellation pins",
	},
	{
		Guard: "TestEveryCitedTestExists", Pkg: "./internal/guardmutation",
		File: "internal/app/graphstore/sync_phases.go",
		Old:  "unattributed time, which\n// warnIfUnattributed reports.\n",
		New:  "unattributed time, which\n// TestSyncPhasesPartitionTheRebuild bounds.\n",
		Why:  "a comment cites a guard test that does not exist, so a reader believes an invariant is enforced when nothing checks it",
	},
	{
		Guard: "TestConsistencyGateNeverClearsMustFixClass", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/consistency.go",
		Old:  "\t\tres.MustFixClass = MustFixRoutine\n\t\tres.MustFixReason = \"no urgency evidence: the reachability evidence was a category error",
		New:  "\t\tres.MustFixClass = \"\"\n\t\tres.MustFixReason = \"\" // \"no urgency evidence: the reachability evidence was a category error",
		Why: "a gate that CLEARS must_fix_class puts enriched findings back into the \"\" bucket that now means only " +
			"\"never enriched\", re-creating the ambiguity MustFixRoutine exists to remove and poisoning the " +
			"obs.descUnclassified gauge that is supposed to prove it worked",
	},

	// ── HTTP contract ───────────────────────────────────────────────────
	{
		Guard: "TestSpecCoversAllRoutes", Pkg: "./internal/httpsrv",
		File: "internal/httpsrv/server.go",
		Old:  "\tmux.HandleFunc(\"GET /api/assets\", authH.RequireAuth(h.Asset.List))\n",
		New: "\tmux.HandleFunc(\"GET /api/assets\", authH.RequireAuth(h.Asset.List))\n" +
			"\tmux.HandleFunc(\"GET /api/zz-guard-probe\", authH.RequireAuth(h.Asset.List))\n",
		Why: "a route registered but absent from openapi/ — the gap that let ~35 operations escape the contract",
	},

	// ── AWS account-wide settings and identity posture (CSPM round A) ───
	{
		Guard: "TestS3PublicBucketFourFlagTiers", Pkg: "./internal/checks",
		File: "internal/checks/cis.go",
		Old:  `return a.Metadata["public"] == "true" || a.Metadata["bpa_all_enabled"] == "false"`,
		New:  `return a.Metadata["public"] == "true"`,
		Why:  "a bucket whose two neutralizing Block Public Access flags are on but the other two are off reads as compliant, which CIS 3.1.4 and FSBP S3.8 fail",
	},
	{
		Guard: "TestCollectS3Buckets_BPAAllEnabled", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/s3.go",
		Old:  "\tcase own.observed && acct.observed:\n",
		New:  "\tcase own.observed:\n",
		Why:  "an unreadable account-level block may still be a full one, so writing bpa_all_enabled=false from the bucket's settings alone manufactures a finding out of a permission gap",
	},
	{
		Guard: "TestTrailRollupSettings", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/account_settings.go",
		Old:  "\t\tcase \"\":\n\t\t\tunknown = true\n",
		New:  "\t\tcase \"\":\n",
		Why:  "a multi-region trail whose logging status was unreadable would read as not logging, raising 'no CloudTrail' on an account that has one",
	},
	{
		Guard: "TestRoleFullAdminStepsAside", Pkg: "./internal/checks",
		File: "internal/checks/aws_iam_policies.go",
		Old:  " && !dormantAdminRole(a) && !overprivilegedAdminRole(a)",
		New:  " && !dormantAdminRole(a)",
		Why:  "an admin role with Access Advisor evidence would be reported twice, by aws-iam-overprivileged-role and aws-iam-role-full-admin, for one root cause",
	},
	{
		Guard: "TestDateChecksAreUnevaluableWithoutTheirDates", Pkg: "./internal/checks",
		File: "internal/checks/aws_iam_policies.go",
		Old:  "\tAssetType:   \"iam_user\",\n\tTableProbes: dateProbes,\n",
		New:  "\tAssetType:   \"iam_user\",\n",
		Why:  "with no date probe, an unreadable credential report makes the root-use check look evaluated and clean, closing an open root-use finding as fixed",
	},
	{
		Guard: "TestReadRegionSettings", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_settings.go",
		Old:  "\tif len(meta) == 0 {\n",
		New:  "\tif len(meta) < 0 {\n",
		Why:  "a region where every settings read was denied must be a skipped collector, or a region-deny SCP stops being recognised and the region's failures stop flagging the sweep",
	},
	{
		Guard: "TestRegionLedgerSettle", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "\tif l.coreOK {\n",
		New:  "\tif true {\n",
		Why:  "an NXDOMAIN from a region whose core EC2 read failed (DNS firewall, allowlisting proxy) would withdraw the service as not offered and the sweep would report complete",
	},
	{
		Guard: "TestRegionLoopSettlesThroughLedger", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "denied, failures := ledger.settle(len(tasks), regionFailures, tally)\n",
		New:  "denied, failures := regionDenied(len(tasks), regionFailures), regionFailures\n",
		Why:  "the region loop would judge regions by raw task count again, so not-offered services either hide a deny-SCP region or are never withdrawn",
	},
	{
		Guard: "TestEndpointNotFound", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "return errors.As(err, &dnsErr) && dnsErr.IsNotFound &&\n\t\tstrings.EqualFold(strings.TrimSuffix(dnsErr.Name, \".\"), host)",
		New:  "return errors.As(err, &dnsErr) && dnsErr.IsNotFound && strings.EqualFold(\"\", \"\")",
		Why:  "any NXDOMAIN in the error chain — a proxy's own name, a FIPS host that does not exist — would read as the service not being offered",
	},
	{
		Guard: "TestRegionalServiceTasks", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_services.go",
		Old:  "svc.regionLimited && !overridden &&\n\t\t\t\t(errors.Is(",
		New:  "svc.regionLimited && (overridden || !overridden) &&\n\t\t\t\t(errors.Is(",
		Why:  "with a custom, FIPS or dual-stack endpoint the standard host was never dialled, yet its NXDOMAIN would withdraw the service as not offered",
	},
	{
		Guard: "TestRegionalServiceTasks", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_services.go",
		Old:  "if svc.family != \"\" && !partial {",
		New:  "if svc.family != \"\" {",
		Why:  "a run whose sub-listing failed would mark its family complete, so absent resources read as deleted",
	},
	{
		Guard: "TestRegionalServiceTasks", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_services.go",
		Old:  "case err != nil && svc.regionLimited && !overridden &&\n\t\t\t\t(errors.Is(err, errServiceNotSetUp) || endpointNotFound(err, svc.host(region))):",
		New:  "case err != nil && !overridden &&\n\t\t\t\t(errors.Is(err, errServiceNotSetUp) || endpointNotFound(err, svc.host(region))):",
		Why:  "a DNS firewall's NXDOMAIN on an everywhere-service (KMS, RDS, DynamoDB) would withdraw it as not offered: a clean, empty region instead of a partial sweep",
	},
	{
		Guard: "TestEverywhereServicesAreNeverRegionLimited", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_catalogue.go",
		Old:  "{name: \"kms\", host: kmsHost,",
		New:  "{name: \"kms\", regionLimited: true, host: kmsHost,",
		Why:  "KMS runs in every commercial region; marking it region-limited lets a DNS firewall's NXDOMAIN read as no keys",
	},
	{
		Guard: "TestRegionLedgerSettle", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "offered := tasks - len(l.candidates) - l.unprovenTasks",
		New:  "offered := tasks - len(l.candidates)",
		Why:  "an unproven capability task (glue ml transforms) would keep a deny-SCP region from reading as denied, so its sweeps go partial forever",
	},
	{
		Guard: "TestRegionLedgerSettle", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "\t\tlog.FromContext(ctx).Warn().Err(c.err).Str(\"region\", region).Str(\"service\", c.what).Str(\"host\", host).",
		New:  "\t\tlog.FromContext(ctx).Debug().Err(c.err).Str(\"region\", region).Str(\"service\", c.what).Str(\"host\", host).",
		Why:  "a withdrawn service would be silent at the default level, indistinguishable from a clean read",
	},
	{
		Guard: "TestSyncWorkerCarriesSuppressions", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_findings.go",
		Old:  "\t\tcarrySuppressions(ctx, carrier, chunk)\n",
		New:  "",
		Why:  "a check split (aws-s3-public-bucket into public read/write) would resolve the suppressed finding and open an unsuppressed one, so an accepted exception comes back at full severity",
	},
	{
		Guard: "TestSyncOffersOnlyObservedChangesForEnrichment", Pkg: "./internal/jobs",
		File: "internal/jobs/sync.go",
		Old:  "\t\tres.Findings = nil\n\t\tenqueueObservedChanges(ctx, w.findings, recorded.changes)\n\t}\n",
		New:  "\t\tenqueueEnrichIfCapacity(ctx, res.Findings)\n\t\tres.Findings = nil\n\t\tenqueueObservedChanges(ctx, w.findings, recorded.changes)\n\t}\n",
		Why:  "a no-change sweep that offers every provider finding again fills the bounded pending table with work the change-gate discards, and the findings that did change wait for a key sweep",
	},
	{
		Guard: "TestApiRefusalIs", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/notoffered.go",
		Old:  "apiErr.ErrorCode() == code && re.HTTPStatusCode() == status",
		New:  "re.HTTPStatusCode() == status",
		Why:  "an AccessDenied or any other 400 would read as a service not set up in the region, withdrawn instead of flagging the sweep partial",
	},
	{
		Guard: "TestNoCollectorJudgesNXDOMAIN", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/notoffered.go",
		Old:  "\t\"errors\"\n\t\"net/http\"\n\n\tawshttp \"github.com/aws/aws-sdk-go-v2/aws/transport/http\"\n\t\"github.com/aws/smithy-go\"\n)\n",
		New:  "\t\"errors\"\n\t\"net\"\n\t\"net/http\"\n\n\tawshttp \"github.com/aws/aws-sdk-go-v2/aws/transport/http\"\n\t\"github.com/aws/smithy-go\"\n)\n\nfunc serviceNotOffered(err error) bool {\n\tvar dnsErr *net.DNSError\n\treturn errors.As(err, &dnsErr) && dnsErr.IsNotFound\n}\n",
		Why:  "a collector-level NXDOMAIN shortcut comes back beside the region ledger: a DNS firewall's answer reads as an empty account and resolves every stored finding",
	},
	{
		Guard: "TestAPIGatewayAccessLoggingGradesTheStage", Pkg: "./internal/checks",
		File: "internal/checks/aws_logging.go",
		Old:  "\tAssetType:   \"api_gateway_stage\",\n\t// access_log_destination",
		New:  "\tAssetType:   \"api_gateway\",\n\t// access_log_destination",
		Why:  "the access-log check would grade the API, where the network collector writes no stage key, so APIGateway.9 and CIS 4.10 never fire",
	},
	{
		Guard: "TestChecksNeverFireOnAbsentData", Pkg: "./internal/checks",
		File: "internal/checks/aws_logging.go",
		Old:  "return a.Metadata[\"logging_flow\"] == \"false\" && a.Metadata[\"logging_alert\"] == \"false\" && a.Metadata[\"logging_tls\"] == \"false\"",
		New:  "return a.Metadata[\"logging_flow\"] == \"false\"",
		Why:  "a firewall delivering alert logs would be reported as logging nothing because it has no flow log",
	},
	{
		Guard: "TestPolicyPublicGrants", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/s3_exposure.go",
		Old:  "return awspolicy.HasCondition(s.Condition) && !awspolicy.RestrictsCaller(s.Condition)",
		New:  "return awspolicy.HasCondition(s.Condition)",
		Why:  "a VPC- or organisation-scoped GetObject beside a public GetBucketAcl would be stamped public_read=true and graded Critical",
	},
	{
		Guard: "TestReadSecurityContact", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/account_settings.go",
		Old:  "if awsErrCode(err) == \"ResourceNotFoundException\" {",
		New:  "if err != nil {",
		Why:  "an AccessDenied on account:GetAlternateContact would be recorded as 'no security contact', a finding minted from a missing permission",
	},
	{
		Guard: "TestSageMakerNotebookVPCAndInternetFireOnce", Pkg: "./internal/checks",
		File: "internal/checks/aws_sagemaker.go",
		Old:  "return a.Metadata[\"direct_internet_access\"] == \"true\" && a.Metadata[\"subnet_id\"] != \"\"",
		New:  "return a.Metadata[\"direct_internet_access\"] == \"true\"",
		Why:  "a notebook outside any VPC (always direct internet) is reported by both the no-VPC and the direct-internet check — one root cause, two findings",
	},
	{
		Guard: "TestSageMakerMonitoringJobEncryptionScope", Pkg: "./internal/checks",
		File: "internal/checks/aws_sagemaker.go",
		Old:  "return err == nil && n >= 2",
		New:  "return err != nil || n >= 2",
		Why:  "a model-bias job definition whose instance count was never read is graded as multi-instance and fires SageMaker.15 on missing data",
	},
	{
		Guard: "TestStampSageMakerNotebookVPC", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/sagemaker.go",
		Old:  "if isDefault, ok := defaultVPC[vpcBySubnet[a.Metadata[\"subnet_id\"]]]; ok {",
		New:  "if isDefault := defaultVPC[vpcBySubnet[a.Metadata[\"subnet_id\"]]]; true {",
		Why:  "a notebook whose subnet or VPC is missing from the sweep would carry in_default_vpc=\"\" — an invented observation instead of unknown",
	},
	{
		Guard: "TestReadAgentCore", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/agentcore.go",
		Old:  "if g.AuthorizerType != \"\" {",
		New:  "if true {",
		Why:  "a gateway listed without an authorizer type would record an empty authorizer — the field the no-inbound-auth check grades — instead of leaving it unknown",
	},
	{
		Guard: "TestCFNStackChecksGradeRootStacksOnly", Pkg: "./internal/checks",
		File: "internal/checks/aws_app_integration.go",
		Old:  "return a.Metadata[\"nested\"] == \"false\" && a.Metadata[\"termination_protection\"] == \"false\"",
		New:  "return a.Metadata[\"termination_protection\"] == \"false\"",
		Why:  "every nested stack repeats its root stack's missing termination protection — a setting it cannot change — one root cause reported once per nested stack",
	},
	{
		Guard: "TestReadConnectInstances", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/connect.go",
		Old:  "return \"\", errNoFlowLogsAttribute",
		New:  "return \"false\", nil",
		Why:  "an attribute listing that never names CONTACTFLOW_LOGS would be recorded as flow logging off, a finding minted from data the API did not return",
	},
	{
		Guard: "TestReadMQBrokers", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/mq.go",
		Old:  "if b.EngineType == mqtypes.EngineTypeActivemq {",
		New:  "if b.EngineType != mqtypes.EngineType(\"\") {",
		Why:  "RabbitMQ brokers, which have no audit log at all, would be graded as ActiveMQ brokers with audit logging off",
	},
	{
		Guard: "TestParallelToolCallsKeepOrderAndRespectSerial", Pkg: "./internal/llm/toolloop",
		File: "internal/llm/toolloop/toolloop.go",
		Old:  "isSerial := func(tc llm.ToolCall) bool { return serial != nil && serial.Serial(tc.Name) }",
		New:  "isSerial := func(tc llm.ToolCall) bool { return serial != nil && serial.Serial(tc.Name) && false }",
		Why:  "a live tool would run beside other calls, so its gate check and audit row could interleave out of the order the model asked",
	},
	{
		Guard: "TestWrapUpNudgesAndRefusesFurtherTools", Pkg: "./internal/llm/toolloop",
		File: "internal/llm/toolloop/toolloop.go",
		Old:  "\t\tif tr.WrappedUp {\n\t\t\t// Answer every call so the conversation stays well formed, run none.",
		New:  "\t\tif tr.WrappedUp && false {\n\t\t\t// Answer every call so the conversation stays well formed, run none.",
		Why:  "the model is told to stop calling tools but its calls still run, so the wrap-up spends the budget it exists to save",
	},
	{
		Guard: "TestBudgetedSettings", Pkg: "./internal/db",
		File: "internal/db/clickhouse.go",
		Old:  "if cur, ok := seconds(settings[\"max_execution_time\"]); !ok || cur <= 0 || cur > b.MaxExecutionTime {",
		New:  "if cur, ok := seconds(settings[\"max_execution_time\"]); !ok || cur <= 0 || cur > b.MaxExecutionTime || true {",
		Why:  "an LLM tool budget would overwrite a caller's tighter max_execution_time, loosening a bound the query was tuned to",
	},
	{
		Guard: "TestReadEMRUnknownAndUnused", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/emr.go",
		Old:  "\tif len(clusters) > 0 {\n",
		New:  "\tif true {\n",
		Why:  "a region with no EMR cluster would still get an emr_settings asset, raising a block-public-access finding for a service nobody uses",
	},
	{
		Guard: "TestReadAppSync", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/appsync.go",
		Old:  "case errors.As(err, &notFound):",
		New:  "case errors.As(err, &notFound) || err != nil:",
		Why:  "a denied appsync:GetApiCache would be recorded as 'no cache', reading an unread cache as one with nothing to encrypt",
	},
	{
		Guard: "TestReadCodeBuildProjects", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/codebuild.go",
		Old:  "if v.Type != \"\" && v.Type != cbtypes.EnvironmentVariableTypePlaintext {",
		New:  "if v.Type == \"never\" {",
		Why:  "an AWS key name resolved from Parameter Store or Secrets Manager would be reported as a plaintext credential in the project",
	},
	{
		Guard: "TestCognitoUserPoolNoMFA", Pkg: "./internal/checks",
		File: "internal/checks/aws_codebuild_cognito.go",
		Old:  " && a.Metadata[\"password_only_sign_in\"] == \"true\"",
		New:  "",
		Why:  "a pool that signs users in with a passwordless factor would be reported for password-only MFA, outside the control's scope",
	},
	{
		Guard: "TestCollectECSResources_LatestTaskDefinitions", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/ecs_registry.go",
		Old:  "\tif sw.serviceTaskDefs[arn] {\n\t\treturn nil\n\t}\n",
		New:  "",
		Why:  "a task-definition revision a service runs is emitted again as an ecs_task_definition, so one privileged container is reported twice",
	},
	{
		Guard: "TestCollectECRRepos_LifecyclePolicy", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/services.go",
		Old:  "\treturn false, false\n}",
		New:  "\treturn false, true\n}",
		Why:  "an AccessDenied on ecr:GetLifecyclePolicy would be recorded as 'no lifecycle policy' on every repository",
	},
	{
		Guard: "TestEKSNodegroupUnsupportedVersionStepsAsideForCluster", Pkg: "./internal/checks",
		File: "internal/checks/aws_container_inventory.go",
		Old:  " && !eksPastStandardSupport(a.Metadata[\"cluster_version\"], now)",
		New:  "",
		Why:  "every node group of a cluster past support is reported beside the cluster's own finding — one upgrade, many findings",
	},
	{
		Guard: "TestECSTaskSetPublicIPStepsAsideForService", Pkg: "./internal/checks",
		File: "internal/checks/aws_container_inventory.go",
		Old:  "return a.Metadata[\"task_sets_public_ip\"] != \"\" && a.Metadata[\"assign_public_ip\"] != \"ENABLED\"",
		New:  "return a.Metadata[\"task_sets_public_ip\"] != \"\"",
		Why:  "a service assigning public IPs is reported by the service check and again by the task-set check for one exposure",
	},
	{
		Guard: "TestSecretRotationOverdueByNextRotationDate", Pkg: "./internal/checks",
		File: "internal/checks/aws_data_services.go",
		Old:  "ok && since > secretRotationGraceDays {",
		New:  "ok && since >= 0 {",
		Why:  "a rotation still inside its window on the scheduled day reads as a failed rotation",
	},
	{
		Guard: "TestReadCloudFrontStampsOriginAndViewerFacts", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudfront_origins.go",
		Old:  "case http.StatusForbidden, http.StatusMovedPermanently:\n\t\treturn bucketExistsUnowned",
		New:  "case http.StatusForbidden, http.StatusMovedPermanently:\n\t\treturn bucketMissing",
		Why:  "a bucket that exists (HeadBucket 403) would be reported as a dangling, claimable CloudFront origin",
	},
	{
		Guard: "TestReadCloudFrontForeignOriginBucket", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudfront.go",
		Old:  "case err != nil:\n\t\t\tbuckets[name] = bucketUnknown",
		New:  "case err != nil:\n\t\t\tbuckets[name] = bucketPresent",
		Why:  "an unreadable bucket list would vouch for every 403 origin bucket as the account's own, hiding a bucket another account holds",
	},
	{
		Guard: "TestCloudFrontLoggingSources", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudfront.go",
		Old:  "\tcase v2Read:",
		New:  "\tdefault:",
		Why:  "a distribution whose standard-logging v2 deliveries could not be read would be recorded as not logging",
	},
	{
		Guard: "TestReadWAFv2", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/waf.go",
		Old:  "rules, err := wafv2Rules(ctx, client, a.Type, scope, s)",
		New:  "rules, _ := wafv2Rules(ctx, client, a.Type, scope, s)\n\t\t\tvar err error",
		Why:  "a web ACL whose GetWebACL failed would be stamped rule_count=0 and reported as an empty ACL",
	},
	{
		Guard: "TestReadMacie", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_detection.go",
		Old:  "\t\tstrings.Contains(apiErr.ErrorMessage(), \"Macie is not enabled\")\n",
		New:  "\t\ttrue\n",
		Why:  "a role missing macie2:GetMacieSession gets the same AccessDeniedException code as a region without Macie; without the message test every region reads as Macie disabled",
	},
	{
		Guard: "TestReadSecurityHubAndAccessAnalyzer", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_detection.go",
		Old:  "\tcase awsErrCode(err) == \"InvalidAccessException\":\n",
		New:  "\tcase err != nil:\n",
		Why:  "a denied securityhub:DescribeHub would be recorded as Security Hub disabled in every region",
	},
	{
		Guard: "TestReadConfig", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_detection.go",
		Old:  "\t\tif awssdk.ToString(out.ConfigurationRecorders[i].ServicePrincipal) == \"\" {\n",
		New:  "\t\tif true {\n",
		Why:  "Security Hub's internal service-linked recorder would pass for the account's own AWS Config recorder, hiding a region with no configuration history",
	},
	{
		Guard: "TestReadGuardDutyDetector", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty_detector.go",
		Old:  "\tif !enabled {\n\t\treturn nil\n\t}\n",
		New:  "",
		Why:  "a suspended detector would carry its protection-plan keys, so one disabled GuardDuty becomes a finding per plan as well",
	},
	{
		Guard: "TestTrailSelectorRollup", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudtrail_selectors.go",
		Old:  "\t\tif ok || !unread {\n",
		New:  "\t\tif ok || unread || !unread {\n",
		Why:  "a trail whose selectors or logging status were unread would settle the account as recording no management or S3 data events",
	},
	{
		Guard: "TestEventSelectorMeta", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudtrail_selectors.go",
		Old:  "\"AWS::S3::Object\" && coversAllBuckets(dr.Values) {",
		New:  "\"AWS::S3::Object\" {",
		Why:  "a data-event selector scoped to one bucket would count as logging S3 objects for every bucket, passing CIS 4.8/4.9",
	},
	{
		Guard: "TestCISAlarmSettings_TrailQualification", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudwatch_alarms.go",
		Old:  "\t\tif !ok || acct != accountID {\n",
		New:  "\t\tif !ok || acct == \"\" {\n",
		Why:  "an organization trail's log group in the management account would be searched from a member account, find no filters, and raise fifteen missing-alarm findings that member cannot fix",
	},
	{
		Guard: "TestCISAlarmSettings_Chain", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudwatch_alarms.go",
		Old:  "strings.HasPrefix(arn, \"arn:\")",
		New:  "arn != \"\"",
		Why:  "a topic whose only subscription is PendingConfirmation notifies nobody, yet would satisfy the alarm chain",
	},
	{
		Guard: "TestCISAlarmPatterns_Semantics", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/cloudwatch_alarms.go",
		Old:  "\t\tif t != want && !slices.Contains(c.allowed, t) {\n",
		New:  "\t\tif t != want && t.field == \"\" {\n",
		Why:  "a CIS alarm filter narrowed by an extra AND-ed condition, or with its event names chained by &&, would pass although it never alerts on most of the events",
	},
	{
		Guard: "TestAnnotateFlowLogs", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/vpc_flowlogs.go",
		Old:  "(fl.TrafficType == ec2types.TrafficTypeAll || fl.TrafficType == ec2types.TrafficTypeReject)",
		New:  "fl.TrafficType != \"\"",
		Why:  "an ACCEPT-only flow log misses the rejected traffic CIS 4.7 / EC2.6 exist to record, and would pass",
	},
	{
		Guard: "TestVPCFlowLogsDisabled_SkipsOnlyIdleDefaultVPCs", Pkg: "./internal/checks",
		File: "internal/checks/aws_logging.go",
		Old:  "a.Metadata[\"in_use\"] != \"false\"",
		New:  "a.Metadata[\"in_use\"] == \"true\"",
		Why:  "a default VPC whose network interfaces could not be read would be assumed idle and silently skipped",
	},

	// ── check registry / scoring ────────────────────────────────────────
	{
		Guard: "TestHygieneCeilingChecksAreRegistered", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_hygiene_ceiling.go",
		Old:  "\t\"aws-iam-user-no-mfa\":            ",
		New:  "\t\"aws-iam-user-no-mfa-collapsed\":  \"probe\",\n\t\"aws-iam-user-no-mfa\":            ",
		Why:  "a ceiling keyed on a check ID that no longer exists is silently inert while the survivor inherits its population",
	},
	{
		Guard: "TestChecksNeverFireOnAbsentData", Pkg: "./internal/checks",
		File: "internal/checks/cspm_expanded.go",
		Old:  "return err == nil && n < rdsMinBackupRetentionDays &&",
		New:  "return (err != nil || n < rdsMinBackupRetentionDays) &&",
		Why:  "reading a MISSING metadata key as a violation manufactures findings across the estate the moment a collector loses a permission",
	},
	{
		Guard: "TestSGWorldOpenChecksFireOncePerGroup", Pkg: "./internal/checks",
		File: "internal/checks/aws_compute_network.go",
		Old:  "if !slices.Contains(adminPorts, p) && !slices.Contains(databasePorts, p) {",
		New:  "if !slices.Contains(databasePorts, p) {",
		Why:  "a world-open SSH rule is reported by the admin-port check AND the high-risk-port check — one exposure, two findings",
	},
	{
		Guard: "TestNACLWorldOpenAdminPort_RuleOrder", Pkg: "./internal/checks",
		File: "internal/checks/aws_vpc_edge.go",
		Old:  "if cidrset.Cover(*side, world) {",
		New:  "if side == &allowed && cidrset.Cover(*side, world) {",
		Why:  "a lower-numbered world deny no longer decides first, so an ACL that blocks SSH before allowing it is reported as world-open",
	},
	{
		Guard: "TestCoversWorld", Pkg: "./internal/cidrset",
		File: "internal/cidrset/cidrset.go",
		Old:  "return Cover(ps, lo) && Cover(ps, hi)",
		New:  "return Cover(ps, lo) || Cover(ps, hi)",
		Why:  "half the internet reads as all of it, so a 0.0.0.0/1 rule is reported world-open and a split deny is credited with blocking everyone",
	},
	{
		Guard: "TestNSGAllowsWorldPort_DenyMustCoverTheAllowsDestination", Pkg: "./internal/checks",
		File: "internal/checks/azure.go",
		Old:  "case NSGDestinationsCover(denies, r.NSGDestination):",
		New:  "case len(denies) > 0:",
		Why:  "a Deny on one subnet is credited with closing an Allow to every destination, so SSH open to the rest of the network reads as closed",
	},
	{
		Guard: "TestTrust_AllowConditionNarrowsOnlyWhenItPinsTheCaller", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/trust.go",
		Old:  "publicHere = !awspolicy.RestrictsCaller(a.Condition) && len(confinedHere) == 0",
		New:  "publicHere = !awspolicy.HasCondition(a.Condition) && len(confinedHere) == 0",
		Why:  "any Condition on a wildcard trust reads as narrowing, so a TLS- or MFA-only gate clears the Critical public-trust finding and caps the role as cross-account",
	},
	{
		Guard: "TestAnalyze_AdminVerdict", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/admin.go",
		Old:  "if p.Effect == EffectAllow && p.Approximate && allowsEverything(p) {",
		New:  "if p.Effect == EffectAllow && p.Approximate && allowsEverything(p) && false {",
		Why:  "a *:* grant behind a Condition, a NotAction, an unread boundary or unread SCPs reads as known not admin, so an unproven admin drops out of every admin question",
	},
	{
		Guard: "TestAnalyze_AdminVerdict", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/admin.go",
		Old:  "if _, read := a.Metadata[\"policies\"]; !read {",
		New:  "if false {",
		Why:  "a principal whose identity policies were never read has no grants to evaluate and reads as known not admin",
	},
	{
		Guard: "TestStampAdmin_CopiesAndClears", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/admin.go",
		Old:  "\t\tdelete(meta, asset.MetaIsAdmin)\n",
		New:  "",
		Why:  "a principal that turns unknown keeps an is_admin from an earlier verdict beside admin_known false",
	},
	{
		Guard: "TestIamRoleAdminColumns", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/node_rows.go",
		Old:  "b2i(known && a.Metadata[\"is_admin\"] == \"true\")",
		New:  "b2i(a.Metadata[\"is_admin\"] == \"true\")",
		Why:  "an is_admin left beside an unknown stamp loads as an admin row, so a query that forgets admin_known counts an unknown principal as admin",
	},
	{
		Guard: "TestNamedQuery_RolesEscalatingToAdmin", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries.go",
		Old:  "WHERE t.admin_known = 1 AND t.is_admin = 1\n  AND NOT (a.admin_known = 1 AND a.is_admin = 1)\nRETURN p",
		New:  "WHERE t.admin_known = 1 AND t.is_admin = 1\nRETURN p",
		Why:  "an admin that can assume another admin is listed as a role escalating to admin, though it has nothing left to gain",
	},
	{
		Guard: "TestAssetResponse_AdminSignal", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "\t\tresp.AdminKnown = &known\n\t\tif known {\n",
		New:  "\t\tresp.AdminKnown = &known\n\t\tif true {\n",
		Why:  "an AWS role whose admin signal is unknown is served is_admin false, which a reader takes for not admin",
	},
	{
		Guard: "TestCollectVPCs_EndpointServices", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/network.go",
		Old:  "services, err := vpcEndpointServices(ctx, client, region)\n\tif err != nil {",
		New:  "services, err := vpcEndpointServices(ctx, client, region)\n\tif err != nil && services != nil {",
		Why:  "a denied DescribeVpcEndpoints stamps every VPC with no endpoints, minting a missing-endpoint finding per VPC from a missing permission",
	},
	{
		Guard: "TestReadVPNConnections", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/vpn.go",
		Old:  "if len(vpn.VgwTelemetry) > 0 {",
		New:  "if vpn.VgwTelemetry != nil || true {",
		Why:  "a connection described without tunnel telemetry reads as zero tunnels down — healthy — instead of unknown",
	},
	{
		Guard: "TestELBListenerChecksDoNotOverlap", Pkg: "./internal/checks",
		File: "internal/checks/aws_elb.go",
		Old:  "return lbType(a, lbTypeClassic, lbTypeNetwork) && len(listedValues(a, \"plaintext_listeners\")) > 0",
		New:  "return len(listedValues(a, \"plaintext_listeners\")) > 0",
		Why:  "an ALB's port-80 HTTPS redirect is reported as a plaintext listener, and a forwarding HTTP listener gets two findings for one root cause",
	},
	{
		Guard: "TestELBDesyncAndInvalidHeaderStepAside", Pkg: "./internal/checks",
		File: "internal/checks/aws_elb.go",
		Old:  "return lbType(a, lbTypeApplication) && a.Metadata[\"drop_invalid_header_fields\"] == \"false\" &&\n\t\t\tdesyncDefended(a.Metadata[\"desync_mitigation_mode\"])",
		New:  "return lbType(a, lbTypeApplication) && a.Metadata[\"drop_invalid_header_fields\"] == \"false\"",
		Why:  "a monitor-mode ALB is reported twice for one HTTP-desync root cause, and an unread desync mode no longer holds the finding open",
	},
	{
		Guard: "TestCollectLoadBalancers_FailedReadsOmitTheirKeys", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/elb_detail.go",
		Old:  "\t\t\tredirectKnown = false\n",
		New:  "",
		Why:  "a denied elbv2:DescribeRules is written as 'no HTTP listener lacks a redirect', closing ELB.1 findings as fixed",
	},
	{
		Guard: "TestRedirectsToHTTPS", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/elb_detail.go",
		Old:  "\t\tcase elbv2types.ActionTypeEnumForward:\n\t\t\treturn false\n",
		New:  "",
		Why:  "an HTTP listener with a redirect default but a forwarding rule serves the app in clear text and still passes ELB.1",
	},
	{
		Guard: "TestAPIGatewayPublicEndpointStepsAsideForUnauthenticatedRoutes", Pkg: "./internal/checks",
		File: "internal/checks/cspm_serverless.go",
		Old:  "return a.Metadata[\"public\"] == \"true\" && !unauthenticatedRoutes(a)",
		New:  "return a.Metadata[\"public\"] == \"true\"",
		Why:  "an HTTP API with unauthenticated routes is reported twice — reachable (Medium) and unauthenticated (High) — for one root cause",
	},
	{
		Guard: "TestReadAPIGatewayV2", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/apigatewayv2.go",
		Old:  "if err != nil {\n\t\t\treturn nil, 0, fmt.Errorf(\"unauthorizedRoutes: %w\", err)",
		New:  "if err != nil {\n\t\t\treturn nil, 0, nil",
		Why:  "a denied GetRoutes is recorded as 'no unauthenticated routes', closing the High finding as fixed on a missing permission",
	},
	{
		Guard: "TestNoNilComparedPaginationToken", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/ssm_documents.go",
		Old:  "if lastPage(page.NextToken) {",
		New:  "if page.NextToken == nil {",
		Why:  "a nil-only token check reads LocalStack's empty last-page token as 'more' and lists SSM documents forever",
	},
	{
		Guard: "TestBuiltinSkillsRequireOnlyRegisteredTools", Pkg: "./internal/app/mcp",
		File: "internal/app/skill/builtin/find-fix-location.md",
		Old:  "  - propose_fix\n---",
		New:  "  - propose_fix_later\n---",
		Why:  "a built-in skill names a tool the server does not register, so agents are told to call something that does not exist",
	},
	{
		Guard: "TestCollectorDoesNotImportTheNoteDomain", Pkg: "./internal/collect/github",
		File: "internal/collect/github/context_file.go",
		Old:  "\t\"github.com/vulngraph/vulngraph/internal/knowledge/contextfile\"\n",
		New:  "\t\"github.com/vulngraph/vulngraph/internal/knowledge/contextfile\"\n\t_ \"github.com/vulngraph/vulngraph/internal/app/note\"\n",
		Why:  "the collector imports the knowledge domain, pulling its storage and auth into every sync and inviting an import cycle",
	},
	{
		Guard: "TestReadSSMDocuments", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/ssm_documents.go",
		Old:  "accounts = append(accounts, out.AccountIds...)\n\t\tif lastPage(out.NextToken) {",
		New:  "accounts = append(accounts, out.AccountIds...)\n\t\tif true {",
		Why:  "a document shared with 'all' on a later permission page reads as private — a public document with no finding",
	},
	{
		Guard: "TestEKSPublicEndpointHonoursRestrictedCIDRs", Pkg: "./internal/checks",
		File: "internal/checks/breadth.go",
		Old:  "return a.Metadata[\"endpoint_public_access\"] == \"true\" && csvHasWorldCIDR(a.Metadata[\"public_access_cidrs\"])",
		New:  "return a.Metadata[\"endpoint_public_access\"] == \"true\" || csvHasWorldCIDR(a.Metadata[\"public_access_cidrs\"])",
		Why:  "an EKS endpoint restricted to corporate CIDRs — the remediation the check recommends — keeps firing as world-exposed",
	},
	{
		Guard: "TestECRScanningDisabledHonoursRegistryScanning", Pkg: "./internal/checks",
		File: "internal/checks/breadth.go",
		Old:  "if a.Metadata[\"registry_scan_rule\"] != \"none\" {",
		New:  "if a.Metadata[\"registry_scan_rule\"] == \"ignored\" {",
		Why:  "repositories scanned by a registry-level (enhanced/Inspector) rule are reported as never scanned",
	},
	{
		Guard: "TestRDSInstanceChecksSkipClusterMembers", Pkg: "./internal/checks",
		File: "internal/checks/cspm_expanded.go",
		Old:  "return !observedNone(a, \"db_cluster_id\") || strings.HasPrefix(a.Metadata[\"engine\"], \"aurora\")",
		New:  "return strings.HasPrefix(a.Metadata[\"engine\"], \"aurora\")",
		Why:  "Multi-AZ DB cluster members (MultiAZ=false by design) are reported as single-AZ instances, and an unread membership grades as standalone",
	},
	{
		Guard: "TestIMDSChecksExemptDisabledEndpoint", Pkg: "./internal/checks",
		File: "internal/checks/eks_node_registry.go",
		Old:  "return a.Metadata[\"http_tokens\"] == \"optional\" && a.Metadata[\"http_endpoint\"] != \"disabled\"",
		New:  "return a.Metadata[\"http_tokens\"] == \"optional\"",
		Why:  "an instance with the metadata endpoint switched off is reported as IMDSv1-exposed",
	},
	{
		Guard: "TestLambdaDeprecatedRuntimeTable", Pkg: "./internal/checks",
		File: "internal/checks/aws_lifecycle.go",
		Old:  "return ok && !time.Now().Before(d)",
		New:  "return ok && d.Year() > 0",
		Why:  "every listed Lambda runtime fires, including supported ones whose deprecation date is still ahead",
	},
	{
		Guard: "TestCollectECRRepos_RegistryScanning", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/ecr_scanning.go",
		Old:  "if rule.ScanFrequency == ecrtypes.ScanFrequencyManual || rule.ScanFrequency == \"\" {",
		New:  "if rule.ScanFrequency == \"\" {",
		Why:  "a MANUAL registry rule (which scans nothing automatically) is read as scanning the repository",
	},
	{
		Guard: "TestChecksNeverFireOnAbsentData", Pkg: "./internal/checks",
		File: "internal/checks/gcp_cloudsql.go",
		Old:  "v, ok := cloudSQLFlag(a, \"POSTGRES\", \"db_flag_log_connections\")\n\t\treturn ok && v != \"on\"",
		New:  "v, _ := cloudSQLFlag(a, \"POSTGRES\", \"db_flag_log_connections\")\n\t\treturn v != \"on\"",
		Why:  "a Cloud SQL instance whose flag list was never read fires every unset-is-a-violation flag check at once",
	},
	{
		Guard: "TestCloudSQLNoSSL", Pkg: "./internal/checks",
		File: "internal/checks/gcp_cloudsql.go",
		Old:  "\tcase \"ENCRYPTED_ONLY\", \"TRUSTED_CLIENT_CERTIFICATE_REQUIRED\":\n\t\treturn false\n",
		New:  "",
		Why:  "an instance enforcing TLS through sslMode reports requireSsl=false and is flagged as accepting cleartext",
	},
	{
		Guard: "TestGKENetworkPolicyDataplaneV2", Pkg: "./internal/checks",
		File: "internal/checks/gcp_gke.go",
		Old:  "return ok && dp != \"ADVANCED_DATAPATH\" && a.Metadata[\"network_policy\"] == \"false\"",
		New:  "return ok && dp == dp && a.Metadata[\"network_policy\"] == \"false\"",
		Why:  "a Dataplane V2 cluster, which enforces NetworkPolicy while its addon reads disabled, is reported as enforcing none",
	},
	{
		Guard: "TestCollect_AutomountResolvesFromServiceAccount", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/pods_hardening.go",
		Old:  "if _, set := meta[\"automount_sa_token\"]; set || !listed {",
		New:  "if _, set := meta[\"automount_sa_token\"]; set {",
		Why: "a namespace whose ServiceAccount list failed defaults every deferring pod to a mounted token — an " +
			"unread SA setting becomes a k8s-automount-sa-token finding on every workload in the namespace",
	},
	{
		Guard: "TestAutomountSATokenCoversDefaultServiceAccount", Pkg: "./internal/checks",
		File: "internal/checks/k8s_workload.go",
		Old:  "return !onDefaultSA || a.Metadata[\"automount_sa_token_set_on_pod\"] == \"true\"",
		New:  "return !onDefaultSA",
		Why:  "pods on the default ServiceAccount are skipped outright again — the case CIS 5.1.5/5.1.6 care about most",
	},
	{
		Guard: "TestK8sNamespaceExemptionsAreDescribed", Pkg: "./internal/checks",
		File: "internal/checks/k8s_workload.go",
		Old:  "compromise the entire cluster.\" + k8sSystemPodNote,",
		New:  "compromise the entire cluster.\",",
		Why:  "k8s-privileged-container skips kube-system and the other system namespaces without saying so on its findings or in docs/cspm-coverage.md",
	},
	{
		Guard: "TestBindingSubjectChecks", Pkg: "./internal/checks",
		File: "internal/checks/k8s_rbac_bindings.go",
		Old:  "\t\ta.Metadata[\"platform_managed\"] == \"false\"\n}",
		New:  "\t\ta.Metadata[\"platform_managed\"] != \"true\"\n}",
		Why: "a binding collected before platform_managed existed reads as org-owned, so the bootstrap " +
			"system:masters and system:authenticated bindings every cluster ships become findings",
	},
	{
		Guard: "TestRBACAttacksSurface", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "if slices.ContainsFunc(stock.subjectSets, func(set []string) bool { return slices.Equal(set, got) }) {",
		New:  "if len(got) >= 0 {",
		Why: "a binding with a stock name and roleRef is the platform's whatever it names, so adding User/alice to " +
			"the bootstrap cluster-admin binding grants cluster-admin unreported",
	},
	{
		Guard: "TestPlatformManagedBinding", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "|| stock.roleKind != b.roleKind || stock.roleRef != b.roleRef {",
		New:  "{",
		Why: "a stock binding name repointed at cluster-admin — system:controller:job-controller granting it to its " +
			"own SA — still reads as the platform's",
	},
	{
		Guard: "TestFreshDistroObjectsOnWrongDistroReport", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "func (e platformEnv) has(d distro) bool { return d == distroUpstream || e[d] }",
		New:  "func (e platformEnv) has(d distro) bool { return d != \"\" || e[d] }",
		Why: "every distribution's tables apply to every cluster, so aws-node with `*` created on a non-EKS cluster, " +
			"or kubeadm:cluster-admins on one that is not kubeadm, is a silent cluster-admin",
	},
	{
		Guard: "TestStockRoleInjectionReports", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "if len(injected) == 0 && !wildVerbs && !wildResources {",
		New:  "if len(injected) >= 0 {",
		Why: "a rule added to a stock role — {*,*,*} on system:kube-scheduler, aws-node or a system:controller role, " +
			"which reconciliation never removes — stays suppressed as platform-managed",
	},
	{
		Guard: "TestStockClusterRBACIsSilent", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "if c == \"\" || base[c] || base[strings.TrimSuffix(c, dangerSuffixScoped)] {",
		New:  "if c == \"\" {",
		Why: "the baseline no longer subtracts a stock role's by-design grants, so every stock cluster reports " +
			"its built-ins and controllers as injected",
	},
	{
		Guard: "TestIsEKSIssuer", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/identity.go",
		Old:  "(strings.HasSuffix(host, \".amazonaws.com\") || strings.HasSuffix(host, \".amazonaws.com.cn\"))",
		New:  "(host != \"\" || strings.HasSuffix(host, \".amazonaws.com.cn\"))",
		Why: "any issuer host starting oidc.eks. reads as EKS, so EKS's stock RBAC tuples apply on a cluster whose " +
			"issuer merely looks like one",
	},
	{
		Guard: "TestScopedBaselineDoesNotExplainUnscopedGrant", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "if c == \"\" || base[c] || base[strings.TrimSuffix(c, dangerSuffixScoped)] {",
		New:  "if c == \"\" || base[c] || base[strings.TrimSuffix(c, dangerSuffixScoped)] || base[c+dangerSuffixScoped] {",
		Why: "a scoped baseline explains the unscoped grant, so kubeadm:kubeadm-certs widened from the one " +
			"kubeadm-certs Secret to every Secret stays suppressed",
	},
	{
		Guard: "TestRBACAttacksSurface", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "if orgBound[a.ID] && !builtin {",
		New:  "if orgBound[a.ID] && !builtin && false {",
		Why: "a stock role an organisation binding grants — system:kubelet-api-admin bound to an eks:-named user — " +
			"stays suppressed, so the kubelet access it hands out is never reported",
	},
	{
		Guard: "TestPlatformClusterAdminReportsAtInfo", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac_platform.go",
		Old:  "\treturn !mastersOnly\n",
		New:  "\treturn !mastersOnly && false\n",
		Why:  "kubeadm:cluster-admins and eks:addon-cluster-admin, standing cluster-admin grants, are fully silent",
	},
	{
		Guard: "TestAssessK8sRBACMustFix_PlatformUsersAreInternal", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_k8s_rbac.go",
		Old:  "if !isExternalRBACSubject(s) || platform[s] {",
		New:  "if !isExternalRBACSubject(s) {",
		Why:  "EKS's own eks:addon-manager reads as an identity from outside the cluster, elevating every grant it holds",
	},
	{
		Guard: "TestGrantToEveryoneReadsUnsuppressedRole", Pkg: "./internal/checks",
		File: "internal/checks/rbac_namespaced.go",
		Old:  "return privilegedRoleRef(a) || a.Metadata[\"dangerous_perms_detail\"] != \"\" || a.Metadata[\"role_wildcard_verbs\"] == \"true\"",
		New:  "return privilegedRoleRef(a)",
		Why: "a grant to everyone is judged on the platform-suppressed flags, so a forged-label wildcard role or an " +
			"aggregated view with Secrets bound to system:authenticated is not Critical",
	},
	{
		Guard: "TestRBACNonAttacksStaySilent", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac.go",
		Old:  "\t\t\t\tif core && verbs.any(\"create\", \"get\", \"*\") {\n\t\t\t\t\tadd(dangerCategoryNodeProxy, scoped)",
		New:  "\t\t\t\tif core {\n\t\t\t\t\tadd(dangerCategoryNodeProxy, scoped)",
		Why: "a read-only list/watch on every resource reports kubelet access it does not have, so every " +
			"monitoring role is a node-proxy finding",
	},
	{
		Guard: "TestRoleAssets_WildcardVerbsMeansVerbsOnly", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac.go",
		Old:  "return slices.ContainsFunc(rules, func(r rbacv1.PolicyRule) bool { return slices.Contains(r.Verbs, \"*\") })",
		New:  "return slices.ContainsFunc(rules, func(r rbacv1.PolicyRule) bool { return slices.Contains(r.Verbs, \"*\") || slices.Contains(r.APIGroups, \"*\") })",
		Why: "a read-only apiGroups: [\"*\"] reads as wildcard verbs, which every binding to the role inherits as a " +
			"privilege signal",
	},
	{
		Guard: "TestDangerousPermissions_WildcardsCoverEveryCapability", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac.go",
		Old:  "for _, res := range expandWildcardResources(r.Resources) {",
		New:  "for _, res := range r.Resources {",
		Why: "a `*` rule no longer expands to the resources it covers, so a full-wildcard role evidences none of the " +
			"per-capability CIS 5.1.x controls and reads as passing them",
	},
	{
		Guard: "TestDangerousPermissions_WildcardsCoverEveryCapability", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/rbac.go",
		Old:  "\t\tcase strings.HasPrefix(r, \"*/\"):\n",
		New:  "\t\tcase strings.HasSuffix(r, \"/*\"):\n",
		Why: "the wildcard form reverts to `<resource>/*`, which RBAC does not accept, so `*/exec` (exec into every " +
			"pod) is missed and `pods/*` (a grant of nothing) is reported",
	},
	{
		Guard: "TestPodChecksEvaluateLivePodsOnly", Pkg: "./internal/checks",
		File: "internal/checks/k8s_pod_security.go",
		Old:  "return p != \"Succeeded\" && p != \"Failed\"",
		New:  "return p != \"Succeeded\"",
		Why:  "every failed CronJob run's pod produces its own copy of each pod-security finding",
	},
	{
		Guard: "TestPodHardeningSignals_RecordsEveryWeakening", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/pods_hardening.go",
		Old:  "return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(string(c))), \"CAP_\")",
		New:  "return strings.TrimSpace(string(c))",
		Why:  "CAP_SYS_ADMIN and sys_admin — spellings the runtime accepts — no longer count as SYS_ADMIN",
	},
	{
		Guard: "TestCollectorChartRBACMatchesReads", Pkg: "./internal/collect/kubernetes",
		File: "deploy/helm-chart/graph/templates/kubernetes-collector-rbac.yaml",
		Old:  `resources: ["namespaces", "pods", "services", "serviceaccounts", "configmaps"]`,
		New:  `resources: ["namespaces", "pods", "services", "serviceaccounts"]`,
		Why: "a resource the collector lists but the opt-in ClusterRole does not grant fails every sync " +
			"with Forbidden on a fresh install",
	},
	{
		Guard: "TestRBACCapabilityChecks", Pkg: "./internal/checks",
		File: "internal/checks/k8s_rbac_grants.go",
		Old:  "\tif a.Type != \"k8s_cluster_role\" && a.Type != \"k8s_role\" {\n\t\treturn nil\n\t}\n",
		New:  "",
		Why: "every binding inherits its role's dangerous_perms_detail, so each capability finding repeats once " +
			"per binding to the role",
	},
	{
		Guard: "TestClusterAdminBindingIsClusterAdminOnly", Pkg: "./internal/checks",
		File: "internal/checks/rbac_cluster.go",
		Old:  "(a.Metadata[\"platform_managed\"] == \"false\" || a.Metadata[\"platform_cluster_admin\"] == \"true\")",
		New:  "(true || a.Metadata[\"role_ref\"] == \"admin\")",
		Why: "k8s-cluster-admin-binding fires on the bootstrap cluster-admin binding to system:masters every " +
			"cluster ships, so the cluster-admin control fails everywhere",
	},
	{
		Guard: "TestAzureFoundationsChecksNeverFireOnAbsentData", Pkg: "./internal/checks",
		File: "internal/checks/azure_network.go",
		Old:  "return observedNone(a, \"nsg_id\") && !azureNSGExemptSubnets[a.Name]",
		New:  "return a.Metadata[\"nsg_id\"] == \"\" && !azureNSGExemptSubnets[a.Name]",
		Why:  "a subnet whose properties were never returned would read as having no NSG — every subnet a finding on one degraded VNet listing",
	},
	{
		Guard: "TestAzureFoundationsChecks_AbsentKeysNotEvaluable", Pkg: "./internal/checks",
		File: "internal/checks/azure_storage_account.go",
		Old:  "\tTableProbes: []string{\"2000-01-01T00:00:00Z\"},\n",
		New:  "",
		Why:  "without a timestamp probe an account whose key times went missing reads as evaluated-clean and its stale-key finding closes as fixed",
	},
	{
		Guard: "TestAzureSecurityChecksNeverFireOnAbsentData", Pkg: "./internal/checks",
		File: "internal/checks/azure_entra.go",
		Old:  "\tif observedNone(a, \"ca_mfa_all_users_policies\") {",
		New:  "\tif a.Metadata[\"ca_mfa_all_users_policies\"] == \"\" {",
		Why:  "a Conditional Access list Graph refused (403, no consent) would read as no MFA policy — a High finding on every tenant without Policy.Read.All",
	},
	{
		Guard: "TestMFASettings_NeedsBothReads", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/entra.go",
		Old:  "\tif f.mfa == nil || f.disabledUsers == nil {",
		New:  "\tif f.mfa == nil {",
		Why:  "without the disabled-user list every disabled account without MFA is counted as an exposed user",
	},
	{
		Guard: "TestListAll_FollowsNextLinkAndFailsOnAnyPage", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/restclient.go",
		Old:  "\t\t\treturn nil, fmt.Errorf(\"listAll %s: %w\", path, err)",
		New:  "\t\t\treturn out, nil",
		Why:  "a Graph/ARM page that fails mid-sequence would read as a short list (fewer users without MFA, fewer CA policies) instead of unknown",
	},
	{
		Guard: "TestListAll_FollowsNextLinkAndFailsOnAnyPage", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/restclient.go",
		Old:  "\t} else if !sameOrigin(path, c.base) {",
		New:  "\t} else if false {",
		Why:  "a server-supplied nextLink on another host would receive the connector's bearer token",
	},
	{
		Guard: "TestReadOnlyARM_DisablesProviderRegistration", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/armoptions.go",
		Old:  "\t\tDisableRPRegistration: true,",
		New:  "\t\tDisableRPRegistration: false,",
		Why:  "the ARM SDK would answer MissingSubscriptionRegistration by registering the resource provider — a write from a read-only scanner",
	},
	{
		Guard: "TestKeySettings", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/keyvault.go",
		Old:  "\tif rotationKnown {\n",
		New:  "\tif rotationKnown || true {\n",
		Why:  "a key whose rotation policy the data plane refused would count as rotating, closing 8.3.9 on firewalled vaults",
	},
	{
		Guard: "TestResourceLoggingSettings", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/resource_logging.go",
		Old:  "\t\tif !complete[t] {",
		New:  "\t\tif !complete[t] && false {",
		Why:  "a resource listing that failed would make the 6.1.4 rollup read as every resource logging",
	},
	{
		Guard: "TestARMClientsDisableProviderRegistration", Pkg: "./internal/collect/azure",
		File: "internal/app/executor/azure.go",
		Old:  "armnetwork.NewSecurityRulesClient(subscriptionID, cred, &arm.ClientOptions{DisableRPRegistration: true})",
		New:  "armnetwork.NewSecurityRulesClient(subscriptionID, cred, nil)",
		Why:  "an ARM client built with nil options auto-registers resource providers — a write nobody approved",
	},
	{
		Guard: "TestPurgeAndDelete_AzureTenantAssetGoesWithTheLastConnector", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service.go",
		Old:  "\t\tif !shared {\n",
		New:  "\t\tif shared || !shared {\n",
		Why:  "purging one subscription would delete the tenant asset other connectors still write, resolving findings that come straight back",
	},
	{
		Guard: "TestNSGAllowsWorldAnyPort_UDP", Pkg: "./internal/checks",
		File: "internal/checks/azure.go",
		Old:  "out = append(out, r.FromPort, r.ToPort+1)",
		New:  "out = append(out, r.FromPort)",
		Why:  "probing only rule starts misses the ports a partial higher-priority deny leaves open, so an open UDP range reads as closed",
	},
	{
		Guard: "TestNSGAllPortsRollup_OneFindingPerRule", Pkg: "./internal/checks",
		File: "internal/checks/azure.go",
		Old:  "return nsgFirstMatch(nsgWorldRules(a), \"tcp\", port) == nsgAllowedNarrow",
		New:  "return nsgFirstMatch(nsgWorldRules(a), \"tcp\", port) != nsgDenied",
		Why:  "one allow-everything NSG rule fans out into an RDP, SSH, WinRM and HTTP finding on top of the rollup — five findings for one root cause",
	},
	{
		Guard: "TestStorageKeyChecks_StepAsideWhenSharedKeyDisabled", Pkg: "./internal/checks",
		File: "internal/checks/azure_storage_account.go",
		Old:  "\t\tif a.Metadata[\"allow_shared_key_access\"] != \"true\" {\n\t\t\treturn false\n\t\t}\n",
		New:  "",
		Why:  "account keys that cannot authenticate are reported as live stale credentials at Medium",
	},
	{
		Guard: "TestWAFPolicies", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/waf_policies.go",
		Old:  "\t\tif !ok || p.state == \"\" {\n\t\t\tdelete(a.Metadata, \"waf_enabled\")\n\t\t\tcontinue\n\t\t}\n",
		New:  "\t\tif !ok || p.state == \"\" {\n\t\t\tcontinue\n\t\t}\n",
		Why:  "a failed WAF policy listing leaves every gateway with an attached policy reading as WAF-protected, so a Disabled policy passes CIS 7.10",
	},
	{
		Guard: "TestReadNetworkWatchers_FlowLogPaging", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/network_watcher.go",
		Old:  "\t\t\t\t\treturn networkWatchers{}, fmt.Errorf(\"readNetworkWatchers: list flow logs of %s: %w\", *w.ID, err)\n",
		New:  "\t\t\t\t\tbreak\n",
		Why:  "a failed flow-log page ends the listing early and every VNet on the unread pages reads as having no flow log",
	},
	{
		Guard: "TestStorageServiceMetadata", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/storage_services.go",
		Old:  "blob service properties unreadable\")\n\t\t} else {\n",
		New:  "blob service properties unreadable\")\n\t\t\tblobServiceMetadata(p, meta)\n\t\t} else {\n",
		Why:  "an unreadable blob service is written as soft delete and versioning off — a 403 becomes a Low finding on every account",
	},
	{
		Guard: "TestVMAssetWithNICs_UnreadNICIsUnknown", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/vms.go",
		Old:  "\t\t\tnic, err := getNIC(nicID)\n\t\t\tif err != nil {\n\t\t\t\tnicsKnown = false\n",
		New:  "\t\t\tnic, err := getNIC(nicID)\n\t\t\tif err != nil {\n",
		Why:  "a VM whose NIC read failed is written direct_public_ip=false, so its public-IP finding closes as fixed",
	},
	{
		Guard: "TestVMAssetWithNICs_AssociatedPublicIPWithoutAddress", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/vms.go",
		Old:  "\tcase public:\n",
		New:  "\tcase public && vmAsset.PublicIP != \"\":\n",
		Why:  "a stopped VM whose dynamic public IP has no address is written direct_public_ip=false, so its public-IP finding closes as fixed",
	},
	{
		Guard: "TestVMAssetWithNICs_NICWithoutPropertiesIsUnknown", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/vms.go",
		Old:  "\tif !complete {\n\t\tnicsKnown = false\n",
		New:  "\tif !complete {\n",
		Why:  "a VM whose NIC came back without properties is written direct_public_ip=false, so its public-IP finding closes as fixed",
	},
	{
		Guard: "TestExposureWithoutPropertiesIsUnknown", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/sql.go",
		Old:  "\tif srv.Properties == nil {\n\t\tmeta[\"public_access\"] = publicAccessUnknown\n",
		New:  "\tif srv.Properties == nil {\n\t\tmeta[\"public\"] = \"false\"\n",
		Why:  "a SQL server returned without properties is written public=false, so its public-network finding closes as fixed",
	},
	{
		Guard: "TestAssessSafety_UnreadDependentsCarryNoClass", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/safety.go",
		Old:  "\tif safetyUnassessableTypes[f.ResourceType] || asset.DependentsUnread(seed) {\n",
		New:  "\tif safetyUnassessableTypes[f.ResourceType] {\n",
		Why:  "a secret whose IAM policy was unreadable has zero accesses_secret edges and is graded safe, so it lands in the Start-here worklist",
	},
	{
		Guard: "TestAssessImpact_UnreadSeedDependents", Pkg: "./internal/app/respond",
		File: "internal/app/respond/impact.go",
		Old:  "\t\tDependentsKnown: dependentsKnown && !asset.DependentsUnread(seed),\n",
		New:  "\t\tDependentsKnown: dependentsKnown,\n",
		Why:  "a secret whose IAM policy was unreadable reads as measured to have no dependents, and a fix on it is banded safe",
	},
	{
		Guard: "TestCollectSecrets_UnreadPolicyIsUnknownAccess", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/secrets.go",
		Old:  "asset.MetaAccessorsKnown: fmt.Sprintf(\"%t\", aErr == nil),",
		New:  "asset.MetaAccessorsKnown: \"true\",",
		Why:  "a secret whose IAM policy could not be read looks like one no service account can access",
	},
	{
		Guard: "TestAzureAKSChecks_OneFindingPerRootCause", Pkg: "./internal/checks",
		File: "internal/checks/azure_aks.go",
		Old:  "\t\tif r == \"0.0.0.0/0\" {\n",
		New:  "\t\tif r == \"\" {\n",
		Why:  "an authorized range of 0.0.0.0/0 reads as a restricted API server and the internet-open cluster is graded Low instead of High",
	},
	{
		Guard: "TestAzureAKSChecks_OneFindingPerRootCause", Pkg: "./internal/checks",
		File: "internal/checks/azure_aks.go",
		Old:  "\t\treturn a.Metadata[\"entra_integration\"] == \"true\" && a.Metadata[\"local_accounts_disabled\"] == \"false\"\n",
		New:  "\t\treturn a.Metadata[\"local_accounts_disabled\"] == \"false\"\n",
		Why:  "a cluster without Entra integration gets a local-accounts finding on top of the Entra one — two findings for one root cause",
	},
	{
		Guard: "TestStorageKeyUntrackedIsStale", Pkg: "./internal/checks",
		File: "internal/checks/azure_storage_account.go",
		Old:  "\tif created == storageKeyUntracked {\n\t\treturn true\n\t}\n",
		New:  "",
		Why:  "a key never regenerated since Azure began recording creation times — the oldest keys there are — reads as unknown and is never reported",
	},

	// ── asset: ephemeral liveness + the OPTIMIZE job ────────────────────
	{
		Guard: "TestEphemeralTypesMatchTheLivenessCondition", Pkg: "./internal/app/asset",
		File: "internal/app/asset/optimize.go",
		Old:  "var EphemeralTypes = []string{\"k8s_pod\", \"container\", \"k8s_job\"}",
		New:  "var EphemeralTypes = []string{\"k8s_pod\", \"k8s_job\"}",
		Why:  "drift between the sweep's resolve-on-absence set and the graph's liveness filter resolves findings for a type the graph still trusts",
	},
	{
		Guard: "TestEphemeralLivenessArithmetic", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "- INTERVAL 72 HOUR)`",
		New:  "- INTERVAL 24 HOUR)`",
		Why:  "shortening the grace window resolves findings on pods that are merely late — every Go-level test runs against a fake that reimplements this",
	},
	{
		Guard: "TestEveryCHRepoMethodInThisFileHasAPerQueryTimeout", Pkg: "./internal/app/asset",
		File: "internal/app/asset/optimize.go",
		Old: "\tqCtx, cancel := context.WithTimeout(ctx, OptimizeTableTimeout)\n" +
			"\tdefer cancel()\n" +
			"\tqCtx = r.ch.WithQuerySettings(qCtx, map[string]any{",
		New: "\tqCtx := r.ch.WithQuerySettings(ctx, map[string]any{",
		Why: "a ClickHouse call with no deadline of its own: OPTIMIZE FINAL has no incremental unit, so one slow table eats the whole pass budget",
	},
	{
		Guard: "TestOptimizeTableBoundsTheServerToo", Pkg: "./internal/app/asset",
		File: "internal/app/asset/optimize.go",
		Old:  "\t\t\"max_execution_time\": int(OptimizeTableTimeout.Seconds()),",
		New:  "\t\t\"max_threads\": 4,",
		Why:  "a client-side cancel does not stop a running merge server-side, so a runaway merge keeps saturating ClickHouse CPU",
	},
	{
		Guard: "TestOptimizableTablesAreKnownReplacingMergeTrees", Pkg: "./internal/app/asset",
		File: "internal/app/asset/optimize.go",
		Old:  "\"findings\", \"assets\"}",
		New:  "\"findings\", \"asstes\"}",
		Why:  "a typo in the optimizable-table list makes the job silently error every tick, or optimize a table nobody meant to touch",
	},
	{
		Guard: "TestRepoCommentDoesNotContradictOptimizableTables", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "\t// assetSummary and the List query are NOT here: both apply inventoryReadCond,\n",
		New:  "\t// assetSummary never optimizes assets; both queries apply inventoryReadCond,\n",
		Why:  "repo.go's load-bearing comment has been wrong twice in opposite directions, both times as plausible prose beside code that said otherwise",
	},

	// ── cmd/graph wiring ────────────────────────────────────────────────

	// ── admin gating, audit wiring, migration safety ────────────────────
	{
		Guard: "TestEveryWriteRouteIsGatedOrExempt", Pkg: "./internal/httpsrv",
		File: "internal/httpsrv/server.go",
		Old:  "\tmux.HandleFunc(\"POST /api/users\", authH.RequireAuth(authH.RequireSession(auth.RequireRole(auth.RoleAdmin, authH.CreateUser))))",
		New:  "\tmux.HandleFunc(\"POST /api/users\", authH.RequireAuth(authH.RequireSession(authH.CreateUser)))",
		Why: "a state-changing route losing its role gate — the drift the hand-maintained list showed " +
			"(seven writes missing, including both connector credential writes)",
		// This mutation used to be a gofmt-style line split, which is what
		// EXPOSED the old regex: it required auth.RequireRole on the same
		// physical line as HandleFunc, so splitting the line dropped the route
		// from the derived set with every assertion still green. The AST parse
		// that replaced it sees through formatting, so the split is now a no-op
		// and would make this row vacuous. Removing the gate outright is the
		// bug the guard actually exists to catch.
	},
	{
		Guard: "TestHighImpactWritesRequireSession", Pkg: "./internal/httpsrv",
		File: "internal/httpsrv/server.go",
		Old:  "authH.RequireAuth(authH.RequireSession(auth.RequireRole(auth.RoleAdmin, h.Policy.Update)))",
		New:  "authH.RequireAuth(auth.RequireRole(auth.RoleAdmin, h.Policy.Update))",
		Why: "a session-only admin write losing RequireSession, so an admin API key an agent holds " +
			"can loosen the approval policy with no person involved and no refusal row",
	},
	{
		Guard: "TestChartAuthHardeningValues", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/deployment-serve.yaml",
		Old:  "- name: REQUIRE_ADMIN_TOTP\n  value: \"true\"",
		New:  "- name: REQUIRE_ADMIN_MFA\n  value: \"true\"",
		Why: "config.requireAdminTotp rendering an env name serve never reads, so the chart's MFA " +
			"switch does nothing while the install looks hardened",
	},
	{
		Guard: "TestChartAuthHardeningValues", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/deployment-serve.yaml",
		Old:  "- name: TLS_PROXY\n  value: \"true\"",
		New:  "- name: TLS_PROXIED\n  value: \"true\"",
		Why: "config.tlsProxy rendering an env name serve never reads, so the hardened gate is " +
			"satisfied while serve sends no HSTS behind the ingress",
	},
	{
		Guard: "TestHardenedScriptCoversEveryCheck", Pkg: "./cmd/graph",
		File: "scripts/check-chart-hardened.sh",
		Old:  "refuses worker.pprofPort --set-string worker.pprofPort=6060\n",
		New:  "",
		Why: "a hardened check loses the CI case that trips it, so a template edit that stops " +
			"it firing ships with every check still green",
	},
	{
		Guard: "TestHardenedRefusesEveryDangerousFlag", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/checks/hardened.yaml",
		Old:  `"COOKIE_INSECURE" "OAUTH_REDIRECT_FROM_HOST"`,
		New:  `"OAUTH_REDIRECT_FROM_HOST"`,
		Why: "a dangerous flag drops out of the hardened refusal list, so extraEnv can set " +
			"COOKIE_INSECURE on an install that renders as hardened",
	},
	{
		Guard: "TestHardenedRefusesSignInEnv", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/checks/hardened.yaml",
		Old:  `"OKTA_CLIENT_ID" "OKTA_CLIENT_SECRET" "OKTA_DOMAIN"`,
		New:  `"OKTA_CLIENT_ID" "OKTA_CLIENT_SECRET"`,
		Why: "a sign-in variable drops out of the hardened extraEnv refusals, so an entry can point " +
			"Okta sign-in at another tenant on an install that renders as hardened",
	},
	{
		Guard: "TestHardenedOverlayLeavesOperatorValuesEmpty", Pkg: "./cmd/graph",
		File: "deploy/helm-values/hardened.yaml",
		Old:  "  # cannot change under a moved tag.\n  digest: \"\"",
		New:  "  # cannot change under a moved tag.\n  digest: \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"",
		Why: "the overlay ships a value only the operator knows, so the overlay alone renders " +
			"and an install runs an image nobody looked up or verified",
	},
	{
		Guard: "TestHardenedRoleMappingClassMatchesSplitCSV", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/checks/hardened.yaml",
		Old:  "regexMatch `[^,\\t\\n\\v\\f\\r\\x{85}\\p{Z}]`",
		New:  "regexMatch `[^,\\s]`",
		Why: "the role-mapping check counts a no-break space as a mapping while serve's splitCSV " +
			"trims it away, so an install with no admin mapping renders as hardened and its first " +
			"SSO sign-in becomes admin",
	},
	{
		Guard: "TestHardenedChecksRenderNothing", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/checks/hardened.yaml",
		Old:  "{{- with $gaps }}",
		New:  "kind: ConfigMap\n{{- with $gaps }}",
		Why:  "the checks template emits content of its own, so hardened: true adds an object to the install instead of only refusing a render",
	},
	{
		Guard: "TestExecutorIsWiredWithAudit", Pkg: "./cmd/graph",
		File: "cmd/graph/serve.go",
		// The constructor is now a multi-line option chain, which is exactly what
		// broke the old regex-based guard: it required .WithAudit( on the same
		// physical line and reported a correctly-wired call as unwired. The guard
		// is an AST walk now, so the mutation has to remove the option outright
		// rather than merely reformat it.
		Old: "executor.NewService(connectorSvc).\n\t\tWithAudit(executorAudit).\n\t\tWithApprovals(executorApprover)",
		New: "executor.NewService(connectorSvc).\n\t\tWithApprovals(executorApprover)",
		Why: "a construction that forgets the audit option compiles and looks identical to one that does not — while the doc comment still promises every execution is audited",
	},
	{
		Guard: "TestOnlyHumanTransportsBuildExecutionRequests", Pkg: "./internal/app/executor",
		File: "internal/app/mcp/tools_cloud.go",
		Old:  "RequireGrant:  true,",
		New:  "RequireGrant:  false,",
		Why: "the MCP execute_action tool stops demanding a different admin's grant: an LLM client holding an admin " +
			"key — reading attacker-influenced findings — could then mutate the cloud with no person saying yes",
	},
	{
		Guard: "TestScoringAndDecisionPackagesDoNotImportNotes", Pkg: "./internal/app/note",
		File: "internal/app/belief/domain.go",
		Old:  "import (\n\t\"errors\"\n\t\"time\"\n",
		New:  "import (\n\t\"errors\"\n\t\"time\"\n\n\t_ \"github.com/vulngraph/vulngraph/internal/app/note\"\n",
		Why: "the belief package that forms a finding's severity judgment starts importing the note domain: " +
			"free text a person or agent wrote could then steer a score or a decision",
	},
	{
		Guard: "TestScoringAndDecisionPackagesDoNotImportNotes", Pkg: "./internal/app/note",
		File: "internal/app/belief/domain.go",
		Old:  "import (\n\t\"errors\"\n\t\"time\"\n",
		New:  "import (\n\t\"errors\"\n\t\"time\"\n\n\t_ \"github.com/vulngraph/vulngraph/internal/app/runtimeevent\"\n",
		Why: "the belief package that forms a finding's severity judgment starts importing the runtime-event domain: " +
			"events a customer's sensor sent could then steer a score or a decision",
	},
	{
		Guard: "TestOnlyThePromotionPathWritesAlertOnlyFindings", Pkg: "./internal/app/note",
		File: "internal/collect/azure/defender_alerts.go",
		Old:  "\t\tSource:       DefenderSource,\n",
		New:  "\t\tSource:       finding.AlertOnlySource,\n",
		Why: "a second producer writes alert-only runtime_sensor findings: rows the scoring paths skip by source would " +
			"then come from somewhere other than the one reviewed, rate-limited, opt-in promotion path (ADR 103)",
	},
	{
		Guard: "TestOnlyThePromotionPathWritesAlertOnlyFindings", Pkg: "./internal/app/note",
		File: "internal/app/runtimeevent/promote.go",
		Old:  "import (\n\t\"context\"\n",
		New:  "import (\n\t\"context\"\n\n\t_ \"github.com/vulngraph/vulngraph/internal/app/enrich\"\n",
		Why:  "the promotion path imports the enrich package: a sensor event could then reach scoring directly (ADR 103)",
	},
	{
		Guard: "TestFindingsReadersExcludeAlertOnly", Pkg: "./internal/app/finding",
		File: "internal/app/finding/repo.go",
		Old:  "\t\tWHERE resolved_at < toDateTime('2000-01-01 00:00:00') AND ` + NotAlertOnlyCond + ` AND %s\n",
		New:  "\t\tWHERE resolved_at < toDateTime('2000-01-01 00:00:00') AND %s\n",
		Why:  "the open-findings CTE behind compliance and the compliance export counts alert-only runtime findings: a rule a runtime_events key names after a real check would fail that control (ADR 103)",
	},
	{
		Guard: "TestPromotion_RuleNameIsNeverACheckID", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/promote.go",
		Old:  "\t\tCheckID:      alertCheckID(ev.Rule),\n",
		New:  "\t\tCheckID:      ev.Rule,\n",
		Why:  "an alert-only finding's check id is the sensor's bare rule name, which a runtime_events key holder chooses: naming it after a real check fails that compliance control and joins its cluster",
	},
	{
		Guard: "TestEnrich_RefusesAlertOnly", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/service.go",
		Old:  "\tif f.AlertOnly() {\n\t\treturn Score{}, fmt.Errorf(\"Enrich: %s: %w\", f.ID, ErrAlertOnly)\n",
		New:  "\tif false {\n\t\treturn Score{}, fmt.Errorf(\"Enrich: %s: %w\", f.ID, ErrAlertOnly)\n",
		Why:  "enrich scores an alert-only runtime sensor finding, whose text a runtime_events key wrote (ADR 103)",
	},
	{
		Guard: "TestEnrichWorker_SkipsAlertOnly", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich.go",
		Old:  "\tif f.AlertOnly() {\n\t\treturn nil\n\t}\n",
		New:  "\tif false {\n\t\treturn nil\n\t}\n",
		Why:  "the enrich worker scores an alert-only runtime sensor finding (ADR 103)",
	},
	{
		Guard: "TestRespondWorker_CancelsAlertOnly", Pkg: "./internal/jobs",
		File: "internal/jobs/respond.go",
		Old:  "\tif job.Args.Finding.AlertOnly() {\n",
		New:  "\tif false {\n",
		Why:  "the respond worker proposes remediation for an alert-only runtime sensor finding (ADR 103)",
	},
	{
		Guard: "TestAdjudicateWorker_SkipsAlertOnly", Pkg: "./internal/jobs",
		File: "internal/jobs/adjudicate.go",
		Old:  "\t\tif f.AlertOnly() {\n\t\t\tcontinue\n\t\t}\n",
		New:  "\t\tif false {\n\t\t\tcontinue\n\t\t}\n",
		Why:  "an alert-only runtime sensor finding becomes a belief candidate (ADR 103)",
	},
	{
		Guard: "TestDecide_RefusesAlertOnly", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\tif f.AlertOnly() {\n\t\treturn Decision{}, fmt.Errorf(\"Decide: %s: %w\", f.ID, ErrAlertOnly)\n",
		New:  "\tif false {\n\t\treturn Decision{}, fmt.Errorf(\"Decide: %s: %w\", f.ID, ErrAlertOnly)\n",
		Why:  "respond decides on an alert-only runtime sensor finding (ADR 103)",
	},
	{
		Guard: "TestSuppress_RefusesAlertOnly", Pkg: "./internal/app/suppress",
		File: "internal/app/suppress/service.go",
		Old:  "\t\tif finding.AlertOnlyID(id) {\n",
		New:  "\t\tif false && finding.AlertOnlyID(id) {\n",
		Why:  "an alert-only runtime sensor finding can be suppressed (ADR 103)",
	},
	{
		Guard: "TestCollectDefenderAlerts_PartialReadClosesNothing", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/defender_alerts.go",
		Old:  "\t\treturn defenderAlerts{}, fmt.Errorf(\"collectDefenderAlerts: %w\", err)\n",
		New:  "\t\treturn mapDefenderAlerts(alerts, inventory, now), nil\n",
		Why:  "a Defender listing that failed part-way is used as complete: its findings and closures stand and the listing reconcile closes every alert the failed pages held",
	},
	{
		Guard: "TestMapDefenderAlert_IDIsStable", Pkg: "./internal/collect/azure",
		File: "internal/collect/azure/defender_alerts.go",
		Old:  "\tid := dbutil.DeterministicID(DefenderSource, strings.ToLower(alertResourceID(a)), p.AlertType)\n",
		New:  "\tid := dbutil.DeterministicID(DefenderSource, resourceID, p.AlertType)\n",
		Why:  "the Defender finding id hashes the inventory's or Defender's spelling of the ARM id, so it changes as the asset comes and goes",
	},
	{
		Guard: "TestAlignGuardDutyPods_RefusesAmbiguityAndErrors", Pkg: "./internal/jobs",
		File: "internal/jobs/guardduty_pods.go",
		Old:  "if prev, dup := byIssuer[iss]; dup && prev != c.Region {",
		New:  "if prev, dup := byIssuer[iss]; false && dup && prev != c.Region {",
		Why:  "two Kubernetes clusters stating the same OIDC issuer no longer block the join: a GuardDuty finding moves onto a pod in whichever cluster was listed last",
	},
	{
		Guard: "TestAlignGuardDutyPods_JoinsOnIssuer", Pkg: "./internal/jobs",
		File: "internal/jobs/guardduty_pods.go",
		Old:  "if !ok || !isLive[id] || p.Region != clusterOf[id] {",
		New:  "if !ok || p.Region != clusterOf[id] {",
		Why:  "a first move attaches a GuardDuty finding to a pod row that is not live, such as an older incarnation of a reused StatefulSet pod name",
	},
	{
		Guard: "TestAlignGuardDutyPods_PodDeletedGuardDutyStillListing", Pkg: "./internal/jobs",
		File: "internal/jobs/guardduty_pods.go",
		Old:  "\t\t\tout[i] = f.ResourceID\n",
		New:  "",
		Why:  "a moved GuardDuty finding moves back to the EKS ARN once its pod dies, reopening under the ARN and going through enrichment and alerting again",
	},
	{
		Guard: "TestResolveFindingsForDeletedAssets_LeavesListedThreats", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_lifecycle.go",
		Old:  "\t\t\tif !f.Resolved() && !derivedFromGroup(f) && !listingOwned(f) {\n",
		New:  "\t\t\tif !f.Resolved() && !derivedFromGroup(f) {\n",
		Why:  "a provider-listed threat is resolved for its deleted resource while the provider still lists it, so the next listing reopens it, changed",
	},
	{
		Guard: "TestDrift_UnknownIsNeverDriftOrClean", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/drift.go",
		Old:  "\tif execpath.Unresolved(binary) || !set.Complete || set.Present == nil {\n",
		New:  "\tif execpath.Unresolved(binary) || set.Present == nil {\n",
		Why:  "an image whose executable set is incomplete gives a drift verdict: a path the set may simply be missing reads as drift",
	},
	{
		Guard: "TestDrift_UnresolvablePathsAreUnknown", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/drift.go",
		Old:  "\tfor _, v := range append(execpath.Variants(binary), execpath.Ancestors(binary)...) {\n",
		New:  "\tfor _, v := range execpath.Variants(binary) {\n",
		Why:  "a path through one of the image's directory symlinks (/usr/lib/jvm/default-java/bin/java) reads as drift",
	},
	{
		Guard: "TestDrift_ChargedToTheEventBudget", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/service.go",
		Old:  "s.chargedDrift(ctx, p, s.driftRows(ctx, cluster, batch.Events, targets, Row{IngestedAt: now.UTC()}))",
		New:  "s.driftRows(ctx, cluster, batch.Events, targets, Row{IngestedAt: now.UTC()})",
		Why:  "derived drift samples are stored without spending the key's stored-events budget",
	},
	{
		Guard: "TestContentScan_UnreadLayerIsAGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "\tif w.incomplete != \"\" {\n\t\tw.content.Incomplete(",
		New:  "\tif false {\n\t\tw.content.Incomplete(",
		Why:  "a layer walk that stopped early reports a complete content scan, so an image with unread layers reads as holding no secret",
	},
	{
		Guard: "TestContentScan_SecretDeletedInALaterLayerIsFound", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "\t\tif hdr.Typeflag == tar.TypeReg {\n\t\t\treturn w.scanRemoved(clean, hdr.Size, tr)\n\t\t}\n",
		New:  "",
		Why:  "COPY creds; RUN rm creds: the file a later layer deletes is never searched, although the earlier layer still holds it",
	},
	{
		Guard: "TestPromotion_ReplayedBacklogRaisesOnce", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/promote.go",
		Old:  "func alertHour(r Row) time.Time { return r.IngestedAt.UTC().Truncate(time.Hour) }",
		New:  "func alertHour(r Row) time.Time { return r.ObservedAt.UTC().Truncate(time.Hour) }",
		Why:  "the alert hour is the sensor's timestamp, so a replayed backlog raises one alert per past hour",
	},
	{
		Guard: "TestPromotion_FailedWriteSpendsNoBudget", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/promote.go",
		Old:  "\t\ts.promote.budget.Refund(p.KeyID, len(out))\n",
		New:  "",
		Why:  "alerts whose finding could not be stored still spend the key's promotion budget, so the burst is gone when storage returns",
	},
	{
		Guard: "TestAlertDelivery_SendsOnce", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/alert_delivery.go",
		Old:  "\tif sent[findingID] {\n",
		New:  "\tif false && sent[findingID] {\n",
		Why:  "a runtime alert job ignores its delivery record, so a River retry or the sweep's re-enqueue pages people again",
	},
	{
		Guard: "TestAlertDelivery_FailureIsRetried", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/alert_delivery.go",
		Old:  "\tif res.Eligible > 0 && res.Delivered == 0 {\n",
		New:  "\tif false && res.Eligible > 0 && res.Delivered == 0 {\n",
		Why:  "a runtime alert every accepting channel failed to deliver is recorded as sent and never retried",
	},
	{
		Guard: "TestDecode_SysdigSeverityAndTimestampUnits", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/parse_sensors.go",
		Old:  "\tcase n >= 0 && n <= 3:\n\t\treturn \"error\"\n",
		New:  "\tcase n >= 0 && n <= 3:\n\t\treturn severityLevels[n]\n",
		Why:  "Sysdig's High (0 to 3) is read as Falco's emergency, alert or critical and raises runtime alerts",
	},
	{
		Guard: "TestRuntimeImpact_CountsWhatTheListLeavesOut", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/runtime_impact.go",
		Old:  "\t\t\t\tomitted[id] = true\n",
		New:  "",
		Why:  "images past the impact cap are dropped silently, so a short list reads as everything the containers run",
	},
	{
		Guard: "TestDrift_MergedUsrRootsAreNotDirectorySymlinks", Pkg: "./internal/app/runtimeevent",
		File: "internal/execpath/execpath.go",
		Old:  "\t\tseen[strings.TrimSuffix(d, \"/\")] = true\n",
		New:  "\t\t_ = d\n",
		Why:  "on a merged-/usr image /bin and /lib are symlinks in the set, so every exec under /bin, /usr/bin and the library directories gets no drift verdict and a dropped /usr/bin/xmrig is never drift",
	},
	{
		Guard: "TestContentScan_RemovedFilesCannotStarveLiveOnes", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/contentscan/contentscan.go",
		Old:  "\tif removed {\n\t\tb = &z.removed\n\t}\n",
		New:  "",
		Why:  "removed files spend the live files' budget, and layers are read newest-first, so a build tree a later layer deletes starves the base layers the container runs of their secret scan",
	},
	{
		Guard: "TestGuardDutyUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "\tif len(u.regions) == 0 {\n",
		New:  "\tif true {\n",
		Why:  "a GuardDuty listing that fails or is capped every sweep leaves its threats, those on deleted resources included, open forever with nothing saying the listing is broken",
	},
	{
		Guard: "TestSCCWorker_FailedFetchIsAVisibleGap", Pkg: "./internal/jobs",
		File: "internal/jobs/scc.go",
		Old:  "\t\tw.recordUnread(ctx, err)\n",
		New:  "",
		Why:  "an SCC fetch that fails every run leaves its threats, those on deleted resources included, open forever with nothing saying the listing is broken",
	},
	{
		Guard: "TestContentScan_RemovedHitsCannotHideLiveOnes", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/contentscan/contentscan.go",
		Old:  "\tif h.Removed {\n\t\tb = &z.removed\n\t}\n",
		New:  "",
		Why:  "hits on files a later layer deletes spend the live files' hit cap, so ten deleted .env files hide the secret the container ships",
	},
	{
		Guard: "TestRemovedFilesGetHalfTheDeadline", Pkg: "./internal/scanner/contentscan",
		File: "internal/scanner/contentscan/contentscan.go",
		Old:  "\t\tdeadline /= 2\n",
		New:  "",
		Why:  "removed files may spend the whole content-scan deadline, so a deleted tree read first leaves no time for the live layers",
	},
	{
		Guard: "TestSCCWorker_TimedOutFetchStillOpensTheGap", Pkg: "./internal/jobs",
		File: "internal/jobs/scc.go",
		Old:  "recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)",
		New:  "recordCtx, cancel := context.WithTimeout(ctx, 30*time.Second)",
		Why:  "the listing-unread finding is written on the job context, which a fetch that timed out has already ended, so the usual SCC failure never opens it",
	},
	{
		Guard: "TestSCCWorker_FailedFetchIsAVisibleGap", Pkg: "./internal/jobs",
		File: "internal/jobs/scc.go",
		Old:  "\t\tw.closeUnread(ctx)\n",
		New:  "",
		Why:  "the SCC listing-unread finding is never closed once fetches succeed again, so a healed listing reads as broken forever",
	},
	{
		Guard: "TestAlertDelivery_RecordSurvivesCancel", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/alert_delivery.go",
		Old:  "recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)",
		New:  "recordCtx, cancel := context.WithTimeout(ctx, 10*time.Second)",
		Why:  "the delivery record after a send uses the job context, so a slow webhook that ends the job loses it and the retry pages everyone again",
	},
	{
		Guard: "TestAlertOnlyScanProbes", Pkg: "./internal/app/finding",
		File:        "internal/app/finding/alert_only_scan_test.go",
		Old:         "\t\t\tif condScopes[s] {\n",
		New:         "\t\t\tif len(condScopes) > 0 {\n",
		Why:         "the alert-only scan accepts the condition anywhere in the query, so a condition only in an inner IN subquery passes while the outer read still returns alert-only findings",
		MutatesTest: true,
	},
	{
		Guard: "TestFindingsReadersExcludeAlertOnly", Pkg: "./internal/app/finding",
		File: "internal/app/enrich/peers.go",
		Old:  " WHERE ` + finding.NotAlertOnlyCond + ` AND id IN (SELECT id FROM findings WHERE resource_id IN (%s)\n",
		New:  " WHERE id IN (SELECT id FROM findings WHERE resource_id IN (%s)\n",
		Why:  "the peers read filters alert-only findings only in its inner IN subquery, so the outer read of findings is not itself filtered",
	},
	{
		Guard: "TestAlertDelivery_UndeliveredRotates", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/alert_delivery.go",
		Old:  "\tstart := d.cursor\n",
		New:  "\tstart := \"\"\n\t_ = d.cursor\n",
		Why:  "every sweep starts from the lowest id, so alerts there that keep failing fill each batch and higher ids are never sent",
	},
	{
		Guard: "TestAlertDelivery_UndeliveredTimeBudget", Pkg: "./internal/app/runtimeevent",
		File: "internal/app/runtimeevent/alert_delivery.go",
		Old:  "\t\tif d.now().Sub(began) > sweepReadBudget {\n",
		New:  "\t\tif false {\n",
		Why:  "the sweep reads up to its page bound whatever the time, so a slow ClickHouse runs it past the job's 2-minute timeout and nothing found is enqueued",
	},
	{
		Guard: "TestGuardDutyUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "\t\tu.regions[region] = \"region denied to the connector (every call refused)\"\n",
		New:  "\t\tdelete(u.regions, region)\n",
		Why:  "a region denied to the connector as a whole drops out of the GuardDuty listing-unread finding, so threats there stay open with nothing saying the listing was never read",
	},
	{
		Guard: "TestGuardDutyUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "\t\tif u.complete > 0 && len(result.UnreadScopes) == 0 && !u.regionsUnknown {\n",
		New:  "\t\tif len(result.UnreadScopes) == 0 && !u.regionsUnknown {\n",
		Why:  "a sweep that read no GuardDuty listing at all (no credentials) closes the listing-unread finding as if every region had been read",
	},
	{
		Guard: "TestChartRuntimeEventFindingsOffByDefault", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/values.yaml",
		Old:  "  runtimeEventFindings: \"off\"\n",
		New:  "  runtimeEventFindings: \"critical\"\n",
		Why: "the chart turns runtime sensor alerts on by default: every deployment would page on whatever a " +
			"runtime_events key sends, which ADR 103 makes an explicit operator choice",
	},
	{
		Guard: "TestSuppressIsWiredWithAudit", Pkg: "./cmd/graph",
		File: "cmd/graph/worker.go",
		Old:  "suppress.NewService(suppress.NewPGRepo(pool)).WithAudit(suppress.NewCHAuditRepo(ch))",
		New:  "suppress.NewService(suppress.NewPGRepo(pool))",
		Why:  "the same silent-drop on the worker's suppress wiring — human-triggered writes that never reach audit_events",
	},
	{
		Guard: "TestAdminServicesAreWiredWithAudit", Pkg: "./cmd/graph",
		File: "cmd/graph/serve.go",
		Old:  "WithOrgDiscoverer(newAWSOrgDiscoverer()).\n\t\tWithAudit(adminAudit)",
		New:  "WithOrgDiscoverer(newAWSOrgDiscoverer())",
		Why:  "a connector switched to read_write, created, deleted or purged leaves no audit_events row, and nothing fails",
	},

	{
		Guard: "TestSetMode_IsAuditedWithBeforeAndAfter", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service.go",
		Old:  "\ts.record(ctx, AuditActionModeChange, id, map[string]any{\"before\": string(before), \"after\": string(mode)})\n",
		New:  "\t_ = before\n",
		Why:  "the in-app gate before every cloud mutation opens with no record of who opened it",
	},
	{
		Guard: "TestRequireAdminTOTP_RefusesPasswordSignInWithoutTOTP", Pkg: "./internal/app/auth",
		File: "internal/app/auth/service.go",
		Old:  "if s.requireAdminTOTP && creds.Role == RoleAdmin && creds.TOTPSecret == \"\" {",
		New:  "if false && s.requireAdminTOTP && creds.Role == RoleAdmin && creds.TOTPSecret == \"\" {",
		Why:  "REQUIRE_ADMIN_TOTP=true still lets an admin with no TOTP enrolled sign in with a password alone",
	},
	{
		Guard: "TestLLMConsumersAreMetered", Pkg: "./cmd/graph",
		File: "cmd/graph/worker.go",
		Old:  "reason.New(llmUsage.Client(llmClient, llmusage.PurposeReason), getenv(\"REASON_MODEL\"))",
		New:  "reason.New(llmClient, getenv(\"REASON_MODEL\"))",
		Why:  "a raw provider client handed to a consumer spends with no ledger row and no budget check — the monthly cap bypassed silently",
	},
	{
		Guard: "TestObsSourcesAreAllWired", Pkg: "./cmd/graph",
		File: "cmd/graph/worker_metrics.go",
		// Removes only the field's code, not its preceding doc comment — the
		// comment orphans harmlessly above ConnectorCoverage's field for the
		// duration of the mutation, which the guard (an AST walk over the
		// obs.Sources{} literal's keys) never reads anyway.
		Old: "\t\tSourceActivity: func(ctx context.Context) []obs.SourceActivityStat {\n" +
			"\t\t\tstats, err := findingSvc.SourceActivity(ctx)\n" +
			"\t\t\tif err != nil {\n" +
			"\t\t\t\treturn nil\n" +
			"\t\t\t}\n" +
			"\t\t\tout := make([]obs.SourceActivityStat, len(stats))\n" +
			"\t\t\tfor i, s := range stats {\n" +
			"\t\t\t\tout[i] = obs.SourceActivityStat{Source: s.Source, LastActivityUnix: s.LastActivityUnix}\n" +
			"\t\t\t}\n" +
			"\t\t\treturn out\n" +
			"\t\t},\n",
		New: "",
		Why: "a field added to obs.Sources and never wired into registerMetricsSources compiles clean and looks " +
			"identical to one that is — the shape that lets a metric such as SourceActivity ship dark, " +
			"caught only by an absent() tripwire alert rather than any test",
	},
	{
		Guard: "TestAdvisoryLockWaitIsBounded", Pkg: "./internal/migrate",
		File: "internal/migrate/migrate.go",
		Old:  "const lockTimeout = \"30s\"",
		New:  "const lockTimeout = \"3m\"",
		Why:  "an advisory-lock wait longer than the init container's patience turns a contended boot into a wedged one",
	},
	{
		Guard: "TestEveryQueueConsumingClientDisablesTheReindexer", Pkg: "./internal/jobs",
		File: "internal/jobs/client.go",
		Old:  "\t\tPeriodicJobs:         buildPeriodicJobs(cfg),\n\t\tReindexerSchedule:    reindexerSchedule,\n",
		New:  "\t\tPeriodicJobs:         buildPeriodicJobs(cfg),\n",
		Why:  "a queue-consuming client that leaves River's reindexer on runs it concurrently with the other pods' copies",
	},
	{
		Guard: "TestEveryElectableClientConfiguresSoftStopTimeout", Pkg: "./internal/jobs",
		File: "internal/jobs/client.go",
		Old:  "\t\tReindexerSchedule:    reindexerSchedule,\n\t\tSoftStopTimeout:      scannerSoftStopTimeout,\n",
		New:  "\t\tReindexerSchedule:    reindexerSchedule,\n",
		Why: "a queue-consuming client with no SoftStopTimeout hard-cancels every in-flight job the instant " +
			"SIGTERM arrives (river.Config's default), so every deploy — not just a crash — kills whatever " +
			"was running and forces a full retry, no matter how close to finishing, which can surface as " +
			"GraphCorrelateFullSweepStale",
	},
	{
		Guard: "TestShutdownFitsTerminationGracePeriod", Pkg: "./internal/jobs",
		File: "deploy/helm-chart/graph/templates/deployment-worker.yaml",
		Old:  "      terminationGracePeriodSeconds: 50\n",
		New:  "      terminationGracePeriodSeconds: 30\n",
		Why: "a grace period shorter than River's stop plus the coalescer's final flush gets the worker " +
			"SIGKILLed mid-flush, losing buffered partial-correlate enqueues on every deploy",
	},

	// ── enrichment repair reachability ──────────────────────────────────
	{
		Guard: "TestEnrichSweepWorker_Phase1CeilingIsHigherNotAbsent", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich.go",
		Old:  "\t\tif !sweepHasCapacity(ctx, backfillQueueCeiling) {\n\t\t\tif backfillOnly {\n\t\t\t\treturn river.JobSnooze(enrichBackfillDelay)\n\t\t\t}\n\t\t\tenqueueDeferredBackfill(ctx)\n\t\t\treturn nil\n\t\t}\n",
		New:  "",
		Why: "removing the never-enriched backfill's ceiling entirely: enrichSweepMax bounds one tick, not the " +
			"accumulated queue, so at a 15-minute cadence depth grows without limit — the backlog can OOM the " +
			"worker and starve the graph queue behind it. (Gating it on enrichQueueMax instead is the other " +
			"broken shape; the guard rejects that too.)",
	},

	// ── dead write paths ────────────────────────────────────────────────
	{
		Guard: "TestNoGraphNodesWriter", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service.go",
		Old:  "// AssetSource provides all assets for the bulk sync.",
		New: "// upsertNodesQ was the graph.nodes write path.\n" +
			"const upsertNodesQ = `INSERT INTO graph.nodes (id, type, label, risk_score, last_seen)`\n\n" +
			"// AssetSource provides all assets for the bulk sync.",
		Why: "a graph.nodes write-back is a large row volume on the rebuild's critical path against zero " +
			"reads (graph engine serves the post-BFS score), and its rows go stale without anyone noticing because " +
			"nobody reads them. An INSERT-only path with no reader breaks nothing when it drifts, which is " +
			"exactly why adding one has to fail loudly",
	},

	// ── graph engine rebuild gate: the load digest ───────────
	{
		Guard: "TestLoadDigest_RiskScoreChangeMovesOnlyScoresHalf", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/loaddigest.go",
		Old:  "\t\t\t\tif hasRisk && i == riskIdx {\n",
		New:  "\t\t\t\tif hasRisk && i == riskIdx+len(vals) {\n",
		Why: "the shipped bug: asset RiskScore hashed into the topology half. It is rewritten between sweeps by " +
			"construction (collector base scorer, CIEM, scoreAssetsFromFindings), so the gate never fires " +
			"and every sweep pays for a full rebuild",
	},
	{
		Guard: "TestRiskScoreColIdxMatchesLoader", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/loaddigest.go",
		Old:  "\t\t\tif c == \"score\" {\n",
		New:  "\t\t\tif c == \"type\" {\n",
		Why: "a skip index pointing at the wrong column both leaks RiskScore back into the topology half (gate dies " +
			"silently) and removes a real topology column from it (type changes stop forcing rebuilds)",
	},
	{
		// Guard was TestLoadDigest_TopoChangeDetected earlier: that test
		// relied on an INCIDENTAL collision in its shared fixture (flipping
		// reachComplete happened to cancel exactly against the internet_hops
		// change it caused), and the fixture's data drifted for unrelated reasons
		// until every one of its cases passed even with mix64 disabled — a guard
		// that stopped biting without anyone touching mix64 itself. Repointed at
		// TestMix64Avalanches, which tests the property directly and cannot rot
		// the same way.
		Guard: "TestMix64Avalanches", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/loaddigest.go",
		Old:  "func mix64(x uint64) uint64 {\n\tx ^= x >> 30\n",
		New:  "func mix64(x uint64) uint64 {\n\tif true {\n\t\treturn x\n\t}\n\tx ^= x >> 30\n",
		Why: "without the avalanche the additive combine inherits FNV's byte-linearity: two trailing-byte changes " +
			"differ by k·prime each and can cancel — observed, not hypothesised: flipping reachComplete and the " +
			"internet_hops -1→-2 it caused cancelled exactly in an earlier version of this fixture, making the flip " +
			"invisible to the digest",
	},
	{
		Guard: "TestLoadFromSnapshot_WarmStartSkipsRebuild", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_snapshot.go",
		Old:  "\tif snap.TopoDigest != 0 {\n",
		New:  "\tif snap.TopoDigest != 0 && false {\n",
		Why: "a baseline that does not survive a restart is half the load-digest gate: every restart forces a full " +
			"rebuild because lastDigest resets to nil, so a worker that restarts often never benefits from the gate",
	},
	{
		Guard: "TestSyncFromSources_GateTakesEachPath", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/score_refresh.go",
		Old:  "\t\tif old, ok := (*prev)[id]; ok && old == f {\n",
		New:  "\t\tif _, ok := (*prev)[id]; ok {\n",
		Why: "an inert score refresh — skip every node the stash knows — makes the cheap path a fancy way to serve " +
			"stale risk: the gate skips the rebuild AND nobody writes the changed scores. Excluding RiskScore from " +
			"the topology half is only sound while this write path actually works",
	},

	// ── rebuild cost attribution ─────────────
	{
		Guard: "TestEveryDeclaredPhaseIsMarked", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_sync.go",
		Old:  "\t\tphases.mark(phaseSnapshot)\n",
		New:  "",
		Why: "a declared phase that nothing marks is an invisible step: the metric's help text claims it is " +
			"measured, the phase sum silently under-attributes the rebuild, and the missing time looks like it " +
			"belongs to whichever phase happens to be marked next. This is the same shape as the failure the load-digest gate " +
			"guards against one layer up — a signal that exists and cannot move. The snapshot write is " +
			"the phase most likely to be dropped, because it is the last one and sits inside a conditional",
	},
	{
		Guard: "TestReachOverlayIsDerivedInOnePlace", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/reach.go",
		Old:  "\ts.Exposed = o.exposed[id]\n",
		New:  "\ts.Exposed = exposedSeedSet(nil)[id]\n",
		Why: "the exposure set and the hop map must be derived ONCE per sweep and passed down. Re-deriving at a " +
			"consumer is another full pass over every edge on a memory-constrained worker, and — the bigger half — another " +
			"independent copy of a pair that must agree: node_rows.go documents that exposed[id] and hops[id]==0 " +
			"are deliberately NOT the same predicate, so N derivations is N chances for must-fix classification to " +
			"drift. A re-derivation is invisible: it returns a correct-looking value",
	},
	{
		Guard: "TestScoreRowsByLabelRoutesEachRowExactlyOnce", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/score_refresh.go",
		Old:  "\t\trows[label] = append(rows[label], map[string]any{\"id\": a.ID, \"score\": v})\n",
		New:  "\t\tfor _, l := range bfsScoreLabels {\n\t\t\trows[l] = append(rows[l], map[string]any{\"id\": a.ID, \"score\": v})\n\t\t}\n",
		Why: "the shipped write amplification: propagateRisk sent every boosted row to all four bfsScoreLabels and " +
			"let MATCH discard the ~3/4 belonging to another label. Correct and four times the work, inside the " +
			"post-COPY half, which dominates rebuild time. Fanning out again is invisible behaviourally — the graph " +
			"ends up identical — so only a test on the routing itself can catch it",
	},
	{
		Guard: "TestScoreRowsByLabelAbortsBeforeMaterialisingOverTheCap", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/score_refresh.go",
		Old:  "\t\tif maxRows > 0 && total > maxRows {\n",
		New:  "\t\tif false && maxRows > 0 && total > maxRows {\n",
		Why: "the cap has to trip DURING construction, not after. refreshScores' diff is unbounded (a cold stash " +
			"makes it the whole corpus), each row is a map, and this runs on a memory-constrained worker " +
			"— so 'build it all, then check the size' allocates exactly the transient the cap exists to " +
			"prevent, and then still falls back to the rebuild",
	},
	{
		Guard: "TestDecodeMapKeepDoesNotPinTheSourceDocument", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "\t\treturn strings.Clone(body), true\n",
		New:  "\t\treturn body, true\n",
		Why: "a Go substring shares its backing array, so returning the slice makes every kept key/value " +
			"pin the ENTIRE raw JSON document for the life of the Asset or Edge — an iam_role keeping an " +
			"11-byte trust_entry would retain ~10KiB of policy blobs, quietly undoing the projection. No " +
			"value comparison can see it (aliased strings are equal) and the live-heap breakdown cannot " +
			"either (it narrows maps decoded from a gob snapshot, where the aliasing path never runs)",
	},
	{
		Guard: "TestEveryMappedLabelIsLoadable", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/domain.go",
		Old:  "\t\"iam_policy\":         NodeAsset,\n",
		New:  "\t\"iam_policy\":         NodeIamPolicy,\n",
		Why: "a type routed to a label absent from nodeCSVCols/nodeUnwindQ is read, filtered and digested " +
			"and then never emitted as a node, so every edge touching it is discarded at COPY. Three such " +
			"labels coexisted (ElasticIP, DNSZone, IamPolicy); the first silently dropped dns_points_to edges, the " +
			"other two were harmless only by the coincidence that their edge types are unfed for unrelated " +
			"reasons",
	},
	{
		Guard: "TestProducerEndpointsAreNotSyncExcluded", Pkg: "./internal/app/graphstore",
		File: "internal/app/asset/repo.go",
		Old:  "\t\"vpc_peering_connection\", \"gcp_firewall\",\n",
		New:  "\t\"vpc_peering_connection\", \"gcp_firewall\", \"elastic_ip\",\n",
		Why: "NeverSyncTypes excludes at the SQL level, BEFORE filterEngineAssets, so retentionEdgeTypes " +
			"cannot rescue the endpoint and the edge is discarded at COPY as endpointAbsent — the one drop " +
			"reason operators are told is normal attrition. elastic_ip in this list, for example, drops " +
			"dns_points_to edges and starves dns_chain_exposure of its input",
	},
	{
		Guard: "TestSyncEdgePropertyKeysCoverEveryReader", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/metadata_keys.go",
		Old:  "\t\tasset.EdgePropPublicAccess: true, // exposure tier (reach.go, node_rows.go)\n",
		New:  "",
		Why: "the sync now narrows Edge.Properties, and a dropped key does not error — the map read " +
			"returns \"\" and the value silently becomes empty. Dropping public_access specifically makes " +
			"every POSSIBLE exposure read as CONFIRMED, because assetPublicTier treats an absent tier as " +
			"confirmed by design; for a rel rowKey it is the RunsImage.image_ref empty-column bug",
	},
	{
		Guard: "TestGraphstoreReadsNoAssetTags", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/metadata_keys.go",
		Old:  "\t\tSkipTags:         true,\n",
		New:  "\t\tSkipTags:         false,\n",
		Why: "retaining Tags in the bulk sync costs a large share of LIVE heap on a big inventory (hundreds of bytes " +
			"per asset) for data nothing in graphstore reads, and with allocator " +
			"retention that is closer to double that in RSS on a worker with a tight cgroup limit. The guard also " +
			"protects the other direction: a nil Tags map reads as empty, so a new Tags reader would " +
			"compile and silently produce a wrong answer on every asset",
	},
	{
		Guard: "TestSyncMetadataKeysCoverNodeLoader", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/metadata_keys.go",
		Old:  "\t\"storage_encrypted\",   // RDS encryption (assetEncrypted)\n",
		New:  "",
		Why: "an under-declared projection key does not error — the bulk sync stops asking ClickHouse for it, the " +
			"loader reads \"\", and the graph column silently takes the zero value. Dropping storage_encrypted marks " +
			"every RDS instance unencrypted in the DSPM view; the same shape of silent wrong answer as label-promotion " +
			"label-promotion drops",
	},
	{
		Guard: "TestCopyLoadsFinalRiskWithoutChangingInputs", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/node_rows.go",
		Old:  "\t\t\t\tvals[column] = int32(score)\n",
		New:  "\t\t\t\tvals[column] = int32(score - score + a.RiskScore)\n",
		Why:  "COPY must load final risk scores: a base-only row followed by a latched digest would serve stale scores indefinitely",
	},
	{
		Guard: "TestScoredCopySentinelLabelRouting", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/copy_load.go",
		Old:  "ld.SeedSentinels(internetScore, secretScore)",
		New:  "ld.SeedSentinels(internetScore-internetScore, secretScore-secretScore)",
		Why:  "sentinel seeding follows COPY and must not erase a supplied reserved node's boosted score before the digest is latched",
	},
	{
		Guard: "TestOnlyTheAdapterImportsTheEngine", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/engine.go",
		Old:  "\t\"github.com/vulngraph/vulngraph/internal/app/explore\"\n)",
		New:  "\t\"github.com/vulngraph/vulngraph/internal/app/explore\"\n\t_ \"github.com/vulngraph/vulngraph/internal/graphmem\"\n)",
		Why:  "an engine-neutral file importing the engine packages couples graphstore to the engine's internals instead of the GraphEngine seam the adapter implements",
	},
	{
		Guard: "TestRiskPropagationAllocationBudget", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/bfs.go",
		Old:  "boost := scratch.boost(a.ID, scoreByID, adj)",
		New:  "_ = scratch; boost := newBFSScratch().boost(a.ID, scoreByID, adj)",
		Why:  "allocating traversal scratch per node reintroduces allocation growth instead of reusing one bounded workspace per worker",
	},

	{
		Guard: "TestScoredCopyLateCancellationKeepsPublishedGraph", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/copy_load.go",
		Old:  "\tif err := ctx.Err(); err != nil {\n\t\treturn copyStats{}, fmt.Errorf(\"bulkSyncCopy: canceled before publication: %w\", err)\n\t}\n",
		New:  "",
		Why:  "moving BFS before COPY must not publish a replacement canceled during native loading; both source and snapshot callers rely on the shared COPY error contract",
	},

	// ── pruned nodes must stay distinguishable from genuine negatives ────
	{
		Guard: "TestFallbackRepo_PrunedNodeReachesClickHouse", Pkg: "./internal/app/explore",
		File: "internal/app/explore/fallback_repo.go",
		Old:  "\treturn nodeCount == 0 && len(ids) > 0\n",
		New:  "\treturn false\n",
		Why: "The graph engine is a FILTERED projection — filterEngineAssets prunes every asset with no retention edge and " +
			"no risk score (a very large number of dns_record and dns_zone assets) — so its zero-rows-nil-error " +
			"answer for an id is byte-identical to \"no such asset\". With emptiness not a miss, the fallback " +
			"wrapper switches on err alone and the pruned node short-circuits the ClickHouse tier that still " +
			"holds it AND its edges: /api/graph/expand answers 200 {\"nodes\":[],\"edges\":[]} and a seeded view " +
			"answers 400 ErrNoSeed for an asset the inventory lists",
	},
	{
		Guard: "TestEngineBlastProvider_PrunedSeedFallsBackToClickHouse", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast.go",
		// Restores the exact pre-fix form (a silent typeless seed), not a broken
		// condition — a mutation that panics on a nil map lookup would fail the
		// guard for the wrong reason. Updated when BlastRadius was
		// retargeted off the graph engine onto the retained Go adjacency (BlastSeed replaces
		// MatchSeed) — same bug shape, same fix, new call.
		Old: "\t\t\tMsg(\"engine_blast: seed not in the retained adjacency (pruned, unknown, or not yet built), falling back to CH BFS\")\n" +
			"\t\treturn k.assets.BlastRadius(ctx, seedID, maxDepth)\n",
		New: "\t\t\tMsg(\"engine_blast: seed not in the retained adjacency (pruned, unknown, or not yet built), falling back to CH BFS\")\n" +
			"\t\treturn asset.BlastRadius{SeedID: seedID, Assets: []asset.Asset{{ID: seedID}}, MaxDepth: maxDepth}, nil\n",
		Why: "a BlastSeed miss on a pruned asset is not \"no blast radius\": the walk returns a typeless " +
			"one-asset BlastRadius with a NIL error, and respond.blastRadiusFor only retries via ResolveID on " +
			"err != nil, so its recovery path never runs and Decide sizes a confirmed subdomain takeover " +
			"(dns_record findings in the page/high bands) as zero-blast — the exact " +
			"failure the blastRadiusFor comment says it exists to stop",
	},
	// ── Unwalkable blast seeds, seed depth, sentinel nodes, reach risk ─────
	{
		Guard: "TestBlastRadius_UnwalkableSeedIsUnmeasured", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\tif dir == DirAttack {\n\t\tif err := BlastUnwalkable(seed.Type, seedID); err != nil {",
		New:  "\tif dir == \"\" {\n\t\tif err := BlastUnwalkable(seed.Type, seedID); err != nil {",
		Why: "a package or Elastic IP seed walks nothing and returns blast {count:0} with no error, which every " +
			"caller marks known: the decide LLM then writes \"the blast radius is 0 reachable assets\"",
	},
	{
		Guard: "TestBlastRadius_SentinelsAreNotCounted", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\tif graphschema.IsSentinelNodeType(a.Type) {\n\t\t\tresult.Sentinels = append(result.Sentinels, a)\n\t\t\tcontinue\n\t\t}\n",
		New:  "",
		Why:  "secret:* and dataclass:* stubs are counted as reachable assets, so one tool's blast radius exceeds another's for the same asset",
	},
	{
		Guard: "TestBlastRadius_DepthIsTheSeedsOwn", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\tmaxDepth = graphschema.BlastDepthFor(seed.Type)\n\t}\n\t// The seed row is in hand",
		New:  "\t\tmaxDepth = graphschema.BlastDepth\n\t}\n\t// The seed row is in hand",
		Why:  "a pod walks two hops like a VM, so pod → service account → role → bucket (IRSA) is cut before the data it reaches",
	},
	{
		Guard: "TestBlastDepthFor", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  "\t\treturn BlastDepthK8sWorkload\n",
		New:  "\t\treturn BlastDepth\n",
		Why:  "a Kubernetes workload seed walks one hop short of its cloud identity's reach",
	},
	{
		Guard: "TestBlastUnwalkedReason", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  "\t\"elastic_ip\":                \"an Elastic IP has no blast radius of its own, and the instance or network interface it is attached to is not recorded\",\n",
		New:  "",
		Why:  "an Elastic IP loads as Asset, so without the declaration its walk (only the DNS records pointing at it) reads as its reach",
	},
	{
		Guard: "TestBlastUnwalkedReason", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  "\tif !exitLabels[LabelForAssetType(assetType)] {",
		New:  "\tif false && !exitLabels[LabelForAssetType(assetType)] {",
		Why:  "a Package, Subnet or CloudAccount seed, which no walked relationship leads out of, reads as walkable",
	},
	{
		Guard: "TestWhere_PackageDegradedInputIsUnknown", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\t\tcase loc.RunningGap != \"\":\n",
		New:  "\t\tcase false:\n",
		Why:  "the finding page's Where card says a package runs nowhere while container runtimes have no workload inventory",
	},
	{
		Guard: "TestWhere_PackageDegradedInputIsUnknown", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\t\tcase slices.ContainsFunc(loc.Images, func(im asset.InstalledImage) bool { return !im.RunningKnown }):\n",
		New:  "\t\tcase false:\n",
		Why:  "an image whose workloads were not read reads as running nothing",
	},
	{
		Guard: "TestWhere_PackageDegradedInputIsUnknown", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\tif !fc.InstallsKnown || fc.Installs == nil {\n\t\treturn unknown(\"where it is installed could not be read\")\n\t}\n",
		New:  "\tif fc.Installs == nil {\n\t\tfc.Installs = &asset.Locations{}\n\t}\n",
		Why:  "a failed installs read is reported as the package shipping in no image, not as a read that failed",
	},
	{
		Guard: "TestWhere_PackageDegradedInputIsUnknown", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\t\tcase sc.State() != asset.DeployAbsent:\n",
		New:  "\t\tcase false:\n",
		Why:  "a package no image runs reads as running nowhere while its deploy state is unknown",
	},
	{
		Guard: "TestWhere_PackageDegradedInputIsUnknown", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\tcase b.Known && b.LowerBound != \"\":\n",
		New:  "\tcase false:\n",
		Why:  "a blast radius of 0 that is only a floor reads as reaching nothing",
	},
	{
		Guard: "TestWhere_CloudRunningNeedsRunState", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\tcase !present:\n",
		New:  "\tcase false:\n",
		Why:  "a workload whose last sighting is unknown is read by its stored run state as if it were current",
	},
	{
		Guard: "TestWhere_CloudRunningNeedsRunState", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\t\tcase okW && want == 0:\n\t\t\treturn line(WhereNo, \"no: it is scaled to zero replicas\")\n",
		New:  "\t\tcase false:\n\t\t\treturn line(WhereNo, \"no: it is scaled to zero replicas\")\n",
		Why:  "a deployment scaled to zero replicas reads as running",
	},
	{
		Guard: "TestWhere_CloudRunningNeedsRunState", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\t\t\t// Pods may run without being ready: wanted but not available is no answer.\n\t\t\treturn unknown(",
		New:  "\t\t\treturn line(WhereNo, ",
		Why:  "a deployment with replicas wanted but none ready reads as not running, though its pods may run",
	},
	{
		Guard: "TestWhere_ScopedCallerSeesNoLineage", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/where.go",
		Old:  "\tif scoped {\n\t\tfc.SupplyChain = nil\n\t}\n",
		New:  "",
		Why:  "an account-limited caller is shown repositories and workloads the estate-wide lineage names",
	},
	{
		Guard: "TestContext_InstallsReadOnlyForPackagesAndScoped", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/service.go",
		Old:  "if filter.AccountIn = scope.Accounts(); len(filter.AccountIn) == 0 {",
		New:  "if filter.AccountIn = scope.Accounts(); false {",
		Why:  "a scope of no accounts reads the install locations of the whole estate",
	},
	{
		Guard: "TestCurrentFactorText_RewritesStoredLegacyWording", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/factor_text.go",
		Old:  "\t\t\treturn m[1] + \" \" + asset.RuntimeNoun(m[2], n)\n",
		New:  "\t\t\t_ = n\n\t\t\treturn part\n",
		Why:  "a factor stored before the inventory gap named runtimes in plain words still counts them by type id",
	},
	{
		Guard: "TestCurrentFactorText_RewritesStoredLegacyWording", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/factor_text.go",
		Old:  "\t\tif why := graphschema.BlastUnwalkedReason(m[1]); why != \"\" {\n\t\t\treturn why\n\t\t}\n",
		New:  "",
		Why:  "a factor stored before the plain unwalkable reason still says the graph does not walk a type id",
	},
	{
		Guard: "TestOwnsAndDefinedInAreNotAttackEdges", Pkg: "./internal/graphschema",
		File: "internal/graphschema/attack_direction.go",
		Old:  "\t\t\"owns\":       true,\n",
		New:  "",
		Why:  "owns is walked as an attack step: an account-level finding reads walkable and a walk through an account fans out to every resource it owns",
	},
	{
		Guard: "TestBlastSinkTypesMatchProducers", Pkg: "./internal/app/graphstore",
		File: "internal/graphschema/blast.go",
		Old:  "\t\"iam_policy\":                \"a policy has no blast radius of its own; its reach is that of the users and roles holding it\",\n",
		New:  "",
		Why:  "an IAM policy, only ever a destination, reports a measured blast radius of 0",
	},
	{
		Guard: "TestSentinelDestinationsAreDeclared", Pkg: "./internal/app/correlate",
		File: "internal/graphschema/blast.go",
		Old:  "var SentinelNodeTypes = []string{\"internet\", \"secret_wildcard\", \"data_class\"}",
		New:  "var SentinelNodeTypes = []string{\"internet\", \"data_class\"}",
		Why:  "the wildcard-secret sentinel correlate writes is counted as a reachable asset",
	},
	{
		Guard: "TestBlastRadiusFor_UnwalkableSeedIsUnmeasuredWithReason", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\tif errors.Is(err, asset.ErrBlastUnwalkable) || errors.Is(err, asset.ErrBlastStale) {\n\t\t// The seed is real",
		New:  "\tif false {\n\t\t// The seed is real",
		Why:  "an unwalkable seed drops its provenance and pays a ResolveID substring search for a seed that was found",
	},
	{
		Guard: "TestBlastRadiusFor_UnwalkableSeedIsUnmeasuredWithReason", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "\t\ts.UnmeasuredReason = br.UnmeasuredReason",
		New:  "\t\ts.UnmeasuredReason = \"\"",
		Why:  "the reasoner and the finding page see a bare \"unmeasured\" with no reason the graph cannot walk the type",
	},
	{
		Guard: "TestSummarizeBlast_ReachableRiskIsTheFindingRollup", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "AssetRef{ID: a.ID, Name: a.Name, Type: a.Type, Score: risk.score(a.ID)})\n\t\tinGraph[a.ID] = true",
		New:  "AssetRef{ID: a.ID, Name: a.Name, Type: a.Type, Score: a.RiskScore})\n\t\tinGraph[a.ID] = true",
		Why:  "the finding page's graph shows the stored base score as max_score, 80 for an asset with no finding",
	},
	{
		Guard: "TestBlastLine", Pkg: "./internal/reason",
		File: "internal/reason/reason.go",
		Old:  "\t\tif bl.UnmeasuredReason != \"\" {",
		New:  "\t\tif false {",
		Why:  "the decide prompt calls a structurally unmeasured radius a failed lookup and never says it is not 0",
	},
	{
		Guard: "TestReconcileBlast", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/service.go",
		Old:  "\tcase !live.Known && live.UnmeasuredReason != \"\":\n\t\tr.BlastRadiusKnown, r.BlastRadiusUnmeasuredReason = false, live.UnmeasuredReason\n",
		New:  "",
		Why:  "a decision recorded before the fix keeps showing blast_radius 0 known for a package the graph cannot walk",
	},
	{
		Guard: "TestNarrative_UnwalkableBlastSaysWhy", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/narrative.go",
		Old:  "\tif !pack.Blast.Known && pack.Blast.UnmeasuredReason != \"\" {",
		New:  "\tif false {",
		Why:  "the risk story drops why the blast radius is unmeasured",
	},
	{
		Guard: "TestBlastRadius_UnwalkableSeedIsUnmeasuredFactor", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\tif reason := asset.BlastUnwalkableReason(err); reason != \"\" {\n\t\t// Structural",
		New:  "\tif reason := asset.BlastUnwalkableReason(err); false && reason != \"\" {\n\t\t// Structural",
		Why:  "every package finding reports the blast source unmeasured and is re-enriched every 30 minutes forever",
	},
	{
		Guard: "TestBlastRadius_UnwalkableSeedIsUnmeasuredFactor", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\t\tif errors.Is(err, asset.ErrBlastUnwalkable) {\n\t\t\treturn blastCount{}, err // ClickHouse",
		New:  "\t\tif false {\n\t\t\treturn blastCount{}, err // ClickHouse",
		Why:  "an unwalkable engine answer is retried on ClickHouse, whose answer then scores as a measured count",
	},
	{
		Guard: "TestEngineBlastProvider_UnwalkableSeedDefersToClickHouse", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast.go",
		Old:  "\tif asset.BlastUnwalkable(seed.Type, seedID) != nil {",
		New:  "\tif false {",
		Why:  "an Elastic IP's DNS-record neighbours in the retained adjacency are reported as its blast radius",
	},
	{
		Guard: "TestEngineBlastProvider_SentinelsAreNotAssets", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast.go",
		Old:  "\t\t\tif graphschema.IsSentinelNodeType(n.Type) {\n\t\t\t\tsentinels = append(sentinels, n)",
		New:  "\t\t\tif graphschema.IsSentinelNodeType(n.Type) && false {\n\t\t\t\tsentinels = append(sentinels, n)",
		Why:  "the engine walk counts sentinel nodes as assets while the ClickHouse walk does not, so the two disagree",
	},
	{
		Guard: "TestBlastRadiusCount_UnwalkableSeedIsUnmeasured", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_query.go",
		Old:  "\t\tif err := engineBlastSeed(m.typ, seedID); err != nil {",
		New:  "\t\tif err := engineBlastSeed(m.typ, seedID); false && err != nil {",
		Why:  "the engine count scores a loaded subnet or Elastic IP as a measured blast radius of 0",
	},
	{
		Guard: "TestBlastRadiusCount_UnwalkableSeedIsUnmeasured", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/repo_cypher.go",
		Old:  "\treturn asset.BlastUnwalkable(assetType, id)\n}",
		New:  "\treturn asset.BlastUnwalkable(\"\", \"\")\n}",
		Why:  "a seed no walk can leave is deferred to ClickHouse as merely unloaded instead of reported unmeasured",
	},
	{
		Guard: "TestBlastRadiusCount_SentinelsAreNotCounted", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/repo_cypher.go",
		Old:  "\treturn countReached(seen, seedID, isSentinelID)",
		New:  "\treturn countReached(seen, seedID, func(string) bool { return false })",
		Why:  "the Cypher count includes the seeded secret:* sentinel, so the engine count exceeds the ClickHouse one",
	},
	{
		Guard: "TestBlastRadiusCount_SentinelsAreNotCounted", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/blast_adjacency.go",
		Old:  "\t\treturn isSentinelID(id) || graphschema.IsSentinelNodeType(a.meta[id].typ)",
		New:  "\t\treturn isSentinelID(id)",
		Why:  "a sentinel-typed asset row in the adjacency is counted as a reachable asset",
	},
	{
		Guard: "TestContext_UnwalkableBlastSaysWhy", Pkg: "./internal/app/alertctx",
		File: "internal/app/alertctx/sections.go",
		Old:  "\t\tif reason := asset.BlastUnmeasuredReason(err); reason != \"\" {\n\t\t\treturn reason\n\t\t}\n",
		New:  "",
		Why:  "get_alert_context reports an unwalkable seed as a failed walk instead of saying the graph does not walk it",
	},
	{
		Guard: "TestContext_BlastUsesSharedDepth", Pkg: "./internal/app/alertctx",
		File: "internal/app/alertctx/domain.go",
		Old:  "\tblastDepth           = graphschema.BlastDepthBySeed\n",
		New:  "\tblastDepth           = graphschema.BlastDepthBySeed + 3\n",
		Why:  "get_alert_context walks to its own depth, so one instance shows 10 in one tool and 13 in another",
	},
	{
		Guard: "TestContext_UnreadRiskLeavesTopReachableEmpty", Pkg: "./internal/app/alertctx",
		File: "internal/app/alertctx/sections.go",
		Old:  "\tif risk == nil {\n\t\treturn b\n\t}\n\tsort.Slice(reach",
		New:  "\tsort.Slice(reach",
		Why:  "an unread finding rollup still ranks top_reachable, every asset at an unread 0",
	},
	{
		Guard: "TestInvestigate_BlastUsesSharedDepth", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/service.go",
		Old:  "s.assets.BlastRadius(ctx, a.ID, graphschema.BlastDepthBySeed)",
		New:  "s.assets.BlastRadius(ctx, a.ID, graphschema.BlastDepthBySeed+3)",
		Why:  "investigate walks to its own depth, so the same asset shows two blast radii",
	},
	{
		Guard: "TestInvestigate_UnwalkableBlastSaysWhy", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/service.go",
		Old:  "\tif reason := asset.BlastUnmeasuredReason(err); reason != \"\" {\n\t\tout[\"blast_radius_known\"], out[\"blast_radius_reason\"] = false, reason\n\t\treturn \"blast radius unmeasured (\" + reason + \")\"\n\t}\n",
		New:  "",
		Why:  "investigate reports an unwalkable seed as a failed walk instead of saying the graph does not walk it",
	},
	{
		Guard: "TestRankReachable", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/reach_rank.go",
		Old:  "return cmp.Compare(risk[b.ID].MaxScore, risk[a.ID].MaxScore)",
		New:  "return cmp.Compare(b.RiskScore, a.RiskScore)",
		Why:  "the reachable lists rank by the stored graph base score, which reads 0 for an asset whose worst finding is medium",
	},
	{
		Guard: "TestToolsCall_GetAssetContext_BlastUsesSharedDepth", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_asset_context.go",
		Old:  "h.assets.BlastRadius(ctx, id, graphschema.BlastDepthBySeed)",
		New:  "h.assets.BlastRadius(ctx, id, graphschema.BlastDepthBySeed+3)",
		Why:  "get_asset_context walks to a different depth than the other tools, so the same asset shows two blast radii",
	},
	{
		Guard: "TestToolsCall_GetAssetContext_UnwalkableBlastSaysWhy", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_asset_context.go",
		Old:  "\tif reason := asset.BlastUnmeasuredReason(err); reason != \"\" {\n\t\tout[\"blast_radius_known\"], out[\"blast_radius_reason\"] = false, reason\n\t\treturn asset.BlastRadius{}, false\n\t}\n",
		New:  "",
		Why:  "get_asset_context reports an unwalkable seed as a failed walk instead of saying the graph does not walk it",
	},
	{
		Guard: "TestBlastRadius_SentinelsAreAField", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "\t\tresp.Sentinels = append(resp.Sentinels, sentinelResponse{ID: a.ID, Type: a.Type})",
		New:  "\t\tresp.Assets = append(resp.Assets, AssetResponse{ID: a.ID, Type: a.Type})",
		Why:  "the asset page counts the internet and secret:* sentinels as connected assets",
	},
	{
		Guard: "TestBlastRadius_AttackWalkOfUnwalkableSeedIs422", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "\tif reason := BlastUnwalkableReason(err); reason != \"\" {\n\t\terrs.WriteHTTPError(w, errs.Unprocessable(\"blast radius is unmeasured: \"+reason))",
		New:  "\tif reason := BlastUnwalkableReason(err); false && reason != \"\" {\n\t\terrs.WriteHTTPError(w, errs.Unprocessable(\"blast radius is unmeasured: \"+reason))",
		Why:  "an attack walk of a package answers 500, hiding that its blast radius is structurally unmeasured",
	},
	{
		Guard: "TestCloudEvidence", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_evidence.go",
		Old:  "\t\t\t\tce.StaleConnectors = append(ce.StaleConnectors, sc)\n",
		New:  "\t\t\t\t_ = sc\n",
		Why:  "the posture banner says a cloud's evidence is stale without naming the connector that makes it so, or why",
	},
	{
		Guard: "TestWhyDriftEvent_NewAssetClaimsCreationOnlyWithEvidence", Pkg: "./internal/app/asset",
		File: "internal/app/asset/drift.go",
		Old:  "\t\tif !createdAtSighting(e) {\n\t\t\treturn whyFirstSeen(e)\n\t\t}\n",
		New:  "",
		Why:  "a resource first read because a region or IAM became readable is described as newly launched or created",
	},
	{
		Guard: "TestWhyDriftEvent_NewAssetClaimsCreationOnlyWithEvidence", Pkg: "./internal/app/asset",
		File: "internal/app/asset/drift.go",
		Old:  "\treturn e.CreatedAt != nil && !e.CreatedAt.Before(e.DetectedAt.Add(-createdNearSighting))\n",
		New:  "\treturn e.CreatedAt != nil\n",
		Why:  "a resource created months before its first sighting is described as just created",
	},
	{
		Guard: "TestCollectDNSRecords_DecodesEscapedNames", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/route53.go",
		Old:  "\t\t\t\t\tname := decodeRoute53Name(rawName)\n",
		New:  "\t\t\t\t\tname := rawName\n",
		Why:  "a wildcard Route 53 record is named \\052.example.com, so a person and the takeover checks read an escape, not *",
	},
	{
		Guard: "TestCollectDNSRecords_DecodesEscapedNames", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/route53.go",
		Old:  "\t\tvals[i] = decodeRoute53Name(awssdk.ToString(r.Value))\n",
		New:  "\t\tvals[i] = awssdk.ToString(r.Value)\n",
		Why:  "a record's escaped target is matched as written, so a takeover check misses the decoded name",
	},
	{
		Guard: "TestExposureClaimingIDs_NoneOnlyWhereTheGoReadDecodes", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_exposure.go",
		Old:  "\t\tarrayAll(kv -> JSONType(kv.2) = 'String', JSONExtractKeysAndValuesRaw(props)) AND\n",
		New:  "",
		Why:  "the internet-facing filter drops an edge graded none beside a non-string property, which the list row and the asset read call possibly exposed",
	},
	{
		Guard: "TestList_ExposureClaimFollowsTheAssetReadRule", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_list_explain.go",
		Old:  "\t\tit.Exposure = claims[it.ID]\n",
		New:  "\t\t_ = claims\n\t\tif it.Domain != \"\" || it.PublicIP != \"\" {\n\t\t\tit.Exposure = PublicAccessConfirmed\n\t\t}\n",
		Why:  "the asset list badges an S3 bucket internet-exposed for its domain while the asset read says not exposed",
	},
	{
		Guard: "TestList_ExposureClaimFollowsTheAssetReadRule", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\t\tif tier := ExposureEdgesTier(es); tier != PublicAccessNone {\n",
		New:  "\t\tif tier := ExposureEdgesTier(es); true {\n",
		Why:  "an asset whose only exposure edge is graded none is listed with a \"none\" claim, as if a list row could vouch for no exposure",
	},
	{
		Guard: "TestNarrative_UnwalkableBlastSaysUnmeasuredOnce", Pkg: "./internal/app/findingctx",
		File: "internal/app/asset/domain.go",
		Old:  "\tif errors.As(err, &ue) {\n\t\treturn ue.Reason()\n\t}",
		New:  "\tif errors.As(err, &ue) {\n\t\treturn ue.Error()\n\t}",
		Why:  "the risk story says the blast radius is unmeasured twice in one sentence",
	},
	{
		Guard: "TestOwnsAndDefinedInAreNotAttackEdges", Pkg: "./internal/graphschema",
		File: "internal/graphschema/attack_direction.go",
		Old:  "\t\t\"defined_in\": true,\n",
		New:  "",
		Why:  "defined_in is walked as an attack step, so a declared bucket reaches its repository and everything the repository reaches",
	},
	{
		Guard: "TestBlastRadius_DefinedInIsNotFollowed", Pkg: "./internal/app/asset",
		File: "internal/graphschema/attack_direction.go",
		Old:  "\t\t\"defined_in\": true,\n",
		New:  "",
		Why:  "a declared public bucket reports a blast radius of its repository while an undeclared one reports 0",
	},
	{
		Guard: "TestBlastWalked", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  "out[e.Type] = AttackDirection(e.Type) != DirNone && e.Tier != TierUnsynced && !e.OnDemand && len(loadedRels(e)) > 0",
		New:  "out[e.Type] = AttackDirection(e.Type) != DirNone",
		Why:  "the ClickHouse walk follows in_vpc, in_subnet and peering the engine never loads, so one instance shows two counts",
	},
	{
		Guard: "TestBlastRadius_UnwalkedEdgesAreNotFollowed", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service.go",
		Old:  "return graphschema.BlastWalked(edgeType) && d != graphschema.DirReverse && d != graphschema.DirNone",
		New:  "return d != graphschema.DirReverse && d != graphschema.DirNone",
		Why:  "the ClickHouse walk counts an instance's VPC and subnet, which the engine walk does not",
	},
	{
		Guard: "TestAttackDirectionTypes_OnlyWalkedEdges", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_blast.go",
		Old:  "\t\tif !walked || direction == graphschema.DirReverse {",
		New:  "\t\tif direction == graphschema.DirReverse || direction == graphschema.DirNone {",
		Why:  "the ClickHouse edge read fetches containment and peering edges the engine never walks",
	},
	{
		Guard: "TestBlastRadius_OnlySentinelsIsUnmeasured", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\tif dir == DirAttack && len(result.Assets) == 1 && len(result.Sentinels) > 0 {",
		New:  "\tif false {",
		Why:  "a role that can read every secret reaches only secret:* and reports a measured blast radius of 0",
	},
	{
		Guard: "TestBlastRadiusCount_OnlySentinelsIsUnmeasured", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/blast_adjacency.go",
		Old:  "\tif n == 0 && len(seen) > 1 {",
		New:  "\tif false {",
		Why:  "the engine count scores a role that reaches only the wildcard secret as a measured 0",
	},
	{
		Guard: "TestBlastDepthFor", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  " && assetType != \"k8s_service_account\" {",
		New:  " {",
		Why:  "a service account seed walks a third hop past what its role reaches",
	},
	{
		Guard: "TestBlastSeedTypeLabelsWithoutATypeColumnHoldOneType", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/repo_cypher.go",
		Old:  "\t\tif p.Name == \"type\" {",
		New:  "\t\tif p.Name == \"no-such-column\" {",
		Why:  "before the first adjacency build every K8sWorkload seed reads as a pod, so a service account walks at a pod's depth",
	},
	{
		Guard: "TestWorkloadInventoryIn", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "\tout := WorkloadInventory{Truncated: w.Truncated}",
		New:  "\tout := WorkloadInventory{Sources: w.Sources, SourceAccounts: w.SourceAccounts, Truncated: w.Truncated}",
		Why:  "a scoped caller with no inventory source in its accounts reads an image as running on nothing",
	},
	{
		Guard: "TestBlastRadiusFor_SentinelOnlyWalkCarriesItsReason", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\t\tbr.UnmeasuredReason, br.SweepOutage = asset.BlastUnmeasuredReason(err), asset.SweepOutage(err)\n\t\treturn br, false\n\t}\n\tif errors.Is(err, asset.ErrDeleted)",
		New:  "\t\treturn br, false\n\t}\n\tif errors.Is(err, asset.ErrDeleted)",
		Why:  "a walkable role reaching only secret:* is unmeasured with no reason, so the prompt and page never say why",
	},
	{
		Guard: "TestContext_SentinelOnlyWalkWithdrawsARecordedZero", Pkg: "./internal/app/findingctx",
		File: "internal/app/respond/service.go",
		Old:  "\t\tbr.UnmeasuredReason, br.SweepOutage = asset.BlastUnmeasuredReason(err), asset.SweepOutage(err)\n\t\treturn br, false\n\t}\n\tif errors.Is(err, asset.ErrDeleted)",
		New:  "\t\treturn br, false\n\t}\n\tif errors.Is(err, asset.ErrDeleted)",
		Why:  "a cached blast radius 0 for a role reaching only sentinels survives, and the Reasoning panel says it touches nothing",
	},
	{
		Guard: "TestBlastRadiusCount_PrunedNeighbourDefersToClickHouse", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/blast_adjacency.go",
		Old:  "\t\t\tif a.pruned[id] {\n\t\t\t\t// It lost",
		New:  "\t\t\tif false {\n\t\t\t\t// It lost",
		Why:  "a seed whose only walkable neighbour was pruned scores a measured 0 in must-fix and the blast factor while the pages show N",
	},
	{
		Guard: "TestBlastRadiusMissingSeedIsNotMeasuredZero", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_query.go",
		Old:  "\tcase n == 0:\n",
		New:  "\tcase false:\n",
		Why:  "the engine count reports 0 for a seed whose neighbours it lost at load, with no ClickHouse confirmation",
	},
	{
		Guard: "TestBlastRadiusAccounts_SentinelsByHydratedType", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\tif at, ok := accounts[ep.id]; ok {\n\t\t\ttyp = at.Type\n\t\t}\n",
		New:  "",
		Why:  "the account summary counts a node the full walk calls a sentinel, so the two disagree on what was reached",
	},
	{
		Guard: "TestReconcileBlast", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/service.go",
		Old:  "\tcase !live.Known:\n\t\tr.BlastRadiusKnown, r.BlastRadiusUnmeasuredReason = false, \"blast walk failed\"\n",
		New:  "",
		Why:  "a recorded blast radius of 0 stands beside a live walk that failed, so the page reads it as touching nothing",
	},
	{
		Guard: "TestEnrich_BlastRadiusWalksOncePerFinding", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/service.go",
		Old:  "\tctx = withBlastMemo(ctx)\n",
		New:  "",
		Why:  "scoring and must-fix each walk a finding's blast radius, two ClickHouse walks per finding per pass once the engine defers",
	},
	{
		Guard: "TestBlastMemo", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/blast_memo.go",
		Old:  "\tif ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {",
		New:  "\tif true || errors.Is(err, context.Canceled) {",
		Why:  "a walk cut off by the scoring source's own timeout is kept, so must-fix reads it as the blast radius",
	},
	{
		Guard: "TestBlastRadius_FallbackIsReported", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\t\tif b.Fallback != nil {\n\t\t\tb.Fallback(reason)\n\t\t}\n",
		New:  "\t\t_ = reason\n",
		Why:  "engine-to-ClickHouse blast fallbacks go uncounted, so ClickHouse load moving off the engine is invisible",
	},
	{
		Guard: "TestBlastRadiusFor_ResolvedSeedCarriesItsReason", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\tif errors.Is(err, asset.ErrBlastUnwalkable) || errors.Is(err, asset.ErrBlastStale) {\n\t\tbr.UnmeasuredReason, br.SweepOutage = asset.BlastUnmeasuredReason(err), asset.SweepOutage(err)\n\t\treturn br, false\n\t}\n\tif err != nil {",
		New:  "\tif errors.Is(err, asset.ErrBlastUnwalkable) || errors.Is(err, asset.ErrBlastStale) {\n\t\treturn br, false\n\t}\n\tif err != nil {",
		Why:  "a name-keyed finding whose resolved seed reaches only sentinels is unmeasured with no reason",
	},
	{
		Guard: "TestBlastRadiusFor_MissingSeedSaysWhy", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\tif errors.Is(err, asset.ErrNotFound) && errors.Is(walkErr, asset.ErrNotFound) {",
		New:  "\tif false && errors.Is(err, asset.ErrNotFound) && errors.Is(walkErr, asset.ErrNotFound) {",
		Why:  "a finding on a resource not yet collected reads as a failed blast walk, so its recorded zero is withdrawn as a failure",
	},
	{
		Guard: "TestBlastRadiusFor_MissingSeedSaysWhy", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\tif errors.Is(err, asset.ErrDeleted) {\n\t\t// A proven deletion",
		New:  "\tif false && errors.Is(err, asset.ErrDeleted) {\n\t\t// A proven deletion",
		Why:  "a proven-deleted resource reads as a failed blast walk, or as one not collected yet",
	},
	{
		Guard: "TestBlastRadiusFor_MissingSeedSaysWhy", Pkg: "./internal/app/respond",
		File: "internal/app/asset/service_blast.go",
		Old:  "fmt.Errorf(\"BlastRadius: seed: %w: %w\", ErrNotFound, ErrDeleted)",
		New:  "fmt.Errorf(\"BlastRadius: seed: %w\", ErrNotFound)",
		Why:  "the walk cannot tell a deleted seed from a missing one, so the finding page cannot say it was deleted",
	},
	{
		Guard: "TestAttackDirection_IdentityCapabilityIsForwardAndPoliciesAreNotReached", Pkg: "./internal/graphschema",
		File: "internal/graphschema/attack_direction.go",
		Old:  "case dir == DirNone || IsClaimEdge(edgeType) || attackDescriptorTypes[edgeType] || attackInertTypes[edgeType]:",
		New:  "case dir == DirNone || IsClaimEdge(edgeType) || attackInertTypes[edgeType]:",
		Why:  "a policy document attached by has_policy or allows_action is walked as an asset the principal reaches",
	},
	// ── CT log blackout ─────────────────────────
	{
		Guard: "TestCheckCTLogs_TotalBlackoutIsAnError", Pkg: "./internal/app/intel",
		File: "internal/app/intel/ct.go",
		Old:  "\tif stats.Queried > 0 && stats.Failed == stats.Queried {\n",
		New:  "\tif false {\n",
		Why: "crt.sh is the phishing pipeline's only upstream, it has no fallback, and it can serve 502 for days " +
			"at a time, for every base name AND on its own root URL. Without the " +
			"total-blackout check, every query failing returns ([], nil): RunScan logs hits=0, writes no candidates " +
			"and the job COMPLETES SUCCESSFULLY, so \"we could not look\" becomes byte-identical to \"no squatting " +
			"domains exist\" — phishing_candidates can go weeks without a write and nothing reports the gap",
	},

	// ── finding age ──────────────────────────────
	{
		Guard: "TestFindingAgeReadsFirstDetectedAtOnly", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_age.go",
		Old:  "\tage := a.clock().Sub(f.FirstDetectedAt)\n",
		New:  "\tage := a.clock().Sub(f.DetectedAt)\n",
		Why: "detected_at is re-stamped by every finding producer on every re-observation, so reading it as age " +
			"measures time-since-last-seen \u2014 inverted, because a finding that persists is re-observed more often " +
			"and therefore looks newer. It compiles, it produces plausible scores, and its only symptom is that " +
			"findings never get old: the age demotions (-5 past 90d, -10 past a year) simply never fire",
	},

	// ── deletion authority ─────────────────────────────
	{
		Guard: "TestForgetNeverActsWithoutProvenCompleteness", Pkg: "./internal/app/forget",
		File: "internal/app/forget/domain.go",
		Old:  "\tif _, ok := ParseScope(in.Scope.Key); !ok {\n\t\treturn refuse(RefusalNotEnforceable)\n\t}\n",
		New:  "\tif false {\n\t\treturn refuse(RefusalNotEnforceable)\n\t}\n",
		Why: "this is the one gate standing between an unaudited or malformed scope key and a forget decision — " +
			"drop it and Decide falls through to the same population-vs-threshold arithmetic for EVERY scope, " +
			"audited or not, so a collector family nobody has read the pagination loop for gets exactly the same " +
			"deletion authority as ec2:instances the moment its absence counts pass the relative/absolute caps; " +
			"this is the specific mistake the deletion-authority design exists to make structurally impossible rather than reviewed-in",
	},
	{
		Guard: "TestEnforceableFamiliesAreDeclaredByACollector", Pkg: "./internal/app/forget",
		File: "internal/collect/aws/aws.go",
		Old:  "complete(region, \"ec2:instances\", []string{\"ec2_instance\"}, len(instances))",
		New:  "complete(region, \"ec2:instance\", []string{\"ec2_instance\"}, len(instances))",
		Why: "forget.enforceableFamilies grants ec2:instances deletion authority ON THE STRENGTH of this exact " +
			"MarkComplete call proving it enumerates completely — a one-character drift in the family key " +
			"(plural to singular, the kind a refactor makes without noticing) leaves the allow-list still claiming " +
			"coverage while the collector has silently stopped declaring completeness for it, so every future sweep " +
			"for that scope refuses on unconfirmed forever with no watermark ever advancing again and nothing " +
			"surfacing why",
	},
	{
		Guard: "TestCollectSubnets_RegionNotAvailabilityZone", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/network.go",
		Old:  "\t\t\t\tType:      \"subnet\",\n\t\t\t\tProvider:  asset.ProviderAWS,\n\t\t\t\tRegion:    region,",
		New:  "\t\t\t\tType:      \"subnet\",\n\t\t\t\tProvider:  asset.ProviderAWS,\n\t\t\t\tRegion:    awssdk.ToString(sn.AvailabilityZone),",
		Why: "reverts a subnet's stored Region back to its AvailabilityZone (e.g. \"eu-west-1a\") instead of the " +
			"region being collected (\"eu-west-1\") — the exact bug that excluded ec2:subnets from " +
			"forget.enforceableFamilies until a later fix: a scope declares completeness per REGION, but a " +
			"region's population can never be selected by an exact match against a stored AZ, so the newly-added " +
			"deletion authority for subnets would silently refuse everything as unconfirmed forever",
	},
	{
		Guard: "TestClassifyRoutes", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/network.go",
		Old:  "\tcase defaultOpaque:\n\t\tv.public = \"\"\n",
		New:  "",
		Why: "a default route through a transit gateway, peering or inspection appliance would read as a private " +
			"subnet instead of unknown, so the reachability correlator demotes the exposure of every public-IP " +
			"instance behind a firewall VPC — positive evidence manufactured out of a path the collector cannot see",
	},
	{
		Guard: "TestCollectECSResources_StaleTargetGroupDropsOnlyItself", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/ecs_images.go",
		Old:  "\t\tcase errors.As(err, &notFound) && len(batch) == 1:\n",
		New:  "\t\tcase errors.As(err, &notFound) && len(batch) == 0:\n",
		Why: "a target group deleted while a service still references it fails the whole lookup again, dropping " +
			"every load_balancer -routes_to-> ecs_service edge in the region and marking the connector partial every " +
			"sweep — which disables finding auto-resolution for the account indefinitely",
	},
	{
		Guard: "TestCollectECSResources_HostNetworkedExposureUnknown", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/ecs.go",
		Old:  "\tif pubIP != \"\" {\n\t\tmeta[\"public\"]",
		New:  "\tif true {\n\t\tmeta[\"public\"]",
		Why: "a bridge/host-networked ECS service is stamped public=false as if measured, though its exposure is " +
			"the host instance's — an unmeasured exposure reads as a confirmed negative",
	},
	{
		Guard: "TestGuardDutySeverity", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "\tcase s >= 9:\n\t\treturn finding.SeverityCritical\n",
		New:  "",
		Why:  "GuardDuty Critical (9.0-10.0, Extended Threat Detection attack sequences) is downgraded to High",
	},
	{
		Guard: "TestCodeownersPatternSemantics", Pkg: "./internal/app/asset",
		File: "internal/app/asset/codeowners.go",
		Old:  "\tcase directChildren && anchored:\n\t\tb.WriteString(\"$\")\n",
		New:  "\tcase directChildren && anchored:\n\t\tb.WriteString(\"(?:/.*)?$\")\n",
		Why: "CODEOWNERS \"docs/*\" claims nested files again and \"/*\" owns the whole repo, routing findings " +
			"to a team GitHub itself does not consider the owner",
	},
	{
		Guard: "TestCollectCodeowners_UnreadKeepsStoredRules", Pkg: "./internal/collect/github",
		File: "internal/collect/github/codeowners.go",
		Old:  "\t\tkept := c.carryForwardCodeowners(ctx, out, unread)\n",
		New:  "\t\tkept := 0\n",
		Why: "a rejected CODEOWNERS batch writes the repo asset without its codeowners key, erasing the stored " +
			"rules — \"not read\" becomes \"nobody owns it\" until the next good sweep",
	},
	{
		Guard: "TestDerivationInputsPinned", Pkg: "./internal/collect/github",
		File: "internal/collect/github/image_harvest.go",
		Old:  "const harvestMaxImagesPerRepo = 100", New: "const harvestMaxImagesPerRepo = 200",
		Why: "a change to what is derived from a repository, shipped without reviewing derivationVersion, keeps " +
			"serving the old rows for every repository whose tree does not change",
	},
	{
		Guard: "TestCorpusIsFresh", Pkg: "./internal/cypher",
		File: "internal/app/graphstore/named_queries.go",
		Old:  "WHERE a.score >= 61\nRETURN a, e, net", New: "WHERE a.score >= 60\nRETURN a, e, net",
		Why: "a shipped query edited without regenerating the corpus leaves the regression suite pinning " +
			"golden answers for a query the product no longer sends",
	},
	{
		Guard: "TestGraphRegression_Corpus", Pkg: "./internal/app/graphstore",
		File: "internal/graphnative/output.go",
		Old:  "\tfor _, cs := range cols {", New: "\tfor _, cs := range cols[:1] {",
		Why: "a native node value carrying only its first table's columns, where the golden answers hold the union of every " +
			"table the variable could bind to, changes the JSON of every shipped query that returns an unlabelled node",
	},
	{
		Guard: "TestGraphRegression_Generated", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_engine.go",
		Old:  "\tcase graphnative.ClassRejected:\n\t\treturn &explore.QueryRejection{Reason: ne.Message}",
		New:  "\tcase graphnative.ClassRejected:\n\t\treturn errors.New(ne.Message)",
		Why: "a native rejection that is no longer a QueryRejection turns a caller's 400 into an engine failure (500), " +
			"where the golden answer for the same malformed query is a 400",
	},
	{
		Guard: "TestGraphRegression_Service", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_load.go",
		Old:  "\t\tbatch.Rows = append(batch.Rows, u)", New: "\t\tbatch.Rows = append(batch.Rows[:0], u)",
		Why: "an in-place score or signal refresh that writes only its last row leaves the native graph serving " +
			"stale scores and signals the golden refresh answers replaced",
	},
	{
		Guard: "TestPoolBoundsBuiltValues", Pkg: "./internal/graphnative",
		File: "internal/graphnative/exec.go",
		Old:  "\tc.r.result += c.r.keepRow(vals)\n", New: "\tc.r.result += slotBytes * int64(len(vals))\n",
		Why: "a result row charged a slot per cell whatever its values hold lets a 16 MB string per row fill " +
			"the worker's heap while the pool reads almost empty",
	},
	{
		Guard: "TestPoolReleasesEachRowsValues", Pkg: "./internal/graphnative",
		File: "internal/graphnative/mem.go",
		Old:  "\tr.pool.used.Add(m - r.scratch)\n\tr.scratch = m\n}", New: "\t_ = m\n}",
		Why: "values a row's expressions built, never released once the row has passed on, charge a scan " +
			"for every row it ever read, so a large graph fails with the buffer-pool error",
	},
	{
		Guard: "TestHugeSizesAreRefused", Pkg: "./internal/graphnative",
		File: "internal/graphnative/funcs_more.go",
		Old:  "\tif s > 0 && n > maxRange/s {", New: "\tif s*n > maxRange {",
		Why: "a repeat size computed as a product wraps for a huge count and passes the cap, and the " +
			"allocation panics the worker",
	},
	{
		Guard: "TestDeadlineStopsLongFunction", Pkg: "./internal/graphnative",
		File: "internal/graphnative/funcs_lib.go",
		Old:  "\t\t\tr.work(len(b) + 1)\n", New: "\t\t\t_ = r\n",
		Why: "a function that computes for seconds without allocating never checks the query's deadline, " +
			"so a timed-out query keeps its slot and its CPU",
	},
	{
		Guard: "TestPanicIsQueryError", Pkg: "./internal/graphnative",
		File: "internal/graphnative/exec.go",
		Old:  "\t\t\trows, err = nil, recovered(ctx, rec)", New: "\t\t\tpanic(rec)",
		Why: "an executor panic re-raised from Run takes the worker down with every query it serves",
	},
	{
		Guard: "TestFoldRunsNoFunction", Pkg: "./internal/graphnative",
		File: "internal/graphnative/bind.go",
		Old:  "\tif !isConstant(x) || hasFunctionCall(x) {", New: "\tif !isConstant(x) {",
		Why: "a constant function call folded at bind time runs with no deadline and no pool under the " +
			"compile, so levenshtein or lpad of a huge constant stalls or exhausts the worker",
	},
	{
		Guard: "TestCompileHonoursContext", Pkg: "./internal/graphnative",
		File: "internal/graphnative/expr.go",
		Old:  "\tb.fold.tick() // a long expression's binding stops with the compile's context\n", New: "",
		Why: "a compile that never checks its context binds a huge expression past the query's deadline",
	},
	{
		Guard: "TestCompileLongExpressionIsLinear", Pkg: "./internal/graphnative",
		File: "internal/graphnative/expr_ops.go",
		Old:  "name: nameOf(string(sym)+\"(\", ln, \",\", rn, \")\"), deps",
		New:  "name: nameOf(string(sym) + \"(\" + ln.String() + \",\" + rn.String() + \")\"), deps",
		Why: "a name rendered into a string at every level copies each operand's name into its parent's, " +
			"and a 200k-term expression takes seconds to bind",
	},
	{
		Guard: "TestSlowQueryDoesNotBlockWriter", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service.go",
		Old:  "\treturn db.ReadCypher(ctx, defaultQueryTimeout, fn)",
		New:  "\ts.mu.RLock()\n\tdefer s.mu.RUnlock()\n\treturn db.ReadCypher(ctx, defaultQueryTimeout, fn)",
		Why: "a caller query that holds the swap lock while it compiles and runs blocks every score " +
			"refresh, signal refresh and graph swap behind it, and every reader behind them",
	},
	{
		Guard: "TestNativeCompileHonoursContext", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_engine.go",
		Old:  "graphnative.Compile(ctx, e.cat,", New: "graphnative.Compile(context.Background(), e.cat,",
		Why: "a compile outside the query's deadline can bind for as long as the caller's text makes it",
	},
	{
		Guard: "TestParse_LongPatternIsRefusedAtTheElementCap", Pkg: "./internal/cypher",
		File: "internal/cypher/parser.go",
		Old:  "if p.elements > MaxPatternElements {",
		New:  "if false {",
		Why:  "a pattern past the element cap reaches the binder, whose cost grows with the pattern's length",
	},
	{
		Guard: "TestParse_LargeASTIsRefusedAtTheNodeCap", Pkg: "./internal/cypher",
		File: "internal/cypher/parser.go",
		Old:  "if p.nodes > MaxASTNodes {",
		New:  "if false {",
		Why:  "a query of tens of thousands of syntax nodes is built and bound in full before anything refuses it",
	},
	{
		Guard: "TestParse_LongTextIsRefusedBeforeLexing", Pkg: "./internal/cypher",
		File: "internal/cypher/parser.go",
		Old:  "if len(q) <= MaxQueryBytes {",
		New:  "if true {",
		Why:  "a multi-megabyte query is lexed in full, holding a cypher slot while it does",
	},
	{
		Guard: "TestParseContext_StopsOnceTheContextIsDone", Pkg: "./internal/cypher",
		File: "internal/cypher/parser.go",
		Old:  "if p.nodes%ctxCheckEvery == 0 && p.done.Err() != nil {",
		New:  "if false {",
		Why:  "a parse outlives its query's deadline",
	},
	{
		Guard: "TestCompile_LongestLegalPatternIsFast", Pkg: "./internal/graphnative",
		File: "internal/graphnative/bind_pattern.go",
		Old:  "plan.orders = make([]lazyOrder, len(plan.nodes))",
		New:  "plan.orders = make([]lazyOrder, len(plan.nodes)); for a := range plan.nodes { plan.order(a) }",
		Why:  "building every anchor's step order at compile time makes compile quadratic in the pattern's length",
	},
	{
		Guard: "TestExecuteApproved_RefusesAnApprovalThatNoLongerCounts", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\tcase u.AuthorityVersion != a.AuthorityVersion:\n",
		New:  "\tcase false:\n",
		Why:  "an agent's stored approval would still run after its approver lost the admin authority they approved with",
	},
	{
		Guard: "TestExecuteApproved_RefusesAnApprovalThatNoLongerCounts", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\tif shown := previewPlan(c, planned); hashPlan(shown) != a.PlanHash {\n",
		New:  "\tif shown := previewPlan(c, planned); false {\n",
		Why:  "an approval of one plan would run a different change once the connector resolved the params differently",
	},
	{
		Guard: "TestExecuteApproved_RefusesAnApprovalThatNoLongerCounts", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\tif err := s.checkAccountAgeAt(approver, \"approving\", a.ApprovedAt); err != nil {\n",
		New:  "\tif err := s.checkAccountAgeAt(approver, \"approving\", s.now()); err != nil {\n",
		Why:  "an admin too new to approve could approve anyway, and the agent would wait until the account came of age to run it",
	},
	{
		Guard: "TestExecuteApproved_RefusesAfterAnotherRunOnTheResource", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\tif touched {\n\t\treturn \"\", \"\", fmt.Errorf(",
		New:  "\tif touched && false {\n\t\treturn \"\", \"\", fmt.Errorf(",
		Why:  "an approved ec2_start would undo a containment someone ran on the instance after it was approved",
	},
	{
		Guard: "TestExecuteApproved_RefusesAfterAnotherRunOnTheResource", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\tif a.PlannedAt.Before(a.ApprovedAt) {\n",
		New:  "\tif false {\n",
		Why:  "a containment run between the proposal and the approval would not void an approval of the plan proposed before it",
	},
	{
		Guard: "TestExecuteApproved_RefusesARunThatStartedMeanwhile", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\t\tif touched {\n\t\t\treturn fmt.Errorf(",
		New:  "\t\tif touched && false {\n\t\t\treturn fmt.Errorf(",
		Why:  "a run that started on the resource between the stored-approval check and the cloud call would not stop this one",
	},
	{
		Guard: "TestExecuteApproved_RefusesALongLivedDestructiveApproval", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\tif spec.destructive(resolved) && now.Sub(a.ApprovedAt) > DestructiveApprovalTTL {\n",
		New:  "\tif spec.destructive(resolved) && now.Sub(a.ApprovedAt) > DestructiveApprovalTTL && false {\n",
		Why:  "a destructive approval stored before the one-hour cap, or with a longer expiry, would still run days later",
	},
	{
		Guard: "TestExecuteApproved_RefusesAConnectorRepointedAtAnotherAccount", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_approved.go",
		Old:  "\taccount := executionAccount(c)\n\tif account == \"\" {\n",
		New:  "\taccount := \"\"\n\tif account == \"\" {\n",
		Why:  "an execution role repointed at another account between approval and execution would move the approved change there",
	},
	{
		Guard: "TestOnlyHumanTransportsBuildExecutionRequests", Pkg: "./internal/app/executor",
		File: "internal/app/mcp/tools_agent.go",
		Old:  "\t\t\t\treturn exec.ExecuteApproved(ctx, executor.ExecutionRequest{\n",
		New:  "\t\t\t\treturn func(ctx context.Context, r executor.ExecutionRequest, a executor.StoredApproval) (executor.ExecutionResult, error) {\n\t\t\t\t\treturn exec.ExecuteApproved(ctx, r, a)\n\t\t\t\t}(ctx, executor.ExecutionRequest{\n",
		Why:  "the agent transport, which has no person on the call, could hand its request to something other than the stored-approval check",
	},
	{
		Guard: "TestDecide_RefusesAnApproverTooNewToApprove", Pkg: "./internal/app/agentwork",
		File: "internal/app/agentwork/service.go",
		Old:  "\t\tif err := s.planner.CheckApprover(c.user); err != nil {\n",
		New:  "\t\tif err := s.planner.CheckApprover(c.user); false && err != nil {\n",
		Why:  "an admin minutes old could store an approval that the agent then runs once the account is old enough",
	},
	{
		Guard: "TestDecide_RefusesAPlanThatChanged", Pkg: "./internal/app/agentwork",
		File: "internal/app/agentwork/service.go",
		Old:  "\t\tif preview.PlanHash != p.PlanHash {\n",
		New:  "\t\tif false {\n",
		Why:  "a person would approve the plan the agent proposed while the stored approval binds whatever the connector now resolves",
	},
	{
		Guard: "TestQueue_AccountLimitedAgentSeesOnlyItsAccountsReviews", Pkg: "./internal/app/agentwork",
		File: "internal/app/agentwork/service_work.go",
		Old:  "\tif !scoped {\n\t\treturn items, nil\n\t}\n",
		New:  "\tif true {\n\t\treturn items, nil\n\t}\n",
		Why:  "an account-limited agent could read, in a review item's title, the plan of a change in an account it cannot see",
	},
	{
		Guard: "TestExecutionAWSConfig_AssumesTheHubRoleFirst", Pkg: "./internal/app/executor",
		File: "internal/app/executor/creds.go",
		Old:  "\t\t\to.Policy = awssdk.String(policy)\n",
		New:  "\t\t\t_ = policy\n",
		Why:  "an execution session would carry the execution role's full permissions instead of one action on one resource",
	},
	{
		Guard: "TestDecide_RefusesTheProposersOwner", Pkg: "./internal/app/agentwork",
		File: "internal/app/agentwork/service.go",
		Old:  "\tif p.ProposedByUserID == c.user.ID {\n",
		New:  "\tif false {\n",
		Why:  "a person could approve a fix their own agent proposed, and be both halves of the two-person rule",
	},
	{
		Guard: "TestAnchorChecksMatchTheOrders", Pkg: "./internal/graphnative",
		File: "internal/graphnative/bind_pattern.go",
		Old:  "\t\t\tdefault:\n\t\t\t\tsingle = false\n",
		New:  "\t\t\tdefault:\n",
		Why:  "the anchor chooser would rank anchors on first-step conditions their built orders do not run",
	},
	{
		Guard: "TestNativeDedupeMatchesKeepingEveryRow", Pkg: "./internal/app/graphstore",
		File: "internal/graphnative/dedupe.go",
		Old:  "\t\t\tneed[p.nodes[st.from].v.slot] = true\n",
		New:  "",
		Why:  "a partial match would be keyed without the node its next step starts from, and two that differ only there would be merged: rows lost under DISTINCT, MIN or MAX",
	},
	{
		Guard: "TestDistinctAggregatesSeeEveryRow", Pkg: "./internal/graphnative",
		File: "internal/graphnative/reach.go",
		Old:  "\t\tif p.Distinct {\n\t\t\treturn !sensitive\n\t\t}\n",
		New:  "\t\tif p.Distinct {\n\t\t\treturn true\n\t\t}\n",
		Why:  "RETURN DISTINCT c, count(*) would dedupe or set-walk the matches its count needs: DISTINCT applies after aggregation, so the counts come out low",
	},
	{
		Guard: "TestWalkExprVisitsEverySubexpression", Pkg: "./internal/graphnative",
		File: "internal/graphnative/bind.go",
		Old:  "\tcase *cypher.Lambda:\n\t\twalkExpr(x.Body, visit)\n",
		New:  "",
		Why:  "a variable read only inside a lambda would count as unread: dropped from the dedupe key, so rows merge, and a walk it reads matched as a set with no value",
	},
	{
		Guard: "TestDedupePlacesTheWalkLast", Pkg: "./internal/graphnative",
		File: "internal/graphnative/bind_pattern.go",
		Old:  "\tif p.stage.dedupe && p.path == nil && hasWalk(p.rels[a:]) && !hasWalk(p.rels[:a]) {\n",
		New:  "\tif false {\n",
		Why:  "a chain would walk before its fixed hops, so its states could not collapse first and every prefix row would be joined with every walk endpoint",
	},
	{
		Guard: "TestVisibilityHidesNodesFromEveryAccessPath", Pkg: "./internal/graphnative",
		File: "internal/graphnative/match.go",
		Old:  "\t\t\t\tif !s.r.vis.Shows(graphmem.NodeRef{Label: nbrLabel, Row: nbrs[e]}) {\n\t\t\t\t\tcontinue\n\t\t\t\t}\n",
		New:  "",
		Why:  "an account-limited Cypher query would walk an edge into another account and count, return or path through its nodes",
	},
	{
		Guard: "TestVisibilityHidesNodesFromEveryAccessPath", Pkg: "./internal/graphnative",
		File: "internal/graphnative/match.go",
		Old:  "\tif !ok || !r.vis.Shows(n) {\n",
		New:  "\tif !ok {\n",
		Why:  "an account-limited query could find another account's node by its id",
	},
	{
		Guard: "TestApplyRPCScope", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/handler.go",
		Old:  "\t\tscope, ok := estatescope.New(accounts)\n\t\tif !ok {\n",
		New:  "\t\tscope, ok := estatescope.New(accounts)\n\t\tif !ok && false {\n",
		Why:  "a graph RPC naming no account would run with an empty scope, which a later reader could take for the whole estate",
	},
	{
		Guard: "TestAccountLimitedCredential", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/scope.go",
		Old:  "\tcase !accountScopedTools[name]:\n",
		New:  "\tcase false:\n",
		Why:  "an account-limited agent could call tools that read the whole estate",
	},
	{
		Guard: "TestAccountScopedToolsAreRegistered", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/scope.go",
		Old:  "\t\"get_asset_context\": true,\n",
		New:  "\t\"get_asset_ctx\":     true,\n",
		Why:  "a renamed tool would leave a stale name in the list: the real tool closed to limited agents, the listed name opening nothing",
	},
	{
		Guard: "TestRequireAuth_LimitedCredentialIsConfinedToMCP", Pkg: "./internal/app/auth",
		File: "internal/app/auth/limits.go",
		Old:  "\tif !limitedCredentialRoutes[r.Pattern] {\n",
		New:  "\tif false {\n",
		Why:  "a limited key could use the REST API, where no read honours its account or tool limit",
	},
	{
		Guard: "TestAccountLimitedAgentStaysInItsAccounts", Pkg: "./internal/app/agentwork",
		File: "internal/app/agentwork/service.go",
		Old:  "\tif preview.Account == \"\" || !scope.Has(preview.Account) {\n",
		New:  "\tif preview.Account == \"\" && !scope.Has(preview.Account) {\n",
		Why:  "an account-limited agent could propose, and carry out, a change in an account it cannot read",
	},
	{
		Guard: "TestGet_AccountLimitedAgentSeesOnlyItsAccountsProposals", Pkg: "./internal/app/agentwork",
		File: "internal/app/agentwork/service.go",
		Old:  "\tif err != nil || planInScope(ctx, preview) != nil {\n",
		New:  "\tif err != nil || planInScope(ctx, preview) != nil && preview.Account == \"\" {\n",
		Why:  "an account-limited agent could read the plan and rationale of a change in an account it cannot see",
	},
	{
		Guard: "TestNativeScopedReadsSeeOnlyTheirAccounts", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_engine.go",
		Old:  "var scopeSharedLabels = map[string]bool{\n",
		New:  "var scopeSharedLabels = map[string]bool{\n\tgraphschema.NodePackage: true,\n",
		Why:  "an account-limited Cypher query could list every package version running anywhere in the estate",
	},
	{
		Guard: "TestEngineRPCRepoRefusesAnUnconfirmedScope", Pkg: "./internal/app/explore",
		File: "internal/app/explore/graph_rpc_repo.go",
		Old:  "\tif sent != \"\" && resp.Header.Get(EngineRPCScopeAppliedHeader) != sent {\n",
		New:  "\tif sent == \"-\" && resp.Header.Get(EngineRPCScopeAppliedHeader) != sent {\n",
		Why:  "a worker or proxy that dropped the account header would answer a limited agent from the whole estate, unnoticed",
	},
	{
		Guard: "TestPKCE", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service_token.go",
		Old:  "\treturn subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1\n",
		New:  "\treturn subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1 || got != \"\"\n",
		Why:  "a stolen authorization code could be redeemed without the verifier that only the client holds",
	},
	{
		Guard: "TestRedirectURIs", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service.go",
		Old:  "\t\tif candidate == presented {\n\t\t\treturn candidate\n",
		New:  "\t\tif candidate != \"\" {\n\t\t\treturn presented\n",
		Why:  "a code could be sent to any local path or loopback host, not the one the client registered",
	},
	{
		Guard: "TestRequireAuth_MCPOAuthChallengeAndConfinement", Pkg: "./internal/app/auth",
		File: "internal/app/auth/limits.go",
		Old:  "\tif !k.Limits.Limited() && k.OAuthGrantID == \"\" {\n",
		New:  "\tif !k.Limits.Limited() {\n",
		Why:  "an MCP OAuth token would work on the whole REST API, not only the endpoint it was issued for",
	},
	{
		Guard: "TestOnlyAPersonDecides", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service.go",
		Old:  "\tif _, viaKey := auth.APIKeyFromContext(ctx); viaKey {\n",
		New:  "\tif _, viaKey := auth.APIKeyFromContext(ctx); viaKey && false {\n",
		Why:  "an agent holding a key or token could approve another MCP client for itself",
	},
	{
		Guard: "TestOnlyAPersonDecides", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service.go",
		Old:  "\tif !ok || u.ID == \"\" || auth.BypassFromContext(ctx) {\n",
		New:  "\tif !ok || u.ID == \"\" {\n",
		Why:  "under BYPASS_AUTH anyone who reached serve could approve an MCP client as the synthetic admin, who identifies nobody",
	},
	{
		Guard: "TestListGrants_NonAdmin_403", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service_token.go",
		Old:  "\tif all && u.Role != auth.RoleAdmin {\n",
		New:  "\tif false {\n",
		Why:  "any signed-in person could list every person's connected MCP clients",
	},
	{
		Guard: "TestRevoke_NonOwnerCannotRevoke", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service_token.go",
		Old:  "\tg, err := s.repo.Revoke(ctx, id, u.ID, u.Role == auth.RoleAdmin, s.now())\n",
		New:  "\tg, err := s.repo.Revoke(ctx, id, u.ID, true, s.now())\n",
		Why:  "any signed-in person could disconnect another person's MCP client",
	},
	{
		Guard: "TestListClients_NonAdmin_403", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service_clients.go",
		Old:  "\tif u.Role != auth.RoleAdmin {\n",
		New:  "\tif false {\n",
		Why:  "a non-admin could read the client registry or remove a client, disconnecting everyone using it",
	},
	{
		Guard: "TestRedirectURIs", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service.go",
		Old:  "\tif nativeAppSchemes[scheme] {\n\t\treturn true\n\t}\n",
		New:  "\tif scheme != \"\" {\n\t\treturn true\n\t}\n",
		Why:  "a client could register smb:, search-ms: or ms-msdt: as its redirect, so approving it hands the code to an operating-system handler",
	},
	{
		Guard: "TestConsentLoopbackIsHTTPOnly", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/handler.go",
		Old:  "Loopback: ru.Scheme == \"http\" && isLoopback(ru.Hostname()),",
		New:  "Loopback: isLoopback(ru.Hostname()),",
		Why:  "the consent page would call cursor://localhost/cb, which goes to whichever app claims the scheme, a program on the person's own computer and drop its warning",
	},
	{
		Guard: "TestExchangeCode_Refusals", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service_token.go",
		Old:  "\tcase sp.RedirectURI != redirectURI:\n",
		New:  "\tcase false:\n",
		Why:  "a code could be redeemed at a redirect URI other than the one the person approved it for",
	},
	{
		Guard: "TestTokenRequestFromAGoneClientIsInvalidClient", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service_token.go",
		Old:  "\t\treturn oauthErr(ErrCodeInvalidClient, \"the client is not registered; register again\")\n",
		New:  "\t\treturn oauthErr(ErrCodeInvalidGrant, \"the client is not registered; register again\")\n",
		Why:  "an MCP client whose registration was swept or removed keeps its client id and strands the person on a consent error instead of registering again",
	},
	{
		Guard: "TestRegistrationKey", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/handler.go",
		Old:  "\t\tif err != nil || !a.Is6() || a.Is4In6() {\n\t\t\treturn ip\n",
		New:  "\t\tif true {\n\t\t\treturn ip\n",
		Why:  "one IPv6 host could spend a fresh daily registration budget from every address in its /64",
	},
	{
		Guard: "TestRegister_ClientNames", Pkg: "./internal/app/mcpauth",
		File: "internal/app/mcpauth/service.go",
		Old:  "\t\tif !unicode.IsSpace(r) && !blankLetters[r] {\n",
		New:  "\t\tif true {\n",
		Why:  "a client could register a name made of fillers that renders as nothing on the consent page",
	},
	{
		Guard: "TestCompile_StopsOnceTheContextIsDone", Pkg: "./internal/graphnative",
		File: "internal/graphnative/exec.go",
		Old:  "func (r *runner) tick() { r.work(1) }",
		New:  "func (r *runner) tick() {}",
		Why:  "the binder and the run stop checking the deadline, so a long compile or scan runs past it",
	},
	{
		Guard: "TestDepthCapRefusesDeepValues", Pkg: "./internal/graphnative",
		File: "internal/graphnative/nest.go",
		Old:  "if d > maxValueDepth {",
		New:  "if false {",
		Why:  "a value nested past the cap overflows the Go stack in the recursive walks, which kills the worker",
	},
	{
		Guard: "TestDepthCapRefusesDeepValues", Pkg: "./internal/graphnative",
		File: "internal/graphnative/nest.go",
		Old:  "return &listVal{items: items, depth: nestedDepth(items)}",
		New:  "return &listVal{items: items, depth: 1}",
		Why:  "a list that does not learn its depth from its items lets nesting grow past the cap unseen",
	},
	{
		Guard: "TestDepthCheckedWalks", Pkg: "./internal/graphnative",
		File: "internal/graphnative/mem.go",
		Old:  "\tcase *listVal:\n\t\tcheckDepth(depth)\n\t\treturn r.itemsBytes(listBoxBytes",
		New:  "\tcase *listVal:\n\t\treturn r.itemsBytes(listBoxBytes",
		Why:  "the size walk must refuse a value deeper than the cap whatever depth it records",
	},
	{
		Guard: "TestDepthCheckedWalks", Pkg: "./internal/graphnative",
		File: "internal/graphnative/expr_forms.go",
		Old:  "\t\tcheckDepth(depth)\n\t\tparts := make([]string, len(x.items))",
		New:  "\t\tparts := make([]string, len(x.items))",
		Why:  "the string walk must refuse a value deeper than the cap whatever depth it records",
	},
	{
		Guard: "TestDepthCapRefusesDeepParameters", Pkg: "./internal/graphnative",
		File: "internal/graphnative/types.go",
		Old:  "\tcase []any:\n\t\tif depth > maxValueDepth {",
		New:  "\tcase []any:\n\t\tif false {",
		Why:  "a caller's deeply nested parameter reaches the walks unbounded",
	},
	{
		Guard: "TestDeadlineStopsListScans", Pkg: "./internal/graphnative",
		File: "internal/graphnative/expr_ops.go",
		Old:  "\tfor _, e := range list.items {\n\t\tr.tick()",
		New:  "\tfor _, e := range list.items {",
		Why:  "IN over a long list per row runs seconds past its deadline while holding a cypher slot",
	},
	{
		Guard: "TestDeadlineStopsListScans", Pkg: "./internal/graphnative",
		File: "internal/graphnative/values.go",
		Old:  "\t\tfor i := 0; i < len(xs) && i < len(ys); i++ {\n\t\t\tr.tick()",
		New:  "\t\tfor i := 0; i < len(xs) && i < len(ys); i++ {",
		Why:  "comparing long lists per row runs past the deadline",
	},
	{
		Guard: "TestRegexpGroupIsValidated", Pkg: "./internal/graphnative",
		File: "internal/graphnative/funcs_lib.go",
		Old:  "if g < 0 || g > int64(re.NumSubexp()) {",
		New:  "if false {",
		Why:  "a negative or missing group indexes past the match and panics instead of failing the query",
	},
	{
		Guard: "TestPoolBoundsBuiltValues", Pkg: "./internal/graphnative",
		File: "internal/graphnative/funcs_lib.go",
		Old:  "const splitPartBytes = regexpMatchBytes + 2*stringBytes + slotBytes + stringBytes",
		New:  "const splitPartBytes = 2 * slotBytes",
		Why:  "a split charged below its real cost per part lets the heap pass the pool",
	},
	{
		Guard: "TestResultHeldUntilConverted", Pkg: "./internal/graphnative",
		File: "internal/graphnative/exec.go",
		Old:  "rows.pool, rows.charge = r.pool, r.releaseWorking()",
		New:  "r.release()",
		Why:  "the result is released to the pool before it is converted, so another query can take memory it still holds",
	},
	{
		Guard: "TestCypherLaneCannotStarveInternalReads", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_engine.go",
		Old:  "\tempty, err := graphmem.NewBuilder().Build()",
		New:  "\te.cypherPool = e.pool\n\tempty, err := graphmem.NewBuilder().Build()",
		Why:  "with one pool shared by both lanes, a user query holding it fails internal blast and named reads with buffer-full",
	},
	{
		Guard: "TestRunCypherRefusesOverlongQueryUnlexed", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_query.go",
		Old:  "\tif msg := cypher.LengthRefusal(query); msg != \"\" {",
		New:  "\tif msg := cypher.LengthRefusal(query); false && msg != \"\" {",
		Why:  "a multi-megabyte query is lexed by the read-only checks before the parser refuses it, holding a cypher slot for seconds",
	},
	{
		Guard: "TestNodeCountsLeaveOutSeededSentinels", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_query.go",
		Old:  "\t\t\t{countInventoryAssets, &assets},\n",
		New:  "\t\t\t{`MATCH (n:Asset) RETURN count(n) AS c LIMIT 1`, &assets},\n",
		Why:  "get_graph_stats counts the internet and wildcard-secret sentinels as assets, so assets + roles + repos is node_count + 2",
	},
	{
		Guard: "TestCypherEndpoints_RefuseOverlongQueryUnlexed", Pkg: "./internal/app/explore",
		File: "internal/app/explore/handler.go",
		Old:  "the linter lex the text.\n\tif msg := cypher.LengthRefusal(req.Query); msg != \"\" {",
		New:  "the linter lex the text.\n\tif msg := cypher.LengthRefusal(req.Query); false && msg != \"\" {",
		Why:  "POST /api/graph/cypher lexes a multi-megabyte query in the read-only guard and sends it to the engine",
	},
	{
		Guard: "TestCypherEndpoints_RefuseOverlongQueryUnlexed", Pkg: "./internal/app/explore",
		File: "internal/app/explore/handler.go",
		Old:  "\tif msg := cypher.LengthRefusal(req.Query); msg != \"\" {\n\t\terrs.WriteHTTPError(w, errs.InvalidInput(msg))\n\t\treturn\n\t}\n\tres := cypherlint.Validate",
		New:  "\tif msg := cypher.LengthRefusal(req.Query); false && msg != \"\" {\n\t\terrs.WriteHTTPError(w, errs.InvalidInput(msg))\n\t\treturn\n\t}\n\tres := cypherlint.Validate",
		Why:  "POST /api/graph/cypher/validate lexes a multi-megabyte query in the guard and the linter",
	},
	{
		Guard: "TestCypherTools_RefuseOverlongQueryUnlexed", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "if msg := cypherparse.LengthRefusal(q); msg != \"\" {",
		New:  "if msg := cypherparse.LengthRefusal(q); false && msg != \"\" {",
		Why:  "MCP run_cypher lexes a multi-megabyte query in the read-only guard and sends it to the engine",
	},
	{
		Guard: "TestCypherTools_RefuseOverlongQueryUnlexed", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_cypher.go",
		Old:  "if msg := cypher.LengthRefusal(q); msg != \"\" {",
		New:  "if msg := cypher.LengthRefusal(q); false && msg != \"\" {",
		Why:  "MCP validate_cypher lexes a multi-megabyte query in the guard and the linter",
	},
	{
		Guard: "TestRunCypher_MissingParametersAreNamed", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "if msg := unsuppliedParams(q); msg != \"\" {",
		New:  "if msg := unsuppliedParams(q); false && msg != \"\" {",
		Why:  "run_cypher sends a query with $id it cannot supply to the engine and answers \"tool execution failed\"",
	},
	{
		Guard: "TestParameters", Pkg: "./internal/cypher",
		File: "internal/cypher/literals.go",
		Old:  "if t.kind == tokParam && !seen[t.text] {",
		New:  "if t.kind != tokString && !seen[t.text] {",
		Why:  "every name in a query reads as an unsupplied parameter, so run_cypher refuses queries that have none",
	},
	{
		Guard: "TestCompile_StarExpansionIsCapped", Pkg: "./internal/graphnative",
		File: "internal/graphnative/bind.go",
		Old:  "if b.plan.slots >= MaxPlanSlots {",
		New:  "if false {",
		Why:  "WITH * under thousands of variables binds variables times stars items: 6.4 s and 5.4 GB for one 64 KB query",
	},
	{
		Guard: "TestHostileQueriesStayBounded", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_engine.go",
		Old:  "if len(cypher) > maxCachedQueryBytes || p.Slots() > maxCachedPlanSlots {",
		New:  "if len(cypher) > maxCachedQueryBytes {",
		Why:  "a wide star plan, megabytes for a 4 KB query, is cached",
	},
	{
		Guard: "TestHostileQueriesStayBounded", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_engine.go",
		Old:  "e.planCount.Add(1) > maxCachedPlans || e.planBytes.Add(cost) > maxCachedPlanBytes {",
		New:  "e.planCount.Add(1) > maxCachedPlans {",
		Why:  "1,024 cached plans of up to 1.3 MB each hold over a gigabyte (572 MB measured for the hostile row)",
	},
	{
		Guard: "TestHostileQueriesStayBoundedRandom", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service.go",
		Old:  "\treturn db.ReadCypher(ctx, defaultQueryTimeout, fn)\n",
		New:  "\ts.mu.Lock()\n\tdefer s.mu.Unlock()\n\treturn db.ReadCypher(ctx, defaultQueryTimeout, fn)\n",
		Why:  "caller Cypher runs under the swap lock, so a hostile query holds every light internal read until it ends",
	},
	{
		Guard: "TestPoolBoundsBuiltValues", Pkg: "./internal/graphnative",
		File: "internal/graphnative/mem.go",
		Old:  "fail(ClassResourceLimit, bufferFullMessage)",
		New:  "fail(ClassRuntime, bufferFullMessage)",
		Why:  "a query that fills its memory pool is a generic engine failure, a 500, not the caller's 422",
	},
	{
		Guard: "TestDepthCapRefusesDeepValues", Pkg: "./internal/graphnative",
		File: "internal/graphnative/nest.go",
		Old:  "fail(ClassResourceLimit, \"Runtime exception: value nested deeper",
		New:  "fail(ClassRuntime, \"Runtime exception: value nested deeper",
		Why:  "a value past the depth cap is a generic engine failure, a 500, not the caller's 422",
	},
	{
		Guard: "TestExecCypher_ClassifiesEngineErrors", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/native_engine.go",
		Old:  "\tcase graphnative.ClassResourceLimit:\n\t\treturn &explore.QueryResourceLimit{Reason: ne.Message}\n",
		New:  "",
		Why:  "a resource-limit refusal loses its class and surfaces as a 500 \"graph cypher failed\"",
	},
	{
		Guard: "TestWriteQueryError_StatusAndCode", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/handler.go",
		Old:  "case errors.As(err, &lim):",
		New:  "case errors.As(err, &lim) && false:",
		Why:  "the worker answers a resource-limit refusal with a 500, which the serve pod cannot tell from an engine fault",
	},
	{
		Guard: "TestEngineRPCRepo_DecodesTypedErrors", Pkg: "./internal/app/explore",
		File: "internal/app/explore/graph_rpc_repo.go",
		Old:  "\tcase errs.CodeUnprocessable.String():\n\t\treturn &QueryResourceLimit{Reason: p.Detail}\n",
		New:  "",
		Why:  "a resource-limit refusal from the worker becomes a 500 on the serve pod",
	},
	{
		Guard: "TestCypherHandler_EngineErrorStatuses", Pkg: "./internal/app/explore",
		File: "internal/app/explore/handler.go",
		Old:  "case errors.As(err, &lim):",
		New:  "case errors.As(err, &lim) && false:",
		Why:  "POST /api/graph/cypher answers a query past a resource limit with a generic 500",
	},
	{
		Guard: "TestRunCypher_ResourceLimitSaysSo", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_cypher.go",
		Old:  "case errors.As(err, &lim):",
		New:  "case errors.As(err, &lim) && false:",
		Why:  "MCP run_cypher answers a query past a resource limit with \"tool execution failed\"",
	},
	{
		Guard: "TestError_HTTPStatus", Pkg: "./pkg/errs",
		File: "pkg/errs/errs.go",
		Old:  "\tcase CodeUnprocessable:\n\t\treturn http.StatusUnprocessableEntity\n",
		New:  "",
		Why:  "an Unprocessable error is written as a 500",
	},
	{
		Guard: "TestRunStatus", Pkg: "./internal/app/savedquery",
		File: "internal/app/savedquery/domain.go",
		Old:  "\tcase \"\", legacyMultiHopIncomplete:",
		New:  "\tcase \"\":",
		Why:  "runs the former engine stored with its multi-hop warning returned rows; they would read as failed",
	},
	{
		Guard: "TestToResponse_LegacyIncompleteRunIsOK", Pkg: "./internal/app/savedquery",
		File: "internal/app/savedquery/handler.go",
		Old:  "\t\tif out.LastAttemptStatus != RunStatusOK {\n\t\t\tout.LastAttemptError = a.Error\n\t\t}",
		New:  "\t\tout.LastAttemptError = a.Error",
		Why:  "an ok run would carry the former engine's warning as its error, against the contract's absent-when-it-succeeded",
	},
	{
		Guard: "TestToRunResponse_StatusAndErrorAgree", Pkg: "./internal/app/savedquery",
		File: "internal/app/savedquery/handler.go",
		Old:  "\tif out.Status != RunStatusOK {\n\t\tout.Error = run.Error\n\t}",
		New:  "\tout.Error = run.Error",
		Why:  "an ok history row would carry the former engine's warning as its error beside status ok",
	},
	{
		Guard: "TestSavedQueryDetectionKeys", Pkg: "./cmd/graph",
		File: "internal/app/graphstore/native_load.go",
		Old:  "\tif err := l.b.AddRel(relTable, src, dst, vs); err != nil {",
		New:  "\tif relTable == \"GrantsAdmin\" {\n\t\treturn nil\n\t}\n\tif err := l.b.AddRel(relTable, src, dst, vs); err != nil {",
		Why: "a rel table the native loader drops changes the detection keys of every saved query that walks it, " +
			"so each would alert once on the next sweep",
	},
	{
		Guard: "TestCorpusParses", Pkg: "./internal/cypher",
		File: "internal/cypher/parser_pattern.go",
		Old:  "\tcase p.acceptWord(\"SHORTEST\"):\n\t\trec.Kind = RecursiveShortest\n\tcase p.acceptWord(\"TRAIL\"):",
		New:  "\tcase p.acceptWord(\"TRAIL\"):",
		Why: "a parser that drops a construct a shipped query uses (the dialect's * SHORTEST, in path_between) " +
			"breaks a query that ran on the graph engine",
	},
	{
		Guard: "TestCorpusSourceAlertsOutlastTheRefreshInterval", Pkg: "./internal/obs",
		File: "internal/obs/metrics.go",
		Old:  "const corpusSourceTTL = 5 * time.Minute", New: "const corpusSourceTTL = 10 * time.Minute",
		Why: "whole-table metric sources refreshed no faster than the alerts' 10m windows let an alert evaluate " +
			"without a refreshed reading, so it can miss a real backlog or flap",
	},
	{
		Guard: "TestCollect_SameNameTwoZones", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/gcp.go",
		Old:  "\treturn projectID + \"/\" + zone + \"/\" + name\n",
		New:  "\treturn projectID + \"/\" + name\n",
		Why: "same-named GCE instances in two zones collapse into one asset, and OS Config packages from both " +
			"are attached to it",
	},
	{
		Guard: "TestCollectCloudRun_SameNameTwoRegions", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/cloudrun.go",
		Old:  "\treturn projectID + \"/cloudrun/\" + region + \"/\" + name\n",
		New:  "\treturn projectID + \"/cloudrun/\" + name\n",
		Why:  "same-named Cloud Run services in two regions collapse into one asset carrying both regions' images",
	},
	{
		Guard: "TestCollectCloudSQL_RequireSSLNeedsIPConfig", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/cloudsql.go",
		Old:  "\t\tif in.IPConfigObserved {\n\t\t\tmd[\"require_ssl\"]",
		New:  "\t\tif in.SettingsObserved {\n\t\t\tmd[\"require_ssl\"]",
		Why: "a Settings returned without ipConfiguration writes the Go zero require_ssl=false, and " +
			"gcp-cloudsql-no-ssl fires on an instance whose TLS setting was never read",
	},
	{
		Guard: "TestInternetExposure", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/firewall_shadow.go",
		Old:  "d.Network != r.Network || d.Priority > r.Priority ||",
		New:  "d.Network != r.Network ||",
		Why: "a deny that loses to the allow on priority is credited as blocking it, so an SSH rule open to " +
			"the internet reads as shadowed and gcp-firewall-ssh-open-internet goes silent",
	},
	{
		Guard: "TestInternetExposure", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/firewall_shadow.go",
		Old:  "!targetsCover(d, r) || !destinationsCover(d, r)",
		New:  "!targetsCover(d, r)",
		Why: "a deny limited to one subnet's destination ranges is credited across the whole network, so a " +
			"network-wide SSH rule reads as shadowed for every VM outside that subnet",
	},
	{
		Guard: "TestInternetExposure", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/firewall_shadow.go",
		Old:  "\t\tex.SSH = reach(sshPort) && !ex.AllPorts\n",
		New:  "\t\tex.SSH = reach(sshPort)\n",
		Why:  "one all-ports rule fans out into an all-ports, an SSH and an RDP finding — three findings for one root cause",
	},
	{
		Guard: "TestGKEAuthorizedNetworksDNSOnly", Pkg: "./internal/checks",
		File: "internal/checks/gcp_gke.go",
		Old:  " &&\n\t\t\ta.Metadata[\"ip_endpoints_enabled\"] != \"false\"",
		New:  "",
		Why:  "a cluster reachable only through its IAM-authorized DNS endpoint is told to restrict an IP endpoint it does not have",
	},
	{
		Guard: "TestProjectAsset_AuditUnknownWhenAncestorsUnread", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/iam_project.go",
		Old:  "\tif eff.ancestorsComplete {\n",
		New:  "\tif eff.ancestorsComplete || len(eff.bindings) >= 0 {\n",
		Why: "an unreadable org policy, which may be the one enabling Data Access logs, becomes an observed " +
			"audit_logging_all_services=false on every project a project-scoped credential sees",
	},
	// ── no state-changing action proceeds without a human (ADR 087) ─────
	//
	// Two places autonomy can come back: the gate that grants it, and the Go
	// that tells the gate which action is being proposed.
	{
		Guard: "TestAutoExecuteGateRequiresKnownEvidence", Pkg: "./internal/policy",
		File: "internal/policy/policy.go",
		Old:  "\tcase in.ActionClass == classObserve:\n\t\treturn Decision{AllowAuto: true}\n",
		New: "\tcase in.ActionClass == classObserve:\n\t\treturn Decision{AllowAuto: true}\n" +
			"\tcase in.ActionClass == \"remediate\" && in.ConfidenceBand == \"high\":\n\t\treturn Decision{AllowAuto: true}\n",
		Why: "reinstates the confidence-earned autonomy rule ADR 087 removed: a high-confidence remediation would " +
			"execute a cloud mutation that no human said yes to, the one thing the product must never do",
	},
	{
		Guard: "TestDecide_NoStateChangingPlanEverAutoExecutes", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "policy.Input{\n\t\tActionClass:    string(plan.ActionClass),",
		New:  "policy.Input{\n\t\tActionClass:    string(ClassObserve),",
		Why: "policy.Decide is intact but respond.Decide no longer tells it which action is proposed — every plan " +
			"reaches the gate as a read-only observe and leaves Decide as one, so a remediation drops out of the " +
			"approval queue unasked. Only the seam test with the real gate sees it",
	},
	{
		Guard: "TestBlastRadius_HydrationFailureErrors", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\treturn result, fmt.Errorf(\"BlastRadius: hydrate %d nodes: %w\", len(ids), err)\n",
		New:  "\t\tfetched = nil // degrade to stubs below\n",
		Why: "restores the verbatim pre-fix line. A ByIDs failure mid-walk substitutes Asset{ID, Type} stubs for " +
			"every node in the hop — no Provider, no RiskScore, no LastSeen — keeps the COUNT correct so nothing " +
			"looks wrong, leaves Truncated false so the reason-cache fingerprint does not even change, and returns " +
			"a nil error. summarizeBlast's ByType and topReachable then render the placeholders to the LLM reasoner " +
			"as measurements, and respond.blastRadiusFor reports the walk as a measurement because it got no error",
	},
	{
		Guard: "TestQueueFetchCadencePreservesWorkerLimits", Pkg: "./internal/jobs",
		File: "internal/jobs/routing.go",
		Old:  "config.FetchCooldown = 10 * time.Millisecond",
		New:  "config.FetchCooldown = 100 * time.Millisecond",
		Why:  "restores a fetch cadence that caps ten short-running workers at 100 jobs per second regardless of storage speed",
	},
	{
		Guard: "TestEnrichSweepWorker_BackfillsUnenrichedSeverityFirst", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich.go",
		Old:  "finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo,",
		New:  "finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium, finding.SeverityLow,",
		Why:  "drops informational findings from backfill after ingest-time capacity defers them",
	},

	{
		Guard: "TestNodeBudgetFitsTheDeployedMemoryLimit", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/node_budget_test.go",
		Old:  "\treferenceLimitMiB      = 20480\n",
		New:  "\treferenceLimitMiB      = 16384\n",
		Why: "a 16Gi reference worker limit leaves no headroom: GOMEMLIMIT 8192MiB (which Go fills) " +
			"plus graphstore.NodeBudget nodes at the per-node rule of thumb comes to more than the limit, so " +
			"the budget sits outside the memory it claims to fit inside. Nothing else checks this sum, " +
			"because the two numbers live in different files",
		MutatesTest: true,
	},
	{
		Guard: "TestDerive_ReferenceConfiguration", Pkg: "./internal/memlimit",
		File: "internal/memlimit/memlimit_test.go",
		Old:  "\treferenceGoMemLimitMiB = 8192\n",
		New:  "\treferenceGoMemLimitMiB = 20000\n",
		Why: "loosens the reference worker.goMemLimit past the derived budget (cgroup 20480MiB − reserve " +
			"1024MiB = 19456MiB derived; 20000MiB exceeds it), which memlimit.Derive is supposed to catch by " +
			"applying whichever of the two is TIGHTER — a goMemLimit raised past the derived ceiling without " +
			"re-deriving is exactly how the original defect (GOMEMLIMIT and the cgroup limit drifting " +
			"apart with nothing comparing them) recurs, and this is the test that pins a reference configuration " +
			"in Go, next to the assertion, so it cannot silently drift the way a hardcoded copy of the " +
			"deployed values once did",
		MutatesTest: true,
	},
	{
		Guard: "TestClassifyRelEndpointsTrustsOnlyVerifiedExpiry", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/copy_load_relcsv.go",
		Old:  "\tif (!srcLoaded && verifiedExpired[src]) || (!dstLoaded && verifiedExpired[dst]) {\n\t\treturn relRowEndpointExpired\n\t}\n",
		New:  "\tif (!srcLoaded && spec.from == NodeK8sWorkload) || (!dstLoaded && spec.to == NodeK8sWorkload) {\n\t\treturn relRowEndpointExpired\n\t}\n",
		Why: "reverts relRowEndpointExpired to trusting the endpoint's declared K8sWorkload label " +
			"instead of the caller's ClickHouse-verified map \u2014 the exact gap the fix closed. A wrong or " +
			"stale producer type, or a future load-set regression that drops a live ephemeral asset for an " +
			"unrelated reason, would force \"expired\" (the never-alerted-on outcome) with nothing ever verifying " +
			"it against the asset table",
	},

	// ── sync/sweep health ──────────────────────
	{
		Guard: "TestBestEffort_ServiceDisabledIsNotPartial", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/gcp.go",
		Old:  "\tif serviceDisabledErr(ctx, err) {",
		New:  "\tif false && serviceDisabledErr(ctx, err) {",
		Why: "reverts bestEffort to folding a permanent SERVICE_DISABLED 403 (a project that has never enabled " +
			"the API being called) into the same Partial flag as a genuine transient failure — which keeps such " +
			"connectors permanently partial and disables deletion reconciliation for their scopes",
	},

	// ── fidelity refusal episodes ──────────────
	{
		Guard: "TestFidelityState_RecordRefusal_TracksDeclineStreak", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/fidelity.go",
		Old:  "\tcase declines(s, *f.refused):\n\t\tf.declineStreak++\n\tcase withinTolerance(s.TotalEdges, f.refused.TotalEdges) && withinTolerance(s.Assets, f.refused.Assets):",
		New:  "\tcase declines(s, *f.refused):\n\t\tf.declineStreak++\n\tcase false:",
		Why: "removes the no-op branch for a retry that reproduces the last refused shape, so it falls through to " +
			"the default (reset to 1) exactly like the original bug \u2014 River retries graph_rebuild within seconds " +
			"of every real refusal, so the streak would be reset right before the next real sweep's check reads " +
			"it, and a genuine multi-day monotonic decline could never accumulate declineStreak past 1",
	},
	{
		Guard: "TestFidelityState_RecordRefusal_RetryDoesNotResetTheAgeClock", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/fidelity.go",
		Old:  "\tif newEpisode {\n\t\tf.lastRefusalUnix = nowUnix\n\t}",
		New:  "\tf.lastRefusalUnix = nowUnix",
		Why: "unconditionally overwrites lastRefusalUnix on every call, including a retry seconds after the " +
			"original refusal \u2014 a persistently-retrying failure then never accumulates minRepeatAge of age, so " +
			"neither accept-on-repeat rule can mature, defeating the exact wedge case 4 was meant to fix",
	},
	{
		Guard: "TestFidelityState_RecordRefusal_NewEpisodeResetsTheAgeClock", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/fidelity.go",
		Old:  "\t\tf.declineStreak = 1\n\t\tnewEpisode = true",
		New:  "\t\tf.declineStreak = 1",
		Why: "follow-up to the fix above: drops the default case's newEpisode=true, " +
			"reverting to the old bug where only the very-first-ever refusal (f.refused == nil) reset the age " +
			"clock. A genuinely new, unrelated shape then inherits lastRefusalUnix from whatever earlier, " +
			"unrelated episode was on record \u2014 if that episode was already older than minRepeatAge, the new " +
			"failure's first retry could pass the age gate immediately and publish through accept-on-repeat " +
			"within seconds, the exact bypass minRepeatAge exists to prevent",
	},
	{
		Guard: "TestNextConfirmAnchor_StaysStickyUntilItMatures", Pkg: "./internal/app/forget",
		File: "internal/app/forget/domain.go",
		Old:  "\tcase in.Now.Sub(in.PrevCompleteAt) >= ConfirmWindow:\n\t\t// The anchor just matured",
		New:  "\tcase true:\n\t\t// The anchor just matured",
		Why: "makes the anchor roll forward on EVERY sweep instead of only once it has aged ConfirmWindow \u2014 the " +
			"original bug, where PrevCompleteAt was re-derived from the previous sweep's own completion time every " +
			"cycle, which under a sync cadence of tens of minutes is never more than one interval old, so " +
			"RefusalUnconfirmed could never clear",
	},
	{
		// Reproduces the OBSERVABLE effect (each row's contribution counted
		// twice) rather than the original single-map code path, which no longer
		// exists after splitting perRegion/allRegions into separate maps — that
		// split makes the original key-collision mechanism structurally
		// impossible, so this guards the outcome the split exists to prevent.
		Guard: "TestIndexCounts_EmptyRegionDoesNotDoubleCount", Pkg: "./internal/app/forget",
		File: "internal/app/forget/service.go",
		Old:  "\t\tall.Stored += c.Stored\n\t\tall.Absent += c.Absent\n\t\tall.Confirmed += c.Confirmed\n",
		New:  "\t\tall.Stored += c.Stored + c.Stored\n\t\tall.Absent += c.Absent + c.Absent\n\t\tall.Confirmed += c.Confirmed + c.Confirmed\n",
		Why: "doubles every row's contribution to the cross-region total — the exact effect the region-key " +
			"collision produced when a region-less StoredCount row (Region == \"\", the GCP aggregatedList shape) " +
			"shared its per-region key with the totals accumulator, overwriting it and then adding to the " +
			"overwritten value",
	},

	// ── cost collection must decrypt connector config ─────
	{
		Guard: "TestCostCollectWorker_DecryptsConfigBeforeUse", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\tfull, err := w.deps.Connectors.Get(ctx, connectorID)",
		New:  "\tfull, err := connector.Connector{}, error(nil)",
		Why: "reverts the loop to never decrypting the connector's config: connectorSvc.List returns connectors " +
			"with Config == nil by design, so every field this loop reads off it (region, account_id) is " +
			"always empty, baseConfig's \"region is required\" check fails for every AWS connector, and cost " +
			"collection never succeeds on any connector",
	},
	{
		Guard: "TestCollect_StatusIsWrittenAfterTheAttemptTimedOut", Pkg: "./internal/app/costdata",
		File: "internal/app/costdata/service.go",
		Old:  "\treturn context.WithTimeout(context.WithoutCancel(ctx), statusWriteTimeout)",
		New:  "\treturn context.WithTimeout(ctx, statusWriteTimeout)",
		Why: "the status write inherits the attempt's deadline, so a Cost Explorer call that timed out is never " +
			"recorded and the Cost page keeps the previous outcome (an old \"ok\") for a connector that is failing",
	},
	{
		Guard: "TestCostCollectWorker_SpentBudgetRecordsTheRestAsNotAttempted", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\t\tif hasDeadline && time.Until(deadline) < costCollectPerConnector {",
		New:  "\t\tif hasDeadline && time.Until(deadline) < 0 {",
		Why: "connectors past the run's budget start on a dying context, so their config read fails and each is " +
			"recorded as config_error (\"connector config unusable\") instead of not attempted",
	},
	{
		Guard: "TestCostCollectWorker_SkipsRecentlyBilledAttempts", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\tif costdata.Billed(st.Outcome) && !st.AttemptAt.IsZero()",
		New:  "\tif st.Outcome == \"\" && costdata.Billed(st.Outcome) && !st.AttemptAt.IsZero()",
		Why: "only stored snapshots count as fresh again, so an empty answer, a failed page or a failed write is " +
			"pulled and billed again on every run and every leader election",
	},
	{
		Guard: "TestCostCollectWorker_CancelledRunLeavesTheRestUntouched", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\t\tif err := ctx.Err(); err != nil {\n",
		New:  "\t\tif err := ctx.Err(); err != nil && false {\n",
		Why: "a deploy's cancel does not stop the run, so every remaining connector is started on the dead " +
			"context, its config read fails, and each is reported as a config error until the next run",
	},
	{
		Guard: "TestCostCollectWorker_ContextErrorIsNeverAConfigError", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\tif errors.Is(ctx.Err(), context.Canceled) {\n\t\tlog.FromContext(ctx).Warn().Err(cause)",
		New:  "\tif errors.Is(ctx.Err(), context.Canceled) && false {\n\t\tlog.FromContext(ctx).Warn().Err(cause)",
		Why:  "a config read cut off by cancellation is recorded as config_error (\"connector config unusable\")",
	},
	{
		Guard: "TestCollect_CancelledStoresNothing", Pkg: "./internal/app/costdata",
		File: "internal/app/costdata/service.go",
		Old:  "\t\tif errors.Is(ctx.Err(), context.Canceled) {\n",
		New:  "\t\tif false {\n",
		Why: "a Cost Explorer call cancelled by shutdown is stored as api_error, which counts as billed, so the " +
			"connector is skipped as recently collected for 5 hours",
	},
	{
		Guard: "TestCostCollectWorker_LeastRecentlyAttemptedFirst", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\tleastRecentlyAttemptedFirst(due, statuses)\n",
		New:  "",
		Why: "the run follows the connector list's fixed (type, name) order, so when the budget runs out the same " +
			"tail of connectors is never collected",
	},
	{
		Guard: "TestCostCollectWorker_OKWithUnrecordedStatusStillCountsRows", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "\t\tw.metrics.ObserveCostCollectSuccess(connectorID, float64(time.Now().Unix()), st.Fetched)\n",
		New:  "\t\tif err == nil {\n\t\t\tw.metrics.ObserveCostCollectSuccess(connectorID, float64(time.Now().Unix()), st.Fetched)\n\t\t}\n",
		Why: "stored snapshots whose status write failed are not counted as rows written, so the stores-nothing " +
			"alert fires on a collection that stored data",
	},
	{
		Guard: "TestPoolSizesFitPostgresConnectionLimit", Pkg: "./internal/db",
		File: "internal/db/pool.go",
		Old:  "\tMaxConnsServe   = 10\n\tMaxConnsScanner = 10",
		New:  "\tMaxConnsServe   = 30\n\tMaxConnsScanner = 30",
		Why: "reverts serve and scanner to the original shared MaxConns=30 every caller of NewPool used before " +
			"a later fix: worker+serve+scanner sum to 90 theoretical connections at serve.replicas=1 against " +
			"Postgres max_connections=100, and serve.replicas=2 (otherwise safe) pushes the worst case to 120, " +
			"over the cap",
	},

	// ── ClickHouse best-practices audit ─────────────────────────
	{
		Guard: "TestResolveID_UsesEqualityLookupNotSubstringScan", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service.go",
		Old:  "\tmatches, err := s.repo.FindByExactName(ctx, identifier, resolveCandidates)",
		New:  "\tmatches, err := s.repo.List(ctx, Filter{Search: identifier, Limit: resolveCandidates})",
		Why: "reverts ResolveID to the ILIKE substring-scan fallback over six unindexed columns — a full scan " +
			"per call on a hot path (respond's blast-radius resolution), for a lookup that only ever accepts an exact " +
			"match and gains nothing from the wildcard scan",
	},
	{
		Guard: "TestBindsDanglingBudgetReflectsKnownStaleRBAC", Pkg: "./internal/graphschema",
		File: "internal/graphschema/graphschema.go",
		Old:  "\t\tDanglingBudget: 0.25,",
		New:  "\t\tDanglingBudget: 0.05,",
		Why: "resets binds' dangling budget back to the 0.05 default, silently re-treating a real, " +
			"persistent stale-RBAC population (RoleBindings/ClusterRoleBindings still listing " +
			"deleted ServiceAccounts as subjects) as a graph " +
			"regression it is not — the exact false-alarm shape DanglingBudget exists to prevent",
	},

	// ── Cross-verification sweep: worker sync + CH query + graph consistency ──
	{
		Guard: "TestEngineGraphCtx_NotFoundFallsBackToClickHouse", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast.go",
		Old: "\t\tsig, err := g.graph.TryNodeSignals(ctx, resourceID)\n" +
			"\t\tif err == nil && sig.InternetHops != graphstore.ReachUnknown {\n" +
			"\t\t\treturn sig.Exposed, nil",
		New: "\t\tsig, err := g.graph.TryNodeSignals(ctx, resourceID)\n" +
			"\t\tif err == nil {\n" +
			"\t\t\treturn sig.Exposed, nil",
		Why: "restores IsExposedEdge trusting err==nil alone from TryNodeSignals — but nodeSignalByID only " +
			"queries Asset/IamRole, so a pruned or not-yet-loaded resource returns a nil error with the Go " +
			"zero-value NodeSignals (Exposed=false), and that false negative is then cached in nodeSignalsCache " +
			"for the sweep's lifetime, fingerprinting a genuinely exposed resource as clean",
	},
	{
		Guard: "TestEngineGraphCtx_NotFoundFallsBackToClickHouse", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast.go",
		Old: "\t\tsig, err := g.graph.TryNodeSignals(ctx, resourceID)\n" +
			"\t\tif err == nil && sig.InternetHops != graphstore.ReachUnknown {\n" +
			"\t\t\treturn enrichcache.PrivescBucketFor(sig.PrivescCount), nil",
		New: "\t\tsig, err := g.graph.TryNodeSignals(ctx, resourceID)\n" +
			"\t\tif err == nil {\n" +
			"\t\t\treturn enrichcache.PrivescBucketFor(sig.PrivescCount), nil",
		Why: "restores PrivescBucket trusting err==nil alone — the same not-found-zero bug as IsExposedEdge, " +
			"but for privilege-escalation finding counts: a pruned/not-yet-loaded resource with real " +
			"ciem_privesc findings reports bucket \"0\" instead of falling back to ClickHouse",
	},
	{
		Guard: "TestPeerWitnessesPreserveScoringAtTheBound", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/peers.go",
		Old:  "&& n < 2 {",
		New:  "&& n < 1 {",
		Why:  "without the second finding for a technique, excluding the subject can hide its independently observed peer",
	},
	{
		Guard: "TestChunkIDs_SplitsIntoIDChunkSizeBatches", Pkg: "./internal/app/explore",
		File: "internal/app/explore/repo.go",
		Old:  "\tfor start := 0; start < len(ids); start += idChunkSize {\n\t\tend := start + idChunkSize",
		New:  "\tfor start := 0; start < len(ids); start += len(ids) {\n\t\tend := start + len(ids)",
		Why: "collapses chunkIDs to a single unbounded batch regardless of idChunkSize — the same " +
			"max_query_size failure class as VerifyExpiredEphemeral (internal/app/asset/optimize.go), but " +
			"live and user-facing here (Explore UI, MCP run_cypher, NL→Cypher fallback) since explore's ids " +
			"are commonly ARN-length rather than a batch job silently stalling",
	},
	{
		Guard: "TestPackageDeployExposure_CapsWorkloadFanout", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain.go",
		Old: `	repoOut, truncated, err := s.lineage().LineageTargets(ctx, repoIDs, "deploys_to", maxSupplyChainWorkloads)
	if err != nil {
		return deployExposure{}, err
	}
	workloadIDs := dstIDsOfType(repoOut, "deploys_to")
	if len(workloadIDs) == 0 {
		return deployExposure{lineage: true}, nil // shipped but no deployed workload found
	}
	truncated = truncated || len(workloadIDs) > maxSupplyChainWorkloads
	if truncated {
		workloadIDs = workloadIDs[:min(len(workloadIDs), maxSupplyChainWorkloads)]
	}
`,
		New: `	repoOut, truncated, err := s.lineage().LineageTargets(ctx, repoIDs, "deploys_to", maxSupplyChainWorkloads+50)
	if err != nil {
		return deployExposure{}, err
	}
	workloadIDs := dstIDsOfType(repoOut, "deploys_to")
	if len(workloadIDs) == 0 {
		return deployExposure{lineage: true}, nil // shipped but no deployed workload found
	}
	truncated = truncated || len(workloadIDs) > maxSupplyChainWorkloads
`,
		Why: "removes the workloadIDs cap reposDeployExposure's second hop needs — " +
			"maxSupplyChainRepos only bounds the FIRST hop's input, so one repo's deploys_to fanning out " +
			"to many CI/CD environments/regions can still put several thousand ids into an unbounded CHIn, " +
			"the same shape of bug that exceeded max_query_size in VerifyExpiredEphemeral",
	},
	{
		Guard: "TestFilteredAssetReadersAvoidFINAL", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old: "\texternalAssetIDs = `SELECT id FROM assets\n" +
			"\t\tGROUP BY id\n" +
			"\t\tHAVING argMax(public_ip, synced_at) != '' OR argMax(domain, synced_at) != ''\n" +
			"\t\tORDER BY max(last_seen) DESC LIMIT ?`",
		New: "\texternalAssetIDs = `SELECT id FROM assets FINAL\n" +
			"\t\tWHERE public_ip != '' OR domain != ''\n" +
			"\t\tORDER BY last_seen DESC LIMIT ?`",
		Why: "restores externalAssetIDs to `assets FINAL WHERE public_ip != '' OR domain != ''` — public_ip/" +
			"domain have no skip index, so FINAL forces a full unindexed dedup-merge scan of the whole assets " +
			"table on every correlate sweep, the full-scan class already documented on assetSelect",
	},
	{
		Guard: "TestLoadDigest_SignalChangeMovesOnlySignalsHalf", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/loaddigest.go",
		Old: "\t\tepss := float64(0)\n" +
			"\t\tif s.CveID != \"\" {\n" +
			"\t\t\tepss = s.EPSSScore\n" +
			"\t\t}\n" +
			"\t\t_, _ = fmt.Fprintf(h, \"|%g\", epss)",
		New: "\t\t_, _ = fmt.Fprintf(h, \"|%g\", s.EPSSScore)",
		Why: "restores signalsDigest hashing the raw EPSSScore unconditionally, dropping the CveID-empty " +
			"zeroing rule appendNodeValues (node_rows.go) applies when actually loading the row — a stale " +
			"EPSSScore left behind an emptied CveID would then move the digest for a value that is never " +
			"actually loaded, the digest-vs-loader asymmetry the load-digest gate exists to forbid",
	},

	// ── Deletion-authority per-scope vs connector-wide gating ──
	{
		Guard: "TestCheckDelivered_MismatchAndPassthrough", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_lifecycle.go",
		Old:  "\t\tif delivered[key] < se.Count {\n\t\t\treturn false\n\t\t}",
		New:  "\t\t_ = delivered[key]",
		Why: "disables the claim/payload divergence check that replaced the connector-wide partial gate — a " +
			"collector goroutine can call MarkComplete and then panic before its assets are appended to " +
			"res.Assets (aws.go's complete()/append are two separate, non-atomic steps under two different " +
			"mutexes), and without this check a proven-complete scope with an empty or short payload would " +
			"read as 'everything in this scope was deleted' instead of being dropped from " +
			"the sweep's evaluation",
	},

	// ── External (non-graph_) metric names ──
	{
		Guard: "TestAlertRulesReferenceOnlyKnownExternalMetrics", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old:  "max by (namespace) (container_spec_memory_limit_bytes{namespace=\"__NAMESPACE__\", container=\"worker\"} > 0)",
		New:  "max by (namespace) (container_spec_memory_limit_byte{namespace=\"__NAMESPACE__\", container=\"worker\"} > 0)",
		Why: "drops the trailing 's' from a cAdvisor metric name in GraphWorkerMemoryPeakNearLimit's denominator. " +
			"Every pre-existing check here is blind to it: metricRef only matches `graph_[a-z0-9_]+`, so a typo in " +
			"a kube-state-metrics/cAdvisor/process-collector name passes rule validation, loads into Prometheus, " +
			"and evaluates forever against a series that does not exist — the division silently yields no " +
			"samples, so the alert never fires and its silence is indistinguishable from healthy memory. " +
			"This is the alerting twin of the dark-metric class that left the observability gauges dead code",
	},

	// ── Junk-rate GuardDuty false positive ──
	{
		Guard: "TestCheckJunkRateAlertExcludesGuardDuty", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old: "          max by (namespace, check_id, source) (max_over_time(graph_check_junk_rate{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) > 0.9\n" +
			"          and on (namespace, check_id, source)\n" +
			"          max by (namespace, check_id, source) (min_over_time(graph_check_quality_measurable{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) == 1\n",
		New: "          max by (namespace, check_id, source) (max_over_time(graph_check_junk_rate{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) > 0.9\n" +
			"          and on (namespace, check_id, source)\n" +
			"          max by (namespace, check_id, source) (min_over_time(graph_check_quality_measurable{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) == 1\n",
		Why: "drops the aws_guardduty exclusion from the measurable-selector half of GraphCheckJunkRateHigh " +
			"— aws_guardduty findings have no coded 'fixed' path anywhere in this codebase, so their junk " +
			"rate sits near 1.0 forever regardless of real detection quality, the same permanently-firing " +
			"shape nuclei's exclusion (TestMustFixCoverageAlertExcludesNuclei) already guards against on " +
			"GraphMustFixClassAllBlank",
	},

	// ── Six more no-fixed-path sources ──
	{
		Guard: "TestCheckJunkRateAlertExcludesEveryNoFixedPathSource", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old: "          max by (namespace, check_id, source) (max_over_time(graph_check_junk_rate{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) > 0.9\n" +
			"          and on (namespace, check_id, source)\n" +
			"          max by (namespace, check_id, source) (min_over_time(graph_check_quality_measurable{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) == 1\n",
		New: "          max by (namespace, check_id, source) (max_over_time(graph_check_junk_rate{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\"}[10m])) > 0.9\n" +
			"          and on (namespace, check_id, source)\n" +
			"          max by (namespace, check_id, source) (min_over_time(graph_check_quality_measurable{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\"}[10m])) == 1\n",
		Why: "drops the exclusions for gcp_scc/iac/nuclei/ci_access " +
			"from GraphCheckJunkRateHigh — each shares aws_guardduty's exact structural gap " +
			"(no coded 'fixed' resolution path anywhere in this codebase), so each is guaranteed to hit this " +
			"alert's threshold once it accumulates enough resolution volume; excluded preventatively before " +
			"that happens, not retroactively after",
	},

	// ── Alert severity fan-out ──
	{
		Guard: "TestNoRuleIsCriticalWithoutJustification", Pkg: "./internal/obs",
		File: "deploy/helm-chart/graph/alerts/rules.yaml",
		Old: "      - alert: GraphCheckJunkRateHigh\n" +
			"        expr: |-\n" +
			"          max by (namespace, check_id, source) (max_over_time(graph_check_junk_rate{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) > 0.9\n" +
			"          and on (namespace, check_id, source)\n" +
			"          max by (namespace, check_id, source) (min_over_time(graph_check_quality_measurable{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) == 1\n" +
			"        for: 24h\n" +
			"        labels:\n" +
			"          severity: warning\n",
		New: "      - alert: GraphCheckJunkRateHigh\n" +
			"        expr: |-\n" +
			"          max by (namespace, check_id, source) (max_over_time(graph_check_junk_rate{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) > 0.9\n" +
			"          and on (namespace, check_id, source)\n" +
			"          max by (namespace, check_id, source) (min_over_time(graph_check_quality_measurable{namespace=\"__NAMESPACE__\", component=\"worker\", source!=\"aws_guardduty\", source!=\"gcp_scc\", source!=\"azure_defender\", source!=\"image_content\", source!=\"iac\", source!=\"nuclei\", source!=\"ci_access\"}[10m])) == 1\n" +
			"        for: 24h\n" +
			"        labels:\n" +
			"          severity: critical\n",
		Why: "restores a rule to severity:critical with no allowlist entry — the exact " +
			"noise problem (internal pipeline-health alerts duplicating into a wider critical " +
			"channel) that moved every rule in this file to warning by default",
	},

	// ── Worker struct field wiring ──
	{
		Guard: "TestWorkerStructFieldsAreWiredAtConstruction",
		Pkg:   "./internal/jobs",
		File:  "internal/jobs/client.go",
		Old:   "\t\tforget: deps.Forget, suppressions: suppressionCarrier(deps.Suppress),\n",
		New:   "\t\tsuppressions: suppressionCarrier(deps.Suppress),\n",
		Why:   "Omitting SyncWorker.forget silently disables cleanup of stale assets.",
	},

	// ── Cross-package known-ness pairing ──
	{
		Guard: "TestKnownnessFieldsArePaired", Pkg: "./internal/guardknownness",
		File: "internal/app/govern/domain.go",
		Old:  "\tBlastRadiusKnown bool\n",
		New:  "",
		Why:  "deletes the companion field itself — the declaration half of the convention has nothing to check against",
	},
	{
		Guard: "TestKnownnessGatesCheckTheirCompanion", Pkg: "./internal/guardknownness",
		File: "internal/app/govern/service.go",
		Old:  "// confKey is the (action class, dominant resource type) pair that identifies a\n",
		New: "func smallCluster(it QueueItem) bool {\n\tif it.BlastRadius <= 5 {\n\t\treturn true\n\t}\n\treturn false\n}\n\n" +
			"// confKey is the (action class, dominant resource type) pair that identifies a\n",
		Why: "reintroduces the unmeasured-blast-radius bug shape: a new cap check on a cluster's BlastRadius with no " +
			"BlastRadiusKnown in sight — an unmeasured walk (0) passes it MORE easily than a real measurement, the " +
			"failure CLAUDE.md names, wherever the next such gate is written",
	},

	// ── egress controls ──────────────────────────────────────────────────

	{
		Guard: "TestNewInternalVia_NamedProxyOnly", Pkg: "./pkg/safenet",
		File: "pkg/safenet/http.go",
		Old:  "\t\tproxyFunc = http.ProxyURL(proxy)\n",
		New:  "\t\tproxyFunc = http.ProxyFromEnvironment\n",
		Why: "a client built for one named proxy reads HTTPS_PROXY/HTTP_PROXY instead, so the call goes through " +
			"whatever proxy the environment names, or none",
	},

	{
		Guard: "TestNoHTTPClientConstructedOutsideSafenet", Pkg: "./pkg/safenet",
		File: "internal/app/explore/graph_rpc_repo.go",
		Old:  "\t\tclient:  safenet.NewInternal(EngineRPCTimeout),",
		New:  "\t\tclient:  &http.Client{Timeout: EngineRPCTimeout},",
		Why: "a hand-built client bypasses the safenet factories, so the next copy of it pointed at a " +
			"connector-supplied URL dials private addresses with no SSRF guard",
	},

	// ── distro advisory matching (recorded OSV / updateinfo fixtures) ────
	{
		Guard: "TestQuery_RedHat_KeepsOnlyTheHostsRelease", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/distro.go",
		Old:  "		streams := \"Red Hat:enterprise_linux:\" + release + \"::\"\n",
		New:  "		streams := \"Red Hat:enterprise_linux:\"\n",
		Why: "a RHEL host is held against every stream the bare-family query returns, so a RHEL 10 fix " +
			"reads as a RHEL 9 vulnerability and a patched host keeps findings",
	},
	{
		Guard: "TestQuery_SUSE_MatchesServicePack", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/distro.go",
		Old:  "	return strings.HasSuffix(product, \" \"+token) || strings.Contains(product, \" \"+token+\"-\")\n",
		New:  "	return product != \"\" && token != \"\"\n",
		Why:  "every SUSE product matches every service pack, so a 15 SP4 host inherits 15 SP5 advisories",
	},
	{
		Guard: "TestFetch_MirrorListRepomdUpdateinfo", Pkg: "./internal/intel/updateinfo",
		File: "internal/intel/updateinfo/fetch.go",
		Old:  "			req.Header.Set(\"If-None-Match\", prev.etag)\n",
		New:  "			_ = prev.etag\n",
		Why:  "repomd is re-downloaded unconditionally: the daily refresh stops being a conditional GET",
	},
	{
		Guard: "TestFetch_AnyRepoFailingFailsTheRelease", Pkg: "./internal/intel/updateinfo",
		File: "internal/intel/updateinfo/fetch.go",
		Old:  "		if err != nil {\n			return nil, fmt.Errorf(\"Fetch %s: %w\", src.Ecosystem, err)\n		}\n",
		New:  "		if err != nil {\n			continue\n		}\n",
		Why: "an unread repository (Oracle AppStream) drops out silently, and the refresh reconciles " +
			"against the partial advisory set as if its advisories had been fixed",
	},

	// ── source-package matching (recorded dpkg / apk fixtures) ────────────
	{
		Guard: "TestDpkgPackages_CarrySourcePackage", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "		case \"Source\":\n			src = value\n",
		New:  "		case \"Source\":\n			_ = value\n",
		Why: "dpkg's Source field is ignored, so libc6 is asked of OSV as libc6 rather than glibc and " +
			"matches nothing: Debian advisories are keyed by source package",
	},
	{
		Guard: "TestDpkgPackages_UbuntuSource", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "	if !ok {\n		return field, \"\"\n	}\n",
		New:  "	if !ok {\n		return name, \"\"\n	}\n",
		Why:  "a Source field without a version is dropped, so Ubuntu's libssl3 is queried as libssl3 (0 advisories) not openssl",
	},
	{
		Guard: "TestApkPackages_CarryOrigin", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "			origin = strings.TrimPrefix(line, \"o:\")\n",
		New:  "			_ = line\n",
		Why:  "apk's origin is ignored, so libcrypto3 is asked of OSV as itself (0 advisories) rather than openssl",
	},
	{
		Guard: "TestScanImage_QueriesBySourcePackage", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/imagevuln.go",
		Old:  "		name, version := distro.AdvisoryQuery(p.Ecosystem, p.Name, p.Version, p.SourceName, p.SourceVersion)\n",
		New:  "		name, version := distro.AdvisoryQuery(p.Ecosystem, p.Name, p.Version, \"\", \"\")\n",
		Why: "the image scanner asks OSV by binary name, so every Debian/Ubuntu/Alpine binary whose name " +
			"differs from its source package (libssl3, libc6, libcrypto3) reads as clean",
	},
	{
		Guard: "TestOSVWorker_DebianQueriesSourceNameAndVersion", Pkg: "./internal/jobs",
		File: "internal/jobs/osv.go",
		Old:  "				a.Metadata[pkginventory.MetaSourcePackage], a.Metadata[pkginventory.MetaSourceVersion])\n",
		New:  "				a.Metadata[pkginventory.MetaSourcePackage], \"\")\n",
		Why:  "a binNMU is asked at its binary version, which Debian's source-versioned records do not describe",
	},
	{
		Guard: "TestOSVWorker_ReconcileOfSourceKeyedPackagesWithoutSourceName", Pkg: "./internal/jobs",
		File: "internal/jobs/osv.go",
		Old:  "&& raisedByQuery(f, askedUnsourced[f.ResourceID]):",
		New:  ":",
		Why: "a source-keyed binary asked by its own name (a lower bound) has the image scanner's findings " +
			"resolved as fixed by the daily refresh",
	},
	{
		Guard: "TestDpkgPackages_DistrolessStatusD", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "	entries, err := fs.ReadDir(root, dpkgStatusDir)\n",
		New:  "	entries, err := fs.ReadDir(root, dpkgStatusPath)\n",
		Why:  "distroless status.d paragraphs are never read, so a distroless image has no OS packages at all",
	},
	{
		Guard: "TestRegistryImageSource_ReadsDistrolessStatusD", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "		if f, err = root.Open(usrOSReleasePath); err != nil {\n",
		New:  "		if f, err = root.Open(osReleasePath); err != nil {\n",
		Why: "usr/lib/os-release is not read, so an image whose etc/os-release is a symlink (Debian, Ubuntu, " +
			"distroless) is stamped unqualified \"Debian\" — Ubuntu packages matched against Debian advisories",
	},
	{
		Guard: "TestOSVWorker_OneFindingPerCVE", Pkg: "./internal/jobs",
		File: "internal/intel/osv/hits.go",
		Old:  "	if cves := v.identityCVEs(p); len(cves) > 0 && !IsMalicious(v.ID) {\n		return cves\n",
		New:  "	if cves := v.identityCVEs(p); len(cves) > 0 && !IsMalicious(v.ID) {\n		return cves[:1]\n",
		Why: "a distro advisory bundling several CVEs becomes one finding keyed on its first CVE, so KEV and " +
			"EPSS never see a known-exploited CVE listed second",
	},
	{
		Guard: "TestHits_OnePerCVEAcrossDistroAdvisories", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/hits.go",
		Old:  "		return na < nb\n",
		New:  "		return na > nb\n",
		Why:  "the bundle, not the per-CVE record, describes a merged hit — and which one wins depends on what else it bundles",
	},
	{
		Guard: "TestCVEGap_AdvisorySourceDisabled", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/osinventory.go",
		Old:  "	case !enabled[fam.Source]:\n",
		New:  "	case enabled == nil && !enabled[fam.Source]:\n",
		Why: "a VM whose advisory feed is switched off (INTEL_ALAS_DISABLED, OFFLINE_MODE) is stamped matchable, " +
			"and its empty finding list reads as clean",
	},
	{
		Guard: "TestScanImage_OSPackagesUnmatchableIsAFinding", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/pkginventory/rpm.go",
		Old:  "		if err == nil {\n			_ = f.Close()\n			return p\n",
		New:  "		if err == nil && p == \"\" {\n			_ = f.Close()\n			return p\n",
		Why:  "an rpm-based image whose database cannot be read reports no gap, and reads exactly like a patched one",
	},

	// ── rpm database reader wiring (recorded rpmdb fixtures) ──────────────
	{
		Guard: "TestEveryRPMDBPathIsRead", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/langpackages.go",
		Old:  "	if slices.Contains(rpmDBPaths, p) || isRPMWAL(p) {\n",
		New:  "	if slices.Contains(rpmDBPaths[:0], p) || isRPMWAL(p) {\n",
		Why: "an rpm database is never streamed out of an image layer, so an rpm-based image has no OS " +
			"packages and no gap — it reads like a scratch image",
	},
	{
		Guard: "TestRegistryImageSource_ReadsRPMDatabase", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "		w.keep(clean, nil)\n		return nil\n	}\n	data, err := io.ReadAll(io.LimitReader(r, size))\n",
		New:  "		w.keep(clean, nil)\n		return nil\n	}\n	data, err := io.ReadAll(io.LimitReader(r, 0))\n",
		Why: "the layer walker keeps an rpm database's presence but not its bytes, so every rpm-based " +
			"image is package_db_unread and none of its packages are matched",
	},
	{
		Guard: "TestInventoryPackages_ReadsRPMDatabases", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "[][]InstalledPackage{dpkg, apk, chisel, rpm, node, python}",
		New:  "[][]InstalledPackage{dpkg, apk, chisel, rpm[:0], node, python}",
		Why:  "the rpm packages are read and dropped, so a RHEL, Amazon Linux or SUSE root inventories no OS packages",
	},
	{
		Guard: "TestScanImage_AmazonLinuxRoutedToALAS", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/imagevuln.go",
		Old:  "		if !distro.MatchedByOSV(p.Ecosystem) {\n",
		New:  "		if false && !distro.MatchedByOSV(p.Ecosystem) {\n",
		Why: "Amazon Linux packages are asked of OSV, which reports them unqueried, and the OSV adapter " +
			"fails every Amazon Linux image scan",
	},
	{
		Guard: "TestImageVulnWorker_ResolvesCoverageOnceMatchable", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln_coverage.go",
		Old:  "	if res.OSCVEGap == \"\" {\n		ids = append(ids, imagevuln.OSCoverageFindingID(digest))\n",
		New:  "	if res.OSCVEGap == \"never\" {\n		ids = append(ids, imagevuln.OSCoverageFindingID(digest))\n",
		Why: "an image's coverage finding stays open after the scanner learns to read its rpm database: " +
			"every UBI, Rocky and Amazon Linux image keeps claiming it is unmatched",
	},
	{
		Guard: "TestImageVulnWorker_ResolvesLanguageCoverageIndependently", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln_coverage.go",
		Old:  "	if res.LanguageGap == \"\" && res.OSCVEGap != asset.CVEGapScanIncomplete {\n",
		New:  "	if true {\n",
		Why:  "an image's language-coverage finding is closed by a scan that still missed language packages",
	},
	{
		Guard: "TestImageVulnWorker_PartialWalkKeepsLanguageCoverageOpen", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln_coverage.go",
		Old:  "	if res.LanguageGap == \"\" && res.OSCVEGap != asset.CVEGapScanIncomplete {\n",
		New:  "	if res.LanguageGap == \"\" {\n",
		Why:  "a walk cut short at the stream cap closes the language finding for layers it never reached",
	},
	{
		Guard: "TestLanguagePackages_GoProbeBudgetStopsTheWalk", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/langpackages.go",
		Old:  "		gap = fmt.Sprintf(\"the %d MiB Go build-info probe budget",
		New:  "		_ = fmt.Sprintf(\"the %d MiB Go build-info probe budget",
		Why:  "a disk's Go binaries past the probe budget are only logged, and read as having no modules",
	},
	{
		Guard: "TestReadManifests_HardlinkToAReadTargetIsNoGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "	if _, read := w.read[normalizeTarPath(target)]; read {\n",
		New:  "	if _, read := w.read[normalizeTarPath(target)]; read && target == \"\" {\n",
		Why:  "every conda env hardlink into pkgs/ raises a false language gap",
	},
	{
		Guard: "TestReadManifests_HardlinkToAReadTargetIsNoGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "	if _, read := w.read[normalizeTarPath(target)]; read {\n",
		New:  "	if _, read := w.read[normalizeTarPath(target)]; read || target != \"\" {\n",
		Why:  "a hardlink into an unread pnpm store is taken as read, and its packages vanish silently",
	},
	{
		Guard: "TestReadManifests_HardlinkedManifestsAreGaps", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "	case languageKind(kind):\n",
		New:  "	case kind.IsLanguage():\n",
		Why:  "a hardlinked root package-lock.json marks the OS walk incomplete instead of a language gap",
	},
	{
		Guard: "TestReadManifests_RetentionCapsAreAGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "		w.skipOversized(clean, hdr.Size, languageKind(kind))\n",
		New:  "		w.skipOversized(clean, hdr.Size, false)\n",
		Why:  "an oversized root lockfile turns a fully matched OS inventory into scan_incomplete",
	},
	{
		Guard: "TestTranslationAddressesCannotReachMetadata", Pkg: "./pkg/safenet",
		File: "pkg/safenet/http.go",
		Old:  "		return []netip.Addr{v4([4]byte{b[2], b[3], b[4], b[5]})}\n",
		New:  "		return []netip.Addr{v4([4]byte{b[4], b[5], b[6], b[7]})}\n",
		Why:  "6to4 addresses are decoded at the wrong offset, so 2002:6464:64c8:: reaches Alibaba's metadata service",
	},
	{
		Guard: "TestTranslationAddressesCannotReachMetadata", Pkg: "./pkg/safenet",
		File: "pkg/safenet/http.go",
		Old:  "	for _, v4 := range embeddedIPv4(addr) {\n",
		New:  "	for _, v4 := range embeddedIPv4(addr)[:0] {\n",
		Why:  "64:ff9b::a9fe:a9fe — 169.254.169.254 through NAT64 — is dialable once an allow list covers it",
	},
	{
		Guard: "TestTranslationAddressesCannotReachMetadata", Pkg: "./pkg/safenet",
		File: "pkg/safenet/http.go",
		Old:  "		for _, t := range translationRanges {\n",
		New:  "		for _, t := range translationRanges[:0] {\n",
		Why:  "an allow list may cover NAT64/6to4/Teredo space and with it every IPv4 address it embeds",
	},
	{
		Guard: "TestReadManifests_RetentionCapsAreAGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "	w.resolved[clean] = struct{}{}\n	if len(w.files) >= maxRetainedFiles {\n",
		New:  "	if len(w.files) >= maxRetainedFiles {\n",
		Why:  "a file refused at the retention cap leaves its path open, and an older layer's copy is kept instead",
	},
	{
		Guard: "TestReadManifests_RetentionCapsAreAGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "		w.skipOversized(clean, size, true)\n		return nil\n",
		New:  "		w.skipOversized(clean, size, true)\n		return errStreamBudget\n",
		Why:  "one oversized node_modules package.json or dist-info METADATA stops the walk and loses the base layer",
	},
	{
		Guard: "TestParseLanguage_GoProbeBudgetIsEnforced", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "		w.markLanguageGap(fmt.Sprintf(\"the %d MiB Go build-info probe budget",
		New:  "		_ = (fmt.Sprintf(\"the %d MiB Go build-info probe budget",
		Why:  "Go binaries past the probe budget are skipped silently and read as having no modules",
	},
	{
		Guard: "TestReadManifests_HardlinkedManifestsAreGaps", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "			w.noteUnreadHardlink(clean, hdr.Linkname)\n",
		New:  "			_ = clean\n",
		Why:  "a hardlinked manifest is taken without being read, and its packages vanish silently",
	},
	{
		Guard: "TestScanImage_LanguageGapDoesNotFlipTheOSGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/imagevuln.go",
		Old:  "	if incomplete != \"\" {\n",
		New:  "	if incomplete+langGap != \"\" {\n",
		Why:  "a skipped Go binary turns a fully matched OS inventory into scan_incomplete",
	},
	{
		Guard: "TestImageScanMaxStream", Pkg: "./cmd/graph",
		File: "cmd/graph/worker_deps.go",
		Old:  "	return int64(n) << 30, nil\n",
		New:  "	return int64(n), nil\n",
		Why:  "IMAGE_SCAN_MAX_STREAM_GIB is read as bytes, so every image scan stops almost at once",
	},
	// ── alert noise (ADR 088/089 amendments) ────────────────────────────
	{
		Guard: "TestEnrichWorker_NSweeps_OneAlert", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_alert.go",
		Old:  "\t\tcase err == nil:\n\t\t\tprev = st\n",
		New:  "\t\tcase err == nil:\n\t\t\t_ = st\n",
		Why:  "the last-alert ledger is ignored, so every correlate sweep's re-enrich re-sends \"New critical finding\"",
	},
	{
		Guard: "TestEnrichWorker_ResolvedFindingSkipped", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich.go",
		Old:  "\tif f.Resolved() {\n",
		New:  "\tif false {\n",
		Why:  "a resolved finding is re-scored and alerted on as if it were still open",
	},
	{
		Guard: "TestInvalidateExposedFindings_SkipsResolved", Pkg: "./internal/jobs",
		File: "internal/jobs/correlate.go",
		Old:  "\t\t\tif !f.Resolved() {\n",
		New:  "\t\t\tif true {\n",
		Why:  "every correlate sweep re-enqueues the resolved findings on exposed assets",
	},
	{
		Guard: "TestEnrichWorker_GraphReadErrorIsNotAStateChange", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_fingerprint.go",
		Old:  "\treturn enrichcache.CarryForward(in, m, prev)\n",
		New:  "\treturn enrichcache.CarryForward(in, enrichcache.Measured{Exposed: true, Privesc: true, Reach: true}, prev)\n",
		Why:  "a failed graph read hashes its zero value, so the fingerprint flaps on every outage and recovery",
	},
	{
		Guard: "TestEnrichWorker_CorrelationGoingStaleReScoresACachedFinding", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_fingerprint.go",
		Old:  "\tin.CorrelationStale = w.correlationStale(ctx, f)\n",
		New:  "",
		Why:  "a finding scored while a correlation sweep was current keeps its fingerprint once none is, so its stored factors report the old blast count until the freshness backstop",
	},
	{
		Guard: "TestEnrichWorker_CorrelationGoingStaleReScoresACachedFinding", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_fingerprint.go",
		Old:  "\treturn err == nil && !current\n",
		New:  "\treturn !current || err != nil\n",
		Why:  "an unreadable sweep marker flips the fingerprint, so every marker read blip re-scores the findings it touched",
	},
	{
		Guard: "TestEnrichWorker_UnreadableMarkerKeepsTheLastCorrelationState", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_correlation_sweep.go",
		Old:  "\t\tif s.known.Load() {\n\t\t\treturn s.current.Load(), nil\n\t\t}\n",
		New:  "",
		Why:  "a transient marker read error during an outage flips every stale fingerprint back, and the next good read flips it forward, re-scoring the estate twice",
	},
	{
		Guard: "TestSupplyChain_TruncatedWalkNeverContained", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tcase repoTruncated:\n",
		New:  "\tcase repoTruncated && false:\n",
		Why:  "a lineage walk capped at 200 runners claims \"not internet-reachable\" and INV-3 caps the score",
	},
	{
		Guard: "TestSupplyChain_KEVAndMaliciousNeverContained", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tcase f.KnownExploited && (imageKnown || repoKnown):\n",
		New:  "\tcase false:\n",
		Why:  "a KEV package on internal workloads is stamped contained and grounded as Low",
	},
	{
		Guard: "TestAggregate_RootCauseCapsBelowPageOverAPageFloor", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/score.go",
		Old:  "\tif rootCause && sum >= ThresholdPage {\n",
		New:  "\tif false && rootCause && sum >= ThresholdPage {\n",
		Why:  "a fleet-canonical KEV package pages beside its fleets: 11 pages for 10 fleets",
	},
	{
		Guard: "TestIsControlled", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "a.Metadata[\"active_key_count\"] == \"0\"",
		New:  "atoiOr(a.Metadata[\"active_key_count\"], 0) == 0",
		Why:  "an iam_user whose access keys could not be listed reads as keyless and is demoted to controlled",
	},
	{
		Guard: "TestAlertCarrier", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain_rootcause.go",
		Old:  "\t\t\tif err != nil || running != len(listed) {\n",
		New:  "\t\t\tif err != nil || running < 0 {\n",
		Why:  "a capped root-cause image listing is read as complete, silencing CVEs on images it never named",
	},
	{
		Guard: "TestRoutingOf_PackageFindingRoutesToRunners", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/routing_package.go",
		Old:  "\towner, ok := commonOwner(exposedRunners)\n",
		New:  "\towner, ok := commonOwner(allRunners)\n",
		Why:  "a package alert routes to whoever runs it most, not to the owner of the exposed host that makes it urgent",
	},
	{
		Guard: "TestReconcile_AlwaysValid", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\t\t\treason = \"controlled verdict recorded without a control detail\"\n",
		New:  "",
		Why:  "a controlled verdict without a reason forms an ungrounded belief that fails its whole enrich batch on every retry",
	},
	{
		Guard: "TestReconcile_HighFloorNeverGroundsBelowHigh", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\tif in.HighFloor && (",
		New:  "\tif false && in.HighFloor && (",
		Why:  "a GuardDuty C&C detection on an internal host is grounded as a confirmed Low",
	},
	{
		Guard: "TestDispatch_OwnerWithNoChannelRoutesAsUnowned", Pkg: "./internal/app/notify",
		File: "internal/app/notify/service.go",
		Old:  "\tn.Unowned = true\n\treturn n\n}\n",
		New:  "\treturn n\n}\n",
		Why:  "an alert whose owner has no channel (\"repo:org/x\") reaches no channel at all",
	},
	{
		Guard: "TestResolve_RereadsBeforeWriting", Pkg: "./internal/app/finding",
		File: "internal/app/finding/service.go",
		Old:  "\t\t\tfresh = append(fresh, st)\n",
		New:  "\t\t\tfresh = append(fresh, caller)\n",
		Why:  "Resolve writes back the caller's stale row, reverting what a sync recorded since",
	},
	{
		Guard: "TestNewFindingNotification_RoutingContext", Pkg: "./internal/jobs",
		File: "internal/jobs/alerts.go",
		Old:  "\t\tenv = string(asset.EnvUnknown)\n",
		New:  "\t\tenv = string(asset.EnvUnknown)[:0]\n",
		Why:  "an alert whose environment read failed is rejected by every env-scoped channel",
	},
	{
		Guard: "TestEnrichWorker_UndeliveredAlertIsRetried", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_alert.go",
		Old:  "\tif err != nil || delivered == 0 {\n",
		New:  "\tif err != nil {\n",
		Why:  "a page no channel delivered (Slack down, no channel accepting it) is recorded as sent and never retried",
	},
	{
		Guard: "TestResolve_NotifiesTheResolveObserver", Pkg: "./internal/app/finding",
		File: "internal/app/finding/service.go",
		Old:  "\tif s.resolved != nil {\n",
		New:  "\tif false && s.resolved != nil {\n",
		Why:  "a resolve never ends the alert episode, so a finding that paged once never pages on regression",
	},
	{
		Guard: "TestFindingsResolved_EndsTheAlertEpisode", Pkg: "./internal/app/enrichcache",
		File: "internal/app/enrichcache/service.go",
		Old:  "\t\ts.repo.ClearAlertStates(ctx, findingIDs),\n",
		New:  "\t\tnil,\n",
		Why:  "a resolved finding keeps its alert high-water mark, so its regression is deduped against the old page",
	},
	{
		Guard: "TestAlertable_ReachIndependentClasses", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_alert.go",
		Old:  "\treturn score.Band == enrich.BandHigh && enrich.UrgentRegardlessOfReach(score.Factors)\n",
		New:  "\treturn false\n",
		Why:  "GuardDuty C&C/Backdoor, SCC threats, live secrets and DNS takeovers only floor to High, so a page-only bar silences them",
	},
	{
		Guard: "TestAlertCarrier", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain_rootcause.go",
		Old:  "\t\tif !ok || !BandAtLeast(rc.band, memberBand) {\n",
		New:  "\t\tif !ok {\n",
		Why:  "a member paging on points (or newly KEV) is silenced by a base that never raised that page",
	},
	{
		Guard: "TestFingerprintInput_RootCauseCounts", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_fingerprint.go",
		Old:  "\t\tRootCause:           rootCauseCounts(f),\n",
		New:  "\t\tRootCause:      \"\",\n",
		Why:  "a base that gains a KEV member keeps its fingerprint, so it is never re-scored to the page its silenced members rely on",
	},
	{
		Guard: "TestThreatFloor_GuardDutySeverityFallback", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_threat_floor.go",
		Old:  "\tif f.Source == \"aws_guardduty\" && !strings.HasPrefix(id, \"Policy:\") {\n",
		New:  "\tif false && f.Source == \"aws_guardduty\" && !strings.HasPrefix(id, \"Policy:\") {\n",
		Why:  "a critical GuardDuty AttackSequence/ReverseShell/Trojan finding no marker names lands in pipeline and never pages",
	},
	{
		Guard: "TestEnrichWorker_ResolvedDuringEnrich_NothingRecorded", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich.go",
		Old:  "err == nil && fresh.Resolved() {\n",
		New:  "err == nil && fresh.Resolved() && false {\n",
		Why:  "a finding resolved mid-enrich alerts as New and gets its cleared alert state written back",
	},
	{
		Guard: "TestEnrichWorker_NoChannelsConfigured_KeepsTheChangeGate", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_alert.go",
		Old:  "\t\tif err == nil && !w.anyChannels(ctx) {\n",
		New:  "\t\tif err == nil && !w.anyChannels(ctx) && false {\n",
		Why:  "an install with no channels re-enriches every alertable finding on every visit, the change-gate disabled",
	},
	{
		Guard: "TestAlertCarrier_FleetBandIsTheMinimumOverFleets", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain_vm.go",
		Old:  "!seen || bandRank(b) < bandRank(cov.minBand)",
		New:  "!seen || bandRank(b) > bandRank(cov.minBand)",
		Why:  "one paging fleet silences a member whose sibling fleet never paged",
	},
	{
		Guard: "TestThreatFloor_GuardDutySeverityFallback", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_threat_floor.go",
		Old:  "f.Source == \"aws_guardduty\" && !strings.HasPrefix(id, \"Policy:\")",
		New:  "f.Source == \"aws_guardduty\"",
		Why:  "a standing-configuration Policy: finding (root credentials used) floors to High and alerts like a compromise",
	},
	{
		Guard: "TestEnrichWorker_ChannelCheckError_StillRetries", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_alert.go",
		Old:  "\treturn err != nil || has\n",
		New:  "\treturn (err != nil && false) || has\n",
		Why:  "an unreadable channel list reads as no channels, so an undelivered page is given up on",
	},
	{
		Guard: "TestNoRecipientWarnIsRateLimited", Pkg: "./internal/app/notify",
		File: "internal/app/notify/service.go",
		Old:  "now.Sub(s.noRecipientLastWarn) < noRecipientWarnEvery {",
		New:  "now.Sub(s.noRecipientLastWarn) < 0 {",
		Why:  "every retry of an undelivered alert logs a warning",
	},

	// ── image scanner: partial walks, whiteouts, unscanned images, SSRF ───
	{
		Guard: "TestScanImage_IncompleteWalkIsAGapNotAClean", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/imagevuln.go",
		Old:  "		gap, detail = asset.CVEGapScanIncomplete, incomplete\n",
		New:  "		_ = incomplete\n",
		Why: "an image whose base layer was never read (stream cap, corrupt layer) is recorded as a clean, " +
			"complete scan, and its coverage finding is resolved",
	},
	{
		Guard: "TestReadManifests_CorruptLayerStopsTheWalkAndSaysSo", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "		return counted.n, fmt.Errorf(\"corrupt layer: %w\", err)\n",
		New:  "		return counted.n, nil\n",
		Why: "a corrupt layer is read as complete: its remainder — whiteouts included — is dropped and the " +
			"older layers are read past it",
	},
	{
		Guard: "TestReadManifests_DirectoryWhiteoutHidesItsTree", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "		if _, gone := w.resolved[dir]; gone {\n",
		New:  "		if _, gone := w.resolved[dir+\"/\"]; gone {\n",
		Why: "`rm -rf /app/node_modules` resurrects every package below it from the older layer: phantom " +
			"packages with phantom CVEs",
	},
	{
		Guard: "TestOSCVEGap_DegradedRoots", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/osinventory.go",
		Old:  "	return eco, asset.CVEGapPackageDBUnread,\n		fmt.Sprintf(\"os-release names %q",
		New:  "	return eco, \"\",\n		fmt.Sprintf(\"os-release names %q",
		Why: "an image that runs a known distribution but yields no OS packages (Ubuntu Chiseled, an empty " +
			"database) reads as having no OS — clean",
	},
	{
		Guard: "TestImageVulnWorker_FailedScanKeepsLastKnownPackagesLive", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln_coverage.go",
		Old:  "		n, err := w.restampPackageEdges(imageRestampLoadSet(ctx, start/imageEdgeBatch), observed)\n",
		New:  "		n, err := w.restampPackageEdges(imageRestampLoadSet(ctx, start/imageEdgeBatch), nil)\n",
		Why: "a running image that cannot be scanned lets its runs_package edges age out, and every CVE on " +
			"its packages is resolved resource_gone while it still runs",
	},
	// ── load-set marker: the gate in front of the load digest ─────────
	{
		Guard: "TestGate_OpenWriteIntentForcesTheRead", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_gate.go",
		Old:  "	if loaded == 0 || version != loaded || writesOpen {\n",
		New:  "	if loaded == 0 || version != loaded {\n",
		Why: "the version only moves after a write completes, so a worker that ignores open intents takes the " +
			"cheap path over a load that saw half a write, and never revisits it if the writer died",
	},
	{
		Guard: "TestGate_SafetyIntervalForcesTheRead", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_gate.go",
		Old:  "	return now.Sub(time.Unix(0, s.lastLoadAt.Load())) < LoadSetSafetyInterval\n",
		New:  "	return true\n",
		Why: "rows age out of the load set with no writer and no bump; without the unconditional read an " +
			"edge nobody re-stamps is served until the worker restarts",
	},
	{
		Guard: "TestPublishFindingRisk_OlderRunCannotBecomeActiveAfterANewerSkip", Pkg: "./internal/app/asset",
		File: "internal/app/loadset/service.go",
		Old:  "		if found && seq != 0 && row.Seq > seq {\n",
		New:  "		if false {\n",
		Why: "a skipped publication writes no generation, so an older overlapping sweep that publishes afterwards " +
			"becomes the highest generation and serves its older, possibly lower, risk",
	},
	{
		Guard: "TestPublishFindingRisk_NewerRunPublishesWhileOlderIsInFlight", Pkg: "./internal/app/asset",
		File: "internal/app/loadset/service.go",
		Old:  "		if found && !row.Open && digest != nil && bytes.Equal(row.Digest, digest) {\n",
		New:  "		if found && digest != nil && bytes.Equal(row.Digest, digest) {\n",
		Why: "a restamp claimed while another run of the key is in flight lets that run's rows land last: for " +
			"finding risk the older sweep's generation becomes active",
	},
	{
		Guard: "TestIngestUnderLoadSetKeyBumpsOnlyOnChangedContent", Pkg: "./internal/app/asset",
		File: "internal/app/asset/loadset_digest.go",
		Old:  "	d.fieldMap(e.Properties)\n",
		New:  "",
		Why: "a digest that skips a loaded column calls a real change a restamp: an edge whose properties " +
			"changed would never reach the graph until the safety interval",
	},
	{
		Guard: "TestLeftOutRestampNeverReadsLiveAssetsAsAbsent", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_lifecycle.go",
		Old:  "	if !stamped {\n",
		New:  "	if false {\n",
		Why: "a sync that left its unchanged rows unwritten re-stamped nothing, so the deletion decision " +
			"reads every live asset of the connector as absent from the sweep",
	},
	{
		Guard: "TestAssetSeenByALeftOutSweepIsNotConfirmedWhenItFirstGoesMissing", Pkg: "./internal/jobs",
		File: "internal/app/forget/service.go",
		Old:  "	confirmedBefore := sw.At.Add(-ConfirmWindow - StampLag - observationSkew)\n",
		New:  "	confirmedBefore := sw.At.Add(-ConfirmWindow)\n",
		Why: "last_seen trails the last sighting by up to the restamp write interval, so the first sweep that " +
			"misses an asset reads hours of absence into one observation and, in enforce mode, tombstones it",
	},
	{
		Guard: "TestRestampWindowCountsFromTheLastPhysicalWrite", Pkg: "./internal/app/loadset",
		File: "internal/app/loadset/service.go",
		Old:  "				if digest == nil || !w.begun.After(row.WrittenAt) {\n",
		New:  "				if !w.begun.After(row.WrittenAt) {\n",
		Why: "a restamp that wrote nothing would renew the write time, so a chain of left-out writes keeps " +
			"claiming rows whose stamps have aged out of the liveness windows, and nothing writes them again",
	},
	{
		Guard: "TestOpen_DefaultTransportBlocksPrivateRegistries", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/registry.go",
		Old:  "		transport = safenet.NewGuardedTransport(registryDialTimeout, nil)\n",
		New:  "		transport, _ = remote.DefaultTransport, safenet.NewGuardedTransport\n",
		Why:  "registry pulls of connector-supplied image refs dial private and metadata addresses (SSRF)",
	},
	{
		Guard: "TestRegistryKeychain_DockerConfigIsOptIn", Pkg: "./cmd/graph",
		File: "cmd/graph/worker_deps.go",
		Old:  "	if strings.EqualFold(strings.TrimSpace(getenv(\"IMAGE_REGISTRY_DOCKER_KEYCHAIN\")), \"true\") {\n",
		New:  "	if getenv != nil {\n",
		Why:  "the pod's ambient docker credentials are presented to whatever registry an image ref names",
	},
	{
		Guard: "TestNewGuardedTransport_AllowListAndRedirects", Pkg: "./pkg/safenet",
		File: "pkg/safenet/http.go",
		Old:  "		if p.Contains(addr) {\n",
		New:  "		if p.IsValid() {\n",
		Why:  "any allow-list entry opens every private address, the metadata endpoint included",
	},
	{
		Guard: "TestSSRFDialer_MetadataAddressesIgnoreTheAllowList", Pkg: "./pkg/safenet",
		File: "pkg/safenet/http.go",
		Old:  "\t\tif _, metadata := metadataAddrs[addr.Unmap()]; metadata {\n",
		New:  "\t\tif _, metadata := metadataAddrs[addr.Unmap()]; metadata && d.allow == nil {\n",
		Why:  "allowing fd00::/8 or 100.64.0.0/10 for a registry opens AWS IPv6 IMDS or Alibaba's metadata service",
	},
	{
		Guard: "TestSSRFDialer_MetadataAddressesIgnoreTheAllowList", Pkg: "./pkg/safenet",
		File: "pkg/safenet/http.go",
		Old:  "\tnetip.MustParseAddr(\"168.63.129.16\"):   {}, // Azure WireServer (public address space)\n",
		New:  "",
		Why: "the Azure WireServer address, which sits in public address space and hands out VM extension secrets, " +
			"is dialable because no private-range rule catches it",
	},

	{
		Guard: "TestScanImage_ChainguardStaticUsrmergedApkDatabase", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/pkginventory/langpackages.go",
		Old:  "	case apkInstalledPath, usrApkInstalledPath:\n",
		New:  "	case apkInstalledPath:\n",
		Why: "a usrmerged Wolfi/Chainguard image's apk database (usr/lib/apk/db/installed) is never streamed, " +
			"so it reads zero packages and a permanent package_db_unread",
	},
	{
		Guard: "TestReadManifests_RetentionCapsAreAGap", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "		w.skipOversized(clean, hdr.Size, languageKind(kind))\n		return nil\n",
		New:  "		w.skipOversized(clean, hdr.Size, languageKind(kind))\n		return errStreamBudget\n",
		Why:  "one oversized lockfile stops the walk and loses the base layer with its OS package database",
	},
	{
		Guard: "TestImageVulnWorker_IncompleteScanKeepsLastKnownPackagesLive", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln.go",
		Old:  "	unscanned := append(partial, plan.backedOff...)\n",
		New:  "	unscanned := append(partial[:0], plan.backedOff...)\n",
		Why: "after a partial walk the base layer's packages exist only as an earlier scan's edges, which age " +
			"out and resolve its CVEs resource_gone",
	},
	{
		Guard: "TestImageVulnWorker_AllBackedOffStillKeepsPackagesLive", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln.go",
		Old:  "		w.coverUnscanned(ctx, nil, plan.backedOff)\n",
		New:  "		w.coverUnscanned(ctx, nil, nil)\n",
		Why:  "a sweep with every digest backing off keeps no running image's packages live",
	},
	{
		Guard: "TestImageVulnWorker_DeadlineUnreachedTargetsKeepPackagesLive", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln.go",
		Old:  "plan.overCap...), targets[dispatched:]...)\n",
		New:  "plan.overCap...), targets[len(targets):]...)\n",
		Why:  "images the sweep's deadline stopped it reaching let their package edges age out",
	},
	{
		Guard: "TestImageVulnWorker_NoManifestsHasItsOwnWording", Pkg: "./internal/jobs",
		File: "internal/jobs/imagevuln.go",
		Old:  "				noManifests: errors.Is(err, imagevuln.ErrNoManifests),\n",
		New:  "				noManifests: false && errors.Is(err, imagevuln.ErrNoManifests),\n",
		Why:  "a busybox or pause image is told to grant pull access it already has",
	},
	// ── control plane (executor, govern, MCP, LLM budget, chat) ────────
	{
		Guard: "TestExecutorREST_APIKeyNeedsADifferentAdminsGrant", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service.go",
		Old:  "\tneedsGrant := destructive || req.RequireGrant || viaAPIKey(ctx)\n",
		New:  "\tneedsGrant := destructive || req.RequireGrant\n",
		Why:  "an admin API key, which an agent may hold, changes cloud state over REST with no second admin's grant while MCP requires one",
	},
	{
		Guard: "TestExecutorREST_APIKeyNeedsADifferentAdminsGrant", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service.go",
		Old:  "\tif viaAPIKey(ctx) {\n\t\treturn Approval{}",
		New:  "\tif false && viaAPIKey(ctx) {\n\t\treturn Approval{}",
		Why:  "an API key mints grants, so an agent holding two admins' keys approves its own execution with no person involved",
	},
	{
		Guard: "TestRunDecision_APIKeyIsRefusedAtEveryClick", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_decision.go",
		Old:  "\tif viaAPIKey(ctx) {\n\t\treturn DecisionRun{}, ExecutionResult{}, s.refuseDecision(ctx, \"run_decision\"",
		New:  "\tif false && viaAPIKey(ctx) {\n\t\treturn DecisionRun{}, ExecutionResult{}, s.refuseDecision(ctx, \"run_decision\"",
		Why:  "an agent's key redeems a grant parked for a second admin, so a two-person fix runs with one person",
	},
	{
		Guard: "TestMarkStalledRunFailed_APIKeyIsRefused", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_stalled.go",
		Old:  "\tif viaAPIKey(ctx) {\n\t\treturn DecisionRun{}, s.refuseDecision(ctx, \"mark_stalled_run_failed\"",
		New:  "\tif false && viaAPIKey(ctx) {\n\t\treturn DecisionRun{}, s.refuseDecision(ctx, \"mark_stalled_run_failed\"",
		Why:  "an agent's key releases a stalled run, attesting a cloud check no person made, and the retry may run the mutation twice",
	},
	{
		Guard: "TestRunDecisionREST_APIKey_403", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_decision.go",
		Old:  "\tif viaAPIKey(ctx) {\n\t\treturn DecisionRun{}, s.refuseDecision(ctx, \"request_decision_approval\"",
		New:  "\tif false && viaAPIKey(ctx) {\n\t\treturn DecisionRun{}, s.refuseDecision(ctx, \"request_decision_approval\"",
		Why:  "an API key reaches the decision checks and gets a 400 instead of the up-front 403 on a grant request",
	},
	{
		Guard: "TestResolve_APIKey_403", Pkg: "./internal/app/govern",
		File: "internal/app/govern/handler.go",
		Old:  "if _, viaKey := auth.APIKeyFromContext(r.Context()); viaKey {",
		New:  "if _, viaKey := auth.APIKeyFromContext(r.Context()); false && viaKey {",
		Why:  "an admin API key resolves queue verdicts without a signed-in approver",
	},
	{
		Guard: "TestUserAdminHandlers_APIKey_403", Pkg: "./internal/app/auth",
		File: "internal/app/auth/users_handler.go",
		Old:  "\tif _, viaKey := APIKeyFromContext(r.Context()); !viaKey {\n",
		New:  "\tif _, viaKey := APIKeyFromContext(r.Context()); true || !viaKey {\n",
		Why:  "a leaked admin key creates or promotes an account of its own and keeps access after the key is revoked",
	},
	{
		Guard: "TestExecute_RefusesYoungExecutorAccounts", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service.go",
		Old:  "\tif err := s.checkAccountAge(executor, \"executing\"); err != nil {\n",
		New:  "\tif err := s.checkAccountAge(executor, \"executing\"); false && err != nil {\n",
		Why:  "the age floor on the approver only: one admin with an old account approves and a second admin account they created a minute ago executes, satisfying the two-person rule alone",
	},
	{
		Guard: "TestPlan_RejectsMalformedRegionOnEveryAWSAction", Pkg: "./internal/app/executor",
		File: "internal/app/executor/plan.go",
		Old:  "\tif !validAWSRegion(p[ParamRegion]) {\n",
		New:  "\tif false && !validAWSRegion(p[ParamRegion]) {\n",
		Why:  "a region from finding data reaches the SDK endpoint the execution role signs requests to, and the copyable CLI line",
	},
	{
		Guard: "TestMarkStalledRunFailed", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_stalled.go",
		Old:  "\tif evidence != evidenceNoIntent && !verified {\n",
		New:  "\tif false && evidence != evidenceNoIntent && !verified {\n",
		Why:  "releasing a stalled run whose intent row has no result without the admin attesting they checked the cloud invites a second run of a mutation that may already have happened",
	},
	{
		Guard: "TestApprovalWebhook_IsSignedOverTimestampAndBody", Pkg: "./internal/app/govern",
		File: "internal/app/govern/notifier.go",
		Old:  "\tif n.secret != \"\" {\n\t\twebhooksig.SetHeaders(",
		New:  "\tif false && n.secret != \"\" {\n\t\twebhooksig.SetHeaders(",
		Why:  "an unsigned approval handoff lets anyone who can reach the receiver forge a human approval",
	},
	{
		Guard: "TestResolveByLink_ApprovesOnlyNonDestructiveClasses", Pkg: "./internal/app/govern",
		File: "internal/app/govern/emaillink.go",
		Old:  "\tstring(respond.ClassModify):    true,\n",
		New:  "\tstring(respond.ClassModify):    true,\n\tstring(respond.ClassIsolate):   true,\n",
		Why:  "a 48-hour mailbox bearer link approving an isolate plan: a forwarded email takes a resource offline",
	},
	{
		Guard: "TestResolveOne", Pkg: "./internal/app/alertctx",
		File: "internal/app/alertctx/resolve_one.go",
		Old:  "\tcase len(r.Matches) > 1 || r.MoreMatches:\n",
		New:  "\tcase false:\n",
		Why:  "picking the first of several matching assets lets a resource anyone can name stand in for the real one in investigate_resource",
	},
	{
		Guard: "TestClient_ConcurrentCallsCannotOvershootTheBudget", Pkg: "./internal/app/llmusage",
		File: "internal/app/llmusage/reserve.go",
		Old:  "\ts.hold(r, 1)\n",
		New:  "",
		Why:  "a check that reserves nothing lets N concurrent calls all pass on one 'under budget' reading",
	},
	{
		Guard: "TestGraphQuery_IsLimitedPerUser", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_graph_query.go",
		Old:  "\t\tlimit:       limitLLM,\n",
		New:  "",
		Why:  "an unlimited LLM-backed MCP tool lets any viewer drain the interactive budget that also halts background work",
	},
	{
		Guard: "TestAlertContext_IsLimitedPerUser", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_alert.go",
		Old:  "\t\tlimit: limitAlertContext,\n",
		New:  "",
		Why:  "get_alert_context runs an unindexed attribute scan over assets; unlimited, one caller can saturate ClickHouse",
	},
	{
		Guard: "TestCoVe_Check8_ObserveFloor", Pkg: "./internal/app/respond",
		File: "internal/app/respond/cove.go",
		Old:  "\tif plan.ActionClass == ClassObserve {\n",
		New:  "\tif false && plan.ActionClass == ClassObserve {\n",
		Why:  "an injected 'observe' on a page-band or must_fix finding removes it from every human queue",
	},
	{
		Guard: "TestStream_StopsAtTheTokenBudget", Pkg: "./internal/app/chat",
		File: "internal/app/chat/limits.go",
		Old:  "\t\tMaxTokens:     l.MaxTokens,\n",
		New:  "",
		Why:  "a chat turn with no token cap resends a growing conversation every iteration with no bound on spend",
	},
	{
		Guard: "TestReserve_HungLedgerReadTimesOut", Pkg: "./internal/app/llmusage",
		File: "internal/app/llmusage/reserve.go",
		Old:  "\treadCtx, cancel := context.WithTimeout(ctx, s.readTimeout)\n\tdefer cancel()\n\tspend, err := s.repo.SpendSince(",
		New:  "\treadCtx, cancel := context.WithCancel(ctx)\n\tdefer cancel()\n\tspend, err := s.repo.SpendSince(",
		Why:  "a ledger read with no deadline, held under the gate every LLM call waits on: one hung Postgres read stalls the whole process",
	},
	{
		Guard: "TestClient_PanicSettlesTheReservation", Pkg: "./internal/app/llmusage",
		File: "internal/app/llmusage/service.go",
		Old:  "\tdefer func() { m.settle(ctx, r, req, resp, err, recover()) }()\n\treturn m.next.Complete(",
		New:  "\tdefer func() { m.settle(ctx, r, req, resp, err, nil) }()\n\treturn m.next.Complete(",
		Why:  "a panicking provider call is recorded as a success at no failure, hiding it from the ledger",
	},
	{
		Guard: "TestDecide_PatternDenied_UrgentFindingEscalates", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\t\t\tif UrgentEvidence(f) == \"\" {\n",
		New:  "\t\t\tif true {\n",
		Why:  "an injection steers an urgent finding onto a once-denied pattern and it is suppressed for 90 days, reaching no queue",
	},
	{
		Guard: "TestApplyPolicyRules_DisabledKeepsUrgentItems", Pkg: "./internal/app/govern",
		File: "internal/app/govern/service.go",
		Old:  "\t\t\tif !it.Urgent {\n",
		New:  "\t\t\tif true {\n",
		Why:  "a guidance-only class rule hides an urgent cluster (an escalated observe plan on a page-band finding) from the queue",
	},
	{
		Guard: "TestDecisionNotifiable", Pkg: "./internal/app/respond",
		File: "internal/app/respond/domain.go",
		Old:  "\treturn d.Plan.ActionClass != ClassObserve || d.Outcome.AwaitingHuman()\n",
		New:  "\treturn d.Plan.ActionClass != ClassObserve\n",
		Why:  "an observe plan CoVe escalated for an urgent finding never reaches the decision webhook or Slack",
	},
	{
		Guard: "TestMarkStalledRunFailed_DryRunsCannotHideTheIntent", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_stalled.go",
		Old:  "\tif len(events) >= DecisionRunEventsLimit {\n",
		New:  "\tif false {\n",
		Why:  "a full page of the trail is read as complete, so a cut-off intent row reads as no_intent and the verification gate is skipped",
	},
	{
		Guard: "TestInvestigateResource_SharesTheAlertContextLimit", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_investigate.go",
		Old:  "\t\t// get_alert_context.\n\t\tlimit: limitAlertContext,\n",
		New:  "\t\t// get_alert_context.\n",
		Why:  "investigate_resource runs the unindexed attribute scan with no per-user limit",
	},
	{
		Guard: "TestChatStream_OversizedPageContextIs400", Pkg: "./internal/app/chat",
		File: "internal/app/chat/service.go",
		Old:  "\tif len(pageContext) > s.limits.MaxContextBytes {\n",
		New:  "\tif false {\n",
		Why:  "the page context bypasses every history cap and reaches the model at any size",
	},
	{
		Guard: "TestExecute_CloudCallHasItsOwnTimeout", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service.go",
		Old:  "\trunCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.execTimeout)\n",
		New:  "\trunCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))\n",
		Why:  "a cloud call with no timeout of its own can outlive the stall window, so a release races a call still in flight",
	},
	{
		Guard: "TestRunDecision_CutOffCallNeedsVerificationBeforeRetry", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service.go",
		Old:  "\t\tif runCtx.Err() != nil {\n",
		New:  "\t\tif false && runCtx.Err() != nil {\n",
		Why:  "a call cut off after its intent row reads as a plain failure, so a click retries a mutation that may have landed",
	},
	{
		Guard: "TestResolveByLink_CannotDenyAnUrgentFinding", Pkg: "./internal/app/govern",
		File: "internal/app/govern/emaillink.go",
		Old:  "\tif c.Verdict == VerdictDenied {\n",
		New:  "\tif false && c.Verdict == VerdictDenied {\n",
		Why:  "a forwarded deny link takes an urgent finding out of the queue until its context changes",
	},
	{
		Guard: "TestVerify", Pkg: "./pkg/webhooksig",
		File: "pkg/webhooksig/webhooksig.go",
		Old:  "\tif secret == \"\" {\n",
		New:  "\tif false && secret == \"\" {\n",
		Why:  "a receiver missing its secret accepts any request signed with the empty key",
	},
	{
		Guard: "TestRunDecision_StateIsWrittenAfterTheRequestDeadline", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_decision.go",
		Old:  "\twctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), runStateWriteTimeout)\n",
		New:  "\twctx, cancel := context.WithTimeout(ctx, runStateWriteTimeout)\n",
		Why:  "the run's state is written on the request context: once the HTTP deadline passes the write fails and a finished run stays running",
	},
	{
		Guard: "TestExecute_CloudCallHasItsOwnTimeout", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service.go",
		Old:  "\trunCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.execTimeout)\n",
		New:  "\trunCtx, cancel := context.WithTimeout(ctx, s.execTimeout)\n",
		Why:  "a client disconnect or the request deadline cuts a cloud mutation off mid-flight",
	},
	{
		Guard: "TestExecute_CallCutOffAfterIntentIsOutcomeUnknown", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_audit.go",
		Old:  "\t\taction = AuditActionExecuteOutcomeUnknown\n",
		New:  "\t\taction = AuditActionExecuteFailed\n",
		Why:  "a cut-off call is audited as failed, indistinguishable from one that changed nothing",
	},
	{
		Guard: "TestRequestDecisionApproval_RefusesWhileOutcomeUnknown", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_decision.go",
		Old:  "r.Status == RunRunning || r.Status == RunOutcomeUnknown ||",
		New:  "r.Status == RunRunning ||",
		Why:  "a grant is minted for a decision whose last run may have landed and cannot be retried",
	},
	{
		Guard: "TestMarkStalledRunFailed_OutcomeUnknownAlwaysNeedsVerification", Pkg: "./internal/app/executor",
		File: "internal/app/executor/service_stalled.go",
		Old:  "\t\t// shows, only the admin's check settles what happened.\n\t\tevidence = evidenceIntentWithoutResult\n",
		New:  "\t\t// shows, only the admin's check settles what happened.\n",
		Why:  "an outcome-unknown run whose trail reads as no intent is released without the admin's check",
	},
	{
		Guard: "TestResolveByLink_CannotDenyAnUrgentFinding", Pkg: "./internal/app/govern",
		File: "internal/app/govern/emaillink.go",
		Old:  "\tif f.ScoreBand == \"\" {\n",
		New:  "\tif false && f.ScoreBand == \"\" {\n",
		Why:  "an unscored finding reads as not urgent, so a deny link takes it out of the queue",
	},
	{
		Guard: "TestExecuteAction_OutcomeUnknownIsExplicit", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "\tif errors.Is(err, executor.ErrOutcomeUnknown) {\n",
		New:  "\tif false && errors.Is(err, executor.ErrOutcomeUnknown) {\n",
		Why:  "an agent sees a cut-off execution as a generic failure and may retry a mutation that landed",
	},
	// ── authentication ──────────────────────────────────────────────────
	{
		Guard: "TestOAuth2Proxy_HeaderWithoutSharedSecretIsRefused", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "	if h.oauth2ProxySecretSet && !h.oauth2ProxySecretValid(r) {\n",
		New:  "	if false && !h.oauth2ProxySecretValid(r) {\n",
		Why: "X-Auth-Request-Email is accepted from any caller again, so anything that reaches the pod " +
			"signs in as an existing admin by naming their address",
	},
	{
		Guard: "TestNewAuthHandler_RefusesForgeableConfig", Pkg: "./cmd/graph",
		File: "cmd/graph/serve_auth.go",
		Old:  "		case secret == \"\" && issuer == \"\":\n",
		New:  "		case false:\n",
		Why:  "serve starts with OAUTH2_PROXY=true and no way to verify the proxy, leaving the header path forgeable",
	},
	{
		Guard: "TestRolePolicyProvision", Pkg: "./internal/app/auth",
		File: "internal/app/auth/domain.go",
		Old:  "	return Provisioning{Role: RoleViewer, BootstrapAdmin: domainAllowlisted && len(p.AdminEmails) == 0 && !p.HasGroupMapping()}\n",
		New:  "	if domainAllowlisted {\n\t\treturn Provisioning{Role: RoleAdmin}\n\t}\n\treturn Provisioning{Role: RoleViewer}\n",
		Why:  "every first SSO sign-in from an allowlisted domain is provisioned as admin again",
	},
	{
		Guard: "TestRolePolicyProvision", Pkg: "./internal/app/auth",
		File: "internal/app/auth/domain.go",
		Old:  "domainAllowlisted && len(p.AdminEmails) == 0 && !p.HasGroupMapping()}",
		New:  "domainAllowlisted && len(p.AdminEmails) == 0}",
		Why:  "with an admin group mapped, the first allowlisted non-member of an empty install still becomes admin",
	},
	{
		Guard: "TestIDTokenVerifier", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "		jwt.WithAudience(v.audience),\n",
		New:  "",
		Why:  "an ID token the IdP issued to any other client passes as a sign-in to this one",
	},
	{
		Guard: "TestOAuth2Proxy_IDTokenMode", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "	if h.oauth2ProxyIDToken.configured() {\n\t\tsession, hasSession = h.cookieSession(r)",
		New:  "	if false {\n\t\tsession, hasSession = h.cookieSession(r)",
		Why:  "with ID-token verification configured, X-Auth-Request-Email plus a leaked shared secret signs in as anyone",
	},
	{
		Guard: "TestIDTokenVerifier_TrailingSlashIssuer", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "		issuer:          issuer,\n",
		New:  "		issuer:          strings.TrimSuffix(issuer, \"/\"),\n",
		Why:  "an IdP issuing with a trailing slash (Auth0) fails every sign-in: iss is compared exactly",
	},
	{
		Guard: "TestIDTokenVerifier", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "	verified := claims.EmailVerified != nil && bool(*claims.EmailVerified)\n",
		New:  "	verified := claims.EmailVerified == nil || bool(*claims.EmailVerified)\n",
		Why: "a token with no email_verified binds an existing unbound account by an email the IdP " +
			"never verified (Azure \"nOAuth\")",
	},
	{
		Guard: "TestIDTokenVerifier", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "	if (len(claims.Audience) > 1 || claims.AZP != \"\") && claims.AZP != v.audience {\n",
		New:  "	if false {\n",
		Why:  "a token issued to another client that merely lists this one as an audience is accepted",
	},
	{
		Guard: "TestValidateOIDCIssuer", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "	return fmt.Errorf(\"ValidateOIDCIssuer: %q must use https\", issuer)\n",
		New:  "	return nil\n",
		Why:  "signing keys are fetched over plain http, so anyone on the path can swap them",
	},
	{
		Guard: "TestIDTokenVerifier_RefusesHTTPJWKSURI", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "\tif err := v.urlAllowed(url); err != nil {\n",
		New:  "\tif err := error(nil); err != nil {\n",
		Why:  "a discovery document naming a plain-http jwks_uri has the signing keys fetched where anyone on the path can swap them",
	},
	{
		Guard: "TestIDTokenVerifier_RefusesDowngradeRedirect", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "\t\tif err := v.urlAllowed(req.URL.String()); err != nil {\n",
		New:  "\t\tif err := error(nil); err != nil {\n",
		Why:  "an https key URL that redirects to plain http hands the signing keys to anyone on the path",
	},
	{
		Guard: "TestIDTokenVerifier_RefetchIsRateLimited", Pkg: "./internal/app/auth",
		File: "internal/app/auth/keycache.go",
		Old:  "	c.attempted = time.Now()\n",
		New:  "",
		Why:  "every token with an unknown kid triggers a discovery and JWKS fetch against the IdP",
	},
	{
		Guard: "TestIDTokenVerifier_FetchSurvivesRequestCancellation", Pkg: "./internal/app/auth",
		File: "internal/app/auth/keycache.go",
		Old:  "context.WithTimeout(context.WithoutCancel(ctx), idTokenFetchTimeout)",
		New:  "context.WithTimeout(ctx, idTokenFetchTimeout)",
		Why:  "a client hanging up during the cold-start key fetch fails every sign-in until the refetch gap passes",
	},
	{
		Guard: "TestOAuth2Proxy_IDTokenAndSession", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "	if hasSession {\n\t\tsame, err :=",
		New:  "	if false {\n\t\tsame, err :=",
		Why:  "a second person's proxy sign-in in the same browser leaves the first person's session alive",
	},
	{
		Guard: "TestOAuth2ProxyIDToken_ExistingSessionRefusedWhenGroupRemoved", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "\t\t\treturn refuse(\"ID token did not verify\", err)\n\t\t}\n",
		New: "\t\t\treturn refuse(\"ID token did not verify\", err)\n\t\t}\n" +
			"\t\tif same, _ := h.svc.IdentityBelongsTo(ctx, id, session.user.ID); hasSession && same {\n\t\t\treturn false\n\t\t}\n",
		Why: "a user removed from the required group or an allowed domain keeps a days-long session although " +
			"every request carries a fresh token showing they no longer qualify",
	},
	{
		Guard: "TestOAuth2ProxyIDToken_ExistingSessionRefusedWhenGroupRemoved", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "session cookieSessionInfo, hasSession bool) {\n\tif !hasSession {\n",
		New:  "session cookieSessionInfo, hasSession bool) {\n\tif true {\n",
		Why:  "a refused request leaves the session alive, so it serves again the moment the gate's input wavers",
	},
	{
		Guard: "TestOAuth2ProxySignIn_DisabledUser_403", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "LoginReasonDisabled)\n\t\terrs.WriteHTTPError(w, errs.Forbidden(\"account disabled\"))\n\t\treturn true\n\tcase err != nil:\n",
		New:  "LoginReasonDisabled)\n\t\treturn false\n\tcase err != nil:\n",
		Why:  "a disabled oauth2-proxy user gets 401, so the browser loops back through the proxy sign-in instead of being told the account is disabled",
	},
	{
		Guard: "TestValidateApprovalToken_RefusedAtExp", Pkg: "./internal/app/govern",
		File: "internal/app/govern/approval_token.go",
		Old:  "return now.Unix() >= exp }",
		New:  "return now.Unix() > exp }",
		Why:  "an approval link still validates during its expiry second, when its spent nonce may already be purged and spendable again",
	},
	{
		Guard: "TestLinkNoncePurge_KeepsTheRowWhileTheLinkValidates", Pkg: "./internal/app/govern",
		File: "internal/app/govern/approval_token.go",
		Old:  "return now.Add(-linkNoncePurgeMargin) }",
		New:  "return now }",
		Why:  "a spent nonce's row is purged the instant its link expires, so skew or a racing validation can spend the link twice",
	},
	{
		Guard: "TestHTTPMiddleware_ApprovalLinksNotTraced", Pkg: "./internal/obs",
		File: "internal/obs/trace.go",
		Old:  "return !HasTokenInPath(r.URL.Path) }",
		New:  "return true }",
		Why:  "an emailed approve or deny link's unspent token is recorded in every request span's url.path",
	},
	{
		Guard: "TestOAuth2Proxy_GroupsHeaderNeedsExplicitTrust", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "		if h.oauth2ProxyTrustGroups {\n",
		New:  "		if true {\n",
		Why:  "a client-supplied X-Auth-Request-Groups naming an admin group self-grants admin on first sign-in",
	},
	{
		Guard: "TestIAP_RejectsWrongIssuerAndMissingSubject", Pkg: "./internal/app/auth",
		File: "internal/app/auth/iap.go",
		Old:  "		jwt.WithIssuer(iapIssuer),\n",
		New:  "",
		Why:  "an ES256 token with the right audience but another issuer passes as an IAP assertion",
	},
	{
		Guard: "TestIAP_BindsIdentity", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "	token, matched, err := h.svc.LoginOIDC(ctx, id, h.roles.Provision(id.Email, nil, allowlisted))\n",
		New:  "	token, matched, err := h.svc.LoginOAuth(ctx, id.Email, h.roles.Provision(id.Email, nil, allowlisted))\n",
		Why:  "IAP signs in by email alone, so a recycled address or another subject asserting it takes the account",
	},
	{
		Guard: "TestClientIP_HeaderOnlyFromTrustedProxies", Pkg: "./internal/app/auth",
		File: "internal/app/auth/ratelimit.go",
		Old:  "	if header == \"\" || !peerTrusted(peer, trusted) {\n",
		New:  "	if header == \"\" {\n",
		Why: "CLIENT_IP_HEADER is honoured from any peer, so a caller reaching serve directly picks the address " +
			"keying its login rate limit and the executor's same-address flag",
	},
	{
		Guard: "TestAPIKeyWrites_RefusedForAPIKeyPrincipal_403", Pkg: "./internal/app/apikey",
		File: "internal/app/apikey/handler.go",
		Old:  "	if _, viaKey := auth.APIKeyFromContext(r.Context()); viaKey {\n",
		New:  "	if _, viaKey := auth.APIKeyFromContext(r.Context()); viaKey && false {\n",
		Why:  "a leaked read-scoped key mints successor keys and deletes its owner's admin keys",
	},
	{
		Guard: "TestMatchKeyComparesDigestsInConstantTime", Pkg: "./internal/app/apikey",
		File: "internal/app/apikey/repo.go",
		Old:  "	if subtle.ConstantTimeCompare([]byte(hashKey(plaintext)), []byte(c.hash)) != 1 {\n",
		New:  "	if subtle.ConstantTimeCompare(nil, nil) != 1 || hashKey(plaintext) != c.hash {\n",
		Why: "the API-key digest is compared with !=, which every behavioural test accepts while response timing " +
			"leaks how much of a guessed digest is right",
	},
	{
		Guard: "TestDecisionWebhookNotifier", Pkg: "./cmd/graph",
		File: "cmd/graph/alert_adapters.go",
		Old:  "		if getenv(\"DECISION_WEBHOOK_ALLOW_UNSIGNED\") != \"true\" {\n",
		New:  "		if false {\n",
		Why:  "decision webhooks are sent unsigned again, indistinguishable from forgeries to the receiver",
	},

	// ── aws_org onboarding (ADR 091) ────────────────────────────────────
	{
		Guard: "TestReconcileOrg_DiscoveryFailureKeepsChildren", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_org.go",
		Old:  "\t\ts.recordOrgSync(ctx, orgID, err, false)\n\t\treturn ReconcileResult{}, fmt.Errorf(\"ReconcileOrg: discovery: %w\", err)\n",
		New:  "\t\ts.recordOrgSync(ctx, orgID, err, false)\n\t\tdiscovered = nil\n",
		Why: "a failed organization listing reads as \"every account left\": every child is disabled " +
			"because discovery could not list, not because any account changed",
	},
	{
		Guard: "TestReconcileOrg_DiscoveryFailureKeepsChildren", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_org.go",
		Old:  "\tif err == nil && len(discovered) == 0 {\n\t\terr = ErrEmptyDiscovery\n\t}\n",
		New:  "\n",
		Why:  "a listing that succeeds with zero accounts is degraded input, and taking it at face value disables every child",
	},
	{
		Guard: "TestReconcileOrg_ChildrenNeverStoreCopiedKeys", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_org.go",
		Old:  "\t\t\"aws_account_id\":       accountID,\n\t}\n",
		New:  "\t\t\"aws_account_id\":       accountID,\n\t\t\"aws_access_key_id\":    org.Config[\"aws_access_key_id\"],\n\t}\n",
		Why:  "the hub key is copied into every child connector — N copies of one secret, the bootstrap shape ADR 091 replaced",
	},
	{
		Guard: "TestCheckChildConfig_RejectsEverySecretKey", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_org.go",
		Old:  "\t\tif cfg[k] != \"\" {\n\t\t\treturn fmt.Errorf(\"%w: %s\", ErrChildStoresSecret, k)\n",
		New:  "\t\tif false {\n\t\t\treturn fmt.Errorf(\"%w: %s\", ErrChildStoresSecret, k)\n",
		Why:  "the write-side guard is gone, so a future child-config change can persist a key or the ExternalId unnoticed",
	},
	{
		Guard: "TestGet_OrgChildWithMissingOrgFails", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_org.go",
		Old:  "\tif errors.Is(err, ErrNotFound) {\n\t\treturn nil, fmt.Errorf(\"resolveChild: %w\", ErrOrgParentMissing)\n",
		New:  "\tif errors.Is(err, ErrNotFound) {\n\t\treturn child, nil\n",
		Why:  "an orphaned child falls back to whatever ambient identity the pod has instead of failing",
	},
	{
		Guard: "TestReconcileOrg_LifecycleDisablesAndReenables", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_org.go",
		Old:  "\t\treturn OrgAccountSuspended, \"suspended by AWS; its child connector is disabled and its data kept\", childDisable\n",
		New:  "\t\treturn OrgAccountSuspended, \"suspended by AWS; its child connector is disabled and its data kept\", childKeep\n",
		Why:  "a suspended account's connector keeps syncing (and failing) forever",
	},
	{
		Guard: "TestReadOnlyRoleGrantsOnlyReads", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-readonly-role.yaml",
		Old:  "                  - identitystore:DescribeGroup\n",
		New:  "                  - identitystore:DescribeGroup\n                  - identitystore:DeleteUser\n",
		Why:  "a write slips into the member role every account trusts",
	},
	{
		Guard: "TestHubPodIdentityTrustIsPinnedToGraphsServiceAccount", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-hub-role.yaml",
		Old:  "                  aws:RequestTag/kubernetes-namespace: !Ref PodNamespace\n",
		New:  "",
		Why:  "a pod identity association in any namespace of the account obtains the hub",
	},
	{
		Guard: "TestHubTrustsServeServiceAccountWithoutExecutionRole", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-hub-role.yaml",
		Old:  "                    - ServeTrusted\n",
		New:  "                    - ExecutorPinned\n",
		Why:  "with serviceAccount.serveName set and no execution role, the hub refuses serve, which loses its cloud identity",
	},
	{
		Guard: "TestHubExecutionPathIsItsOwnStatement", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-hub-role.yaml",
		Old:  "                Resource: !Sub arn:${AWS::Partition}:iam::*:role/${MemberRoleName}\n",
		New:  "                Resource: !Sub arn:${AWS::Partition}:iam::*:role/${MemberRoleName},arn:${AWS::Partition}:iam::*:role/${ExecutionRoleName}\n",
		Why:  "the read statement grants the execution role too, so the ServiceAccount pin on the execution statement holds nothing",
	},
	{
		Guard: "TestS3GrantsAreHeldToTheOwnAccount", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-readonly-role.yaml",
		Old:  "                      s3:ResourceAccount: !Ref AWS::AccountId\n",
		New:  "                      aws:SourceAccount: !Ref AWS::AccountId\n",
		Why:  "the Terraform-state wildcard reaches state buckets in other accounts whose bucket policy admits the member role",
	},
	{
		Guard: "TestExecutionRoleSkipsProtectedResources", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-execution-role.yaml",
		Old:  "                  - iam:DeleteAccessKey\n                Resource: \"*\"\n",
		New:  "                Resource: \"*\"\n",
		Why:  "an approved fix can delete the access key of a user tagged vulngraph-protected, a break-glass user included",
	},
	{
		Guard: "TestScannerPodGetsNoAppSecretsOrCloudIdentity", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/deployment-scanner.yaml",
		Old:  "{{ include \"graph.podEnv\" (dict \"Values\" .Values \"scanner\" true) }}\n",
		New:  "{{ include \"graph.podEnv\" (dict \"Values\" .Values \"scanner\" true) }}\n{{ include \"graph.appSecretEnv\" . }}\n",
		Why:  "the pod that parses responses from scanned hosts holds GRAPH_SECRET_KEY, the LLM key and the signing secrets",
	},
	{
		Guard: "TestScannerPodGetsNoAppSecretsOrCloudIdentity", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/_helpers.tpl",
		Old:  "{{- $global := ternary list (.Values.extraEnvFrom | default list) (eq .component \"scanner\") -}}\n",
		New:  "{{- $global := .Values.extraEnvFrom | default list -}}\n",
		Why:  "a secretRef the operator adds chart-wide for serve and the worker (GRAPH_SECRET_KEY, an LLM key) reaches the scanner pod",
	},
	{
		Guard: "TestChartIsolatesDiskReadsWhenEnabled", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/values.yaml",
		Old:  "scanner:\n  enabled: true\n",
		New:  "scanner:\n  enabled: false\n",
		Why:  "disk reads run in the worker, the pod that holds GRAPH_SECRET_KEY and the cloud identity",
	},
	{
		Guard: "TestOnlyTheWorkerHoldsKubernetesAPIAccess", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/deployment-serve.yaml",
		Old:  "      automountServiceAccountToken: false\n",
		New:  "",
		Why:  "the internet-facing serve pod mounts the shared ServiceAccount's token, and with it the collector's cluster-wide list on pods and config maps",
	},
	{
		Guard: "TestChartImageHonoursDigest", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/deployment-worker.yaml",
		Old:  "image: {{ include \"graph.image\" . | quote }}",
		New:  "image: \"{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}\"",
		Why:  "with image.digest pinned, the worker still pulls by a tag that can be moved to another image",
	},
	{
		Guard: "TestChartDefaultImageTagIsPublished", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/Chart.yaml",
		Old:  "appVersion: \"0.1.7\"",
		New:  "appVersion: \"edge\"",
		Why:  "a plain helm install runs the rolling main-branch build: unversioned, no upgrade guarantees, and with pullPolicy IfNotPresent a different build on each node",
	},
	{
		Guard: "TestChartDatastoreDSNsDeclareTransport", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/secret.yaml",
		Old:  "@graph-postgres:5432/graph?sslmode=%s%s\" (.Values.secret.postgresPassword | urlquery) $sslMode $rootCert",
		New:  "@graph-postgres:5432/graph\" (.Values.secret.postgresPassword | urlquery)",
		Why:  "postgres.sslMode is dropped from the DSN, so a deploy set to require or verify-full silently connects with prefer, which falls back to plaintext",
	},
	{
		Guard: "TestDriftAnalysis_NeverEnqueuesScanKinds", Pkg: "./internal/app/driftanalysis",
		File: "internal/app/driftanalysis/service.go",
		Old:  "\"github.com/vulngraph/vulngraph/internal/llm\"",
		New:  "\"github.com/vulngraph/vulngraph/internal/llm\"\n\t_ \"github.com/vulngraph/vulngraph/internal/scanner/diskscan\"",
		Why:  "the advisory drift verdict package imports the disk scanner, so an LLM verdict can reach scan execution",
	},
	{
		Guard: "TestBundledDatastoreAppUsersAreNotAdmins", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/files/postgres-init.sql",
		Old:  "CREATE ROLE graph LOGIN NOSUPERUSER NOCREATEDB",
		New:  "CREATE ROLE graph LOGIN SUPERUSER NOCREATEDB",
		Why:  "the app role becomes a superuser, so a compromised pod runs programs on the database host with COPY ... TO PROGRAM",
	},
	{
		Guard: "TestClickHouseAppGrantsMatchTheCode", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/files/clickhouse-users.xml",
		Old:  "<query>GRANT SELECT, INSERT ON graph.*</query>",
		New:  "<query>GRANT ALL ON graph.*</query>",
		Why:  "the natural fix for a missing-privilege error hands the app user DDL and ALTER DELETE on audit_events, so a compromised pod can erase the audit trail",
	},
	{
		Guard: "TestClickHouseAppGrantsMatchTheCode", Pkg: "./cmd/graph",
		File: "internal/app/asset/purge.go",
		Old:  "const purgeAccountDelete = `ALTER TABLE assets DELETE WHERE provider = ? AND account_id = ?`",
		New:  "const purgeAccountDelete = `UPDATE assets SET last_seen = 0 WHERE provider = ? AND account_id = ?`",
		Why:  "a lightweight UPDATE needs ALTER UPDATE, which graph does not hold, so the connector purge fails on every install the first time someone runs it",
	},
	{
		Guard: "TestClickHouseAppGrantsMatchTheCode", Pkg: "./cmd/graph",
		File: "internal/app/asset/repo_observation.go",
		Old:  "const firstObservationsByIDs = `SELECT id,min(discovered_at), ` + firstDiscoveredAtAgg + ` FROM assets WHERE id IN (%s) GROUP BY id`",
		New:  "const firstObservationsByIDs = `CREATE TEMPORARY TABLE %s (id String)`",
		Why:  "an audited native-ID input must not exempt SQL DDL in the same file or require additional app privileges",
	},
	{
		Guard: "TestClickHouseUsersHaveNoAdmin", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/files/clickhouse-users.xml",
		Old:  "        <default remove=\"remove\"/>\n",
		New:  "",
		Why:  "the image's default user comes back: no password and access management, so anything that reaches the ClickHouse pod's loopback is a server admin",
	},
	{
		Guard: "TestScannerGrantsMatchWhatTheScannerRuns",
		Pkg:   "./internal/migrate",
		File:  "internal/db/sqlcgen/disk_scan_packages.sql.go",
		Old:   "SELECT disk_scan_mode FROM disk_scan_connector_modes WHERE connector_id = $1",
		New:   "SELECT disk_scan_mode, (SELECT count(*) FROM users) FROM disk_scan_connector_modes WHERE connector_id = $1",
		Why:   "The scanner must not query tables outside its restricted grants.",
	},
	{
		Guard: "TestClickHouseUsersHaveNoAdmin", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/files/clickhouse-users.xml",
		Old:  "        <graph_scanner>\n",
		New:  "        <ops>\n            <access_management>1</access_management>\n        </ops>\n        <graph_scanner>\n",
		Why:  "a user with no password and access management, beside the three the test checks: anything that reaches the ClickHouse pod can log in as it and grant itself every table",
	},
	{
		Guard: "TestScannerGrantsMatchWhatTheScannerRuns",
		Pkg:   "./internal/migrate",
		File:  "internal/db/sqlcgen/disk_scan_packages.sql.go",
		Old:   "SELECT disk_scan_mode FROM disk_scan_connector_modes WHERE connector_id = $1",
		New:   "SELECT disk_scan_mode, (SELECT count(*) FROM system.parts) FROM disk_scan_connector_modes WHERE connector_id = $1",
		Why:   "The scanner must not query tables outside its restricted grants.",
	},
	{
		Guard: "TestScannerGrantsMatchWhatTheScannerRuns",
		Pkg:   "./internal/migrate",
		File:  "internal/migrate/scanner.go",
		Old:   "\t\"GRANT SELECT ON disk_scan_connector_modes TO \" + ScannerRole,\n",
		New:   "",
		Why:   "The disk reader needs its connector-mode view, without access to connector credentials.",
	},
	{
		Guard: "TestChartNetworkPolicyIsLeastPrivilegeByDefault", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/values.yaml",
		Old:  "networkPolicy:\n  enabled: true\n",
		New:  "networkPolicy:\n  enabled: false\n",
		Why:  "a default install leaves Postgres, ClickHouse and the worker RPC reachable from every pod in the cluster",
	},
	{
		Guard: "TestChannelSecret_SealedUnderTheCanonicalID", Pkg: "./internal/app/notify",
		File: "internal/app/notify/repo.go",
		Old:  "\tif u, err := uuid.Parse(id); err == nil {\n\t\tid = u.String()\n\t}\n",
		New:  "",
		Why:  "a PUT addressed by an upper-case or braced id seals the secret to a spelling no read uses, so the channel silently stops alerting",
	},
	// ── check re-evaluation and CIEM stability ──────────────────────────
	{
		Guard: "TestRegistry_Fingerprint", Pkg: "./internal/checks",
		File: "internal/checks/checks.go",
		Old:  "\t\tentries[i] = c.ID + \"\\x01\" + c.logic\n",
		New:  "\t\tentries[i] = c.ID\n",
		Why: "the fingerprint hashes only check ids again, so editing a predicate never re-runs it on " +
			"unchanged assets and the edit stays dark on every stable connector",
	},
	{
		Guard: "TestRecheckTimeDependent", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_resolution_candidates.go",
		Old:  "\t\tif s.checkIDs[f.CheckID] {\n",
		New:  "\t\tif true {\n",
		Why: "the daily end-of-life re-check reconciles every open finding on the assets it touched, " +
			"closing findings of checks that did not run as fixed",
	},
	{
		Guard: "TestAnalyzeIAM_SCPReadErrorRetainsCandidatesWithUnknownCoverage", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_ciem.go",
		Old:  "\tpartial := err != nil\n",
		New:  "\tpartial := false\n",
		Why:  "a failed organization read loses its partial-sweep signal even though the observed policy coverage is incomplete",
	},
	{
		Guard: "TestSuppressionExpiryWorker_UndeliveredStaysDue", Pkg: "./internal/jobs",
		File: "internal/jobs/suppression_expiry.go",
		Old:  "\tif delivered == 0 {\n",
		New:  "\tif delivered < 0 {\n",
		Why:  "an expiry notice no channel delivered is marked sent, so the expiry is never announced",
	},
	{
		Guard: "TestRDSPublicExposureFiresOnce", Pkg: "./internal/checks",
		File: "internal/checks/cspm_extra.go",
		Old:  " && !rdsPublicSubnetIGWViolates(a)\n",
		New:  "\n",
		Why:  "a public RDS instance in an internet-gateway subnet raises two findings for one root cause",
	},
	{
		Guard: "TestOAuth2Proxy_IDTokenSessionComparesBinding", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "		same, err := h.svc.IdentityBelongsTo(ctx, id, session.user.ID)\n",
		New:  "		same, err := session.user.Email == id.Email, error(nil)\n",
		Why:  "a token with the session user's email but another subject keeps that user's session",
	},
	{
		Guard: "TestOAuth2Proxy_IDTokenSessionComparesBinding", Pkg: "./internal/app/auth",
		File: "internal/app/auth/service.go",
		Old:  "	return creds.ID == userID, nil\n",
		New:  "	return creds.ID != \"\", nil\n",
		Why:  "any bound identity counts as the session's, so another person's proxy login keeps the old session",
	},
	{
		Guard: "TestOAuth2Proxy_IDTokenSessionStoreErrorKeepsSession", Pkg: "./internal/app/auth",
		File: "internal/app/auth/proxyauth.go",
		Old:  "		if err != nil {\n\t\t\t// Unknown is not",
		New:  "		if false {\n\t\t\t// Unknown is not",
		Why:  "a store error reads as a different person and signs every user out on a database blip",
	},
	{
		Guard: "TestIDTokenVerifier_NoKeysBackoff", Pkg: "./internal/app/auth",
		File: "internal/app/auth/keycache.go",
		Old:  "	case time.Since(c.attempted) < idTokenRefetchMinGap:\n		return keysUnavailableInGap\n",
		New:  "	case false:\n		return keysUnavailableInGap\n",
		Why:  "while the IdP is down every sign-in attempt fires a discovery request at it",
	},
	{
		Guard: "TestPackageReadersGateOnLiveness", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_packages.go",
		Old:  "\tSELECT id FROM assets\n\tWHERE id IN (` + livePackageIDs + `)\n",
		New:  "\tSELECT id FROM assets\n",
		Why: "package rows are never deleted, so an ungated packageCount counts every package any scan " +
			"ever wrote and the OSV staleness gauge's denominator stops matching the inventory the refresh scans",
	},
	{
		Guard: "TestScanLivePackages_ReadsLiveSetOnceAndWalksEveryPage", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service.go",
		Old:  "\t\t\tif live[c.ID] {\n\t\t\t\tkept = append(kept, c)\n",
		New:  "\t\t\tif live[c.ID] || !live[c.ID] {\n\t\t\t\tkept = append(kept, c)\n",
		Why: "package rows are never deleted, so a pass that drops the live-set filter pages every package any scan " +
			"ever wrote and the advisory jobs keep raising findings on packages nothing runs anymore",
	},
	{
		Guard: "TestScanLivePackages_ReadsLiveSetOnceAndWalksEveryPage", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service.go",
		Old:  "\t\tafter = next\n\t}\n}",
		New:  "\t\tafter = next\n\t\tif live, err = s.repo.LivePackageIDs(ctx); err != nil {\n\t\t\treturn PackageScan{}, err\n\t\t}\n\t}\n}",
		Why: "re-deriving liveness per page judges each page against a different now(), so a package whose edge " +
			"crosses the cutoff mid-pass shifts the walk; it also full-scans graph_edges once per page",
	},
	{
		Guard: "TestFetch_ChecksumMismatchFails", Pkg: "./internal/intel/updateinfo",
		File: "internal/intel/updateinfo/fetch.go",
		Old:  "	if hex.EncodeToString(h.Sum(nil)) != wantSum {\n",
		New:  "	if wantSum == \"-\" && hex.EncodeToString(h.Sum(nil)) != wantSum {\n",
		Why:  "a truncated or tampered updateinfo download parses as a short advisory list and resolves findings",
	},
	{
		Guard: "TestFetch_SHA1ChecksumIsVerified", Pkg: "./internal/intel/updateinfo",
		File: "internal/intel/updateinfo/fetch.go",
		Old:  "	if hex.EncodeToString(h.Sum(nil)) != wantSum {\n",
		New:  "	if wantSum == \"-\" && hex.EncodeToString(h.Sum(nil)) != wantSum {\n",
		Why:  "a sha1-checksummed updateinfo (Oracle Linux 7 and its UEK channels) is read unverified again",
	},
	{
		Guard: "TestOSVWorker_PackageLapsedDuringProducerOutageStaysOpen", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "		if !superseded(r) && !e.runnerGone(r.RunnerID) {\n",
		New:  "		if r.RunnerID == \"\" && false {\n",
		Why: "a lapsed edge proves a departure again: an SSM outage, an image stuck in scan backoff or an " +
			"expired credential resolves every CVE on hosts that still run the package as resource_gone",
	},
	{
		Guard: "TestVMVuln_CollectionOutageResolvesNothing", Pkg: "./internal/jobs",
		File: "internal/jobs/vmvuln.go",
		Old:  "			if assetGone(vm, deleted[vm.ID], now) {\n",
		New:  "			if assetGone(vm, deleted[vm.ID], now) || true {\n",
		Why: "a fleet whose account stopped being collected — or that a partial sweep missed — reads as " +
			"terminated: an expired connector credential closes every fleet finding in the account",
	},
	{
		Guard: "TestResolveFindingsForDeletedAssets_SkipsDerivedFindings", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_lifecycle.go",
		Old:  "			if !f.Resolved() && !derivedFromGroup(f) && !listingOwned(f) {\n",
		New:  "			if !f.Resolved() && !listingOwned(f) {\n",
		Why: "terminating the instance a fleet finding sits on closes the whole fleet's finding, which the " +
			"next regroup reopens as a fresh alert",
	},
	{
		Guard: "TestQuery_PageCapReportsIncomplete", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/osv.go",
		Old:  "		for _, p := range pending {\n			partial[p] = true\n",
		New:  "		for _, p := range pending {\n			_ = p\n",
		Why: "an advisory list cut at the page cap reads as complete, and the reconcile resolves the unread " +
			"advisories' findings as fixed",
	},
	{
		Guard: "TestParseRepomd", Pkg: "./internal/intel/updateinfo",
		File: "internal/intel/updateinfo/fetch.go",
		Old:  "		if newHash(algo) == nil || sum == \"\" {\n",
		New:  "		if false {\n",
		Why: "an updateinfo whose repomd checksum cannot be verified is read anyway: a truncated or tampered " +
			"download parses into a short advisory list that reads as complete",
	},
	{
		Guard: "TestJudgeDepartures", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "	if !deletedAt.IsZero() && deletedAt.After(a.LastSeen) {\n",
		New:  "	if !deletedAt.IsZero() {\n",
		Why:  "a resource deleted once and seen again since still reads as deleted, and its packages' CVEs resolve while it runs them",
	},
	{
		Guard: "TestJudgeDepartures_SupersessionMarginBoundary", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "	return r.InventoryAt.Sub(r.EdgeAt) > departureMargin\n",
		New:  "	return r.InventoryAt.Sub(r.EdgeAt) > 0\n",
		Why:  "the stamp skew inside one producer write reads as a later read, so a package the same pass wrote reads as dropped",
	},
	{
		Guard: "TestJudgeDepartures", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "				if newer, ok := versionNewer(typ, version, v); ok && newer {\n",
		New:  "				if newer, ok := versionNewer(typ, version, v); v != version || (ok && newer) {\n",
		Why:  "any other version counts as an upgrade: a downgrade resolves a CVE as fixed",
	},
	{
		Guard: "TestJudgeDepartures_ReadErrorWithholdsOnlyThatPackage", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "		if err == nil {\n			add(rs)\n			continue\n		}\n",
		New:  "		if err == nil {\n			add(rs)\n			continue\n		}\n		for _, p := range purls {\n			ev.readErr[p] = true\n		}\n		break\n",
		Why:  "one package with too many runners to read stalls every departure in the estate, run after run",
	},
	{
		Guard: "TestResolveDepartures_AgedOutFallback", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "	return f.LastObservedAt.Year() > 2000 && now.Sub(f.LastObservedAt) > absenceFallback\n",
		New:  "	return false\n",
		Why:  "a package whose runner evidence aged out of the edge TTL is never judged again: its findings stay open forever",
	},
	{
		Guard: "TestResolveDepartures_UpgradeStillVulnerableIsNotFixed", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "			case stillOpen[f.CheckID+\"\\x00\"+f.ResourceID]:\n",
		New:  "			case stillOpen[f.CheckID+\"\\x00\"+f.ResourceID] && false:\n",
		Why:  "an upgrade to a version still carrying the CVE is recorded as its fix",
	},
	{
		Guard: "TestVMVuln_UpgradeMustBeNewerAndCured", Pkg: "./internal/jobs",
		File: "internal/jobs/vmvuln_reconcile.go",
		Old:  "			if !stillVulnerable[fleet+\"\\x00\"+f.CheckID] && upgradedTo(purl, purls) {\n",
		New:  "			if upgradedTo(purl, purls) {\n",
		Why:  "a fleet upgraded to a version still carrying the CVE has its fleet finding resolved as fixed",
	},
	{
		Guard: "TestResolveFindingsForDeletedAssets_SkipsDerivedFindings", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_lifecycle.go",
		Old:  "		return f.Metadata[\"fleet_kind\"] != \"instance\"\n",
		New:  "		return true\n",
		Why:  "a hand-built host's fleet finding (the host IS the fleet) is never closed when the sync proves the host deleted",
	},
	{
		Guard: "TestBaseImageWorker_RetiredGroupUsesFullMembership", Pkg: "./internal/jobs",
		File: "internal/jobs/baseimage_reconcile.go",
		Old:  "	all := run.groupMembers[f.Metadata[\"base_group\"]]\n",
		New:  "	all := members\n",
		Why:  "a retired base is judged on the capped affected_image_ids list, so a surviving member past the cap is ignored",
	},
	{
		Guard: "TestMerge_KeepsStreamsApart", Pkg: "./internal/intel/updateinfo",
		File: "internal/intel/updateinfo/updateinfo.go",
		Old:  "			key := a.ID + \"\\x00\" + a.Stream\n",
		New:  "			key := a.ID\n",
		Why:  "one advisory id from two kernel lines merges into one, and one line's fix is held against the other's installs",
	},
	{
		Guard: "TestCompareDpkg", Pkg: "./internal/distro",
		File: "internal/distro/dpkgver.go",
		Old:  "	case c == '~':\n		return -1\n",
		New:  "	case c == '~':\n		return 1\n",
		Why:  "a ~ backport build sorts after its release, so a Debian downgrade reads as an upgrade and is recorded as a fix",
	},
	{
		Guard: "TestVMVuln_UnlistedFleetAgesOut", Pkg: "./internal/jobs",
		File: "internal/jobs/vmvuln_reconcile.go",
		Old:  "			if run.goneFleets[fleet] || (!run.listedFleets[fleet] && agedOut(f, now)) {\n",
		New:  "			if run.goneFleets[fleet] || (!run.listedFleets[fleet] && agedOut(f, now) && false) {\n",
		Why:  "a fleet finding whose key no VM maps to any more is never judged again and stays open forever",
	},
	{
		Guard: "TestResolveDepartures_UnreadTargetWithholdsFixed", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "			case !allRead(v.targets, targetRead):\n",
		New:  "			case !allRead(v.targets, targetRead) && false:\n",
		Why:  "an upgrade onto a version whose advisories were never read is recorded as the fix",
	},
	{
		Guard: "TestApplyDeletions_RecordFirstAndStopOnFailure", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_lifecycle.go",
		Old:  "			Msg(\"sync: deletion record failed — hashes kept, the next complete sweep re-decides\")\n\t\treturn\n",
		New:  "			Msg(\"sync: deletion record failed — hashes kept, the next complete sweep re-decides\")\n",
		Why:  "hashes are dropped without the deletion record, so the proof is lost for good and derived findings wait out the fallback",
	},
	{
		Guard: "TestJudgeDepartures_BatchesAndListsLineageOnce", Pkg: "./internal/jobs",
		File: "internal/jobs/package_departure.go",
		Old:  "\t\tjudgeBatch(ctx, d, lineages, ",
		New:  "\t\tlineages = &lineageIndex{store: d.assets, now: now}\n\t\tjudgeBatch(ctx, d, lineages, ",
		Why:  "every batch re-reads the full fleet and image listings, multiplying a fleet-wide change's ClickHouse load",
	},
	// ── Kubernetes control plane and node posture (ADR 094) ─────────────
	{
		Guard: "TestAPIServerTLSCurvePreferenceEvidence", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/controlplane.go",
		Old:  `value = previous + "," + value`,
		New:  `value = previous`,
		Why:  "an API server with repeated TLS group flags loses later configured groups from its inventory",
	},
	{
		Guard: "TestControlPlaneSignals_DefaultKubeadm", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/controlplane.go",
		Old:  "r.boolean(\"anonymous_auth\", \"anonymous-auth\", true)",
		New:  "r.boolean(\"anonymous_auth\", \"anonymous-auth\", false)",
		Why:  "an absent --anonymous-auth reads as off, so every kubeadm API server that serves anonymous requests by default passes 1.2.1",
	},
	{
		Guard: "TestControlPlaneSignals_Unknown", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/controlplane.go",
		Old:  "if _, mirror := pod.Annotations[mirrorPodAnnotation]; !mirror {",
		New:  "if _, mirror := pod.Annotations[mirrorPodAnnotation]; !mirror && false {",
		Why:  "any kube-system pod labelled component=kube-apiserver is read as the control plane, so a decoy pod's flags decide the cluster's grade",
	},
	{
		Guard: "TestControlPlaneSignals_ReplicasDisagree", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/controlplane.go",
		Old:  "if !slices.Contains(values, v) {",
		New:  "if len(values) == 0 {",
		Why:  "only the first replica's value survives the merge, so the replica a rollout left on the old insecure flags is never reported",
	},
	{
		Guard: "TestControlPlaneSignals_EtcdEnvAndFlagPrecedence", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/controlplane.go",
		Old:  "found && e.ValueFrom == nil {",
		New:  "found && e.ValueFrom == nil && false {",
		Why:  "etcd settings given as ETCD_* variables are ignored, so ETCD_AUTO_TLS=true reads as the secure default",
	},
	{
		Guard: "TestCollect_ControlPlaneOnClusterAsset", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/kubernetes.go",
		Old:  "\t\t\tkubeSystemPods = pods\n",
		New:  "\t\t\tkubeSystemPods = nil\n",
		Why:  "the mirror pods never reach the control-plane reader, so every self-managed cluster's flag controls go silently unknown",
	},
	{
		Guard: "TestControlPlaneSignals_AuditStdoutAndGarbage", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/controlplane.go",
		Old:  "(!strings.HasPrefix(rest[i+1], \"-\") || rest[i+1] == \"-\")",
		New:  "!strings.HasPrefix(rest[i+1], \"-\")",
		Why:  "an audit log path of - (stdout) parses as a bare boolean flag, recording audit_log_path=true",
	},
	{
		Guard: "TestControlPlaneSignals_Unknown", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/controlplane.go",
		Old:  "if _, cfg := flags[\"config\"]; !cfg {\n\t\t\tr.boolean(\"profiling\", \"profiling\", true)",
		New:  "if true {\n\t\t\tr.boolean(\"profiling\", \"profiling\", true)",
		Why:  "kube-scheduler's --profiling is graded although --config makes the scheduler ignore it",
	},
	{
		Guard: "TestNodePostureChartPosture", Pkg: "./internal/collect/kubernetes",
		File: "deploy/helm-chart/graph/templates/node-posture.yaml",
		Old:  "      automountServiceAccountToken: false\n",
		New:  "      automountServiceAccountToken: true\n",
		Why:  "the host-mounting reader gets a Kubernetes token, so a compromise of it reaches the API as well as the node's files",
	},
	{
		Guard: "TestNodePostureChartRolesAreInterpreted", Pkg: "./internal/collect/kubernetes",
		File: "deploy/helm-chart/graph/values.yaml",
		Old:  "        container: files\n        roles:\n          - { role: kubelet_kubeconfig, kind: stat, file: kubelet.conf }",
		New:  "        container: kubelet\n        roles:\n          - { role: kubelet_kubeconfig, kind: stat, file: kubelet.conf }",
		Why:  "/etc/kubernetes is mounted into the uid-0 container, which can then read the node's 600 credentials and CA keys",
	},
	{
		Guard: "TestNodePostureChartRolesAreInterpreted", Pkg: "./internal/collect/kubernetes",
		File: "deploy/helm-chart/graph/values.yaml",
		Old:  "        container: files\n        roles:\n          - { role: kubelet_flags_defaults, kind: read, file: kubelet }",
		New:  "        container: kubelet\n        roles:\n          - { role: kubelet_flags_defaults, kind: read, file: kubelet }",
		Why:  "/etc/default is mounted into the uid-0 container, which can then read root-owned files there such as docker's proxy credentials",
	},
	{
		Guard: "TestFileSettings_MissingKubeletUnitIsUnknown", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/nodeposture_files.go",
		Old:  "\t\"kube_proxy_kubeconfig\": true, \"kubelet_config\": true,\n",
		New:  "\t\"kube_proxy_kubeconfig\": true, \"kubelet_config\": true, \"kubelet_service\": true,\n",
		Why:  "a kubelet unit the chart's path does not find reads as absent, which 4.1.1/4.1.2 pass",
	},
	{
		Guard: "TestCollect_NodePosturePartialCoverageIsUnknown", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/nodeposture.go",
		Old:  "if desired == 0 || len(reports) < desired {",
		New:  "if desired == 0 {",
		Why:  "the nodes the reader did report stand in for all of them, so an unreported failing node reads as a clean cluster",
	},
	{
		Guard: "TestCollect_NodePostureIgnoresImpostors", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/nodeposture.go",
		Old:  "return o.UID == ds.UID && o.Controller != nil && *o.Controller",
		New:  "return o.Controller != nil && *o.Controller",
		Why:  "any controller-owned pod in graph's namespace is read as the reader, so its log decides every node control",
	},
	{
		Guard: "TestNodeSettings_Unknown", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/nodeposture_files.go",
		Old:  "\t\tcase !f.Exists:\n\t\t\tif !optionalRoles[f.Role] {\n\t\t\t\tg.unknown = true\n\t\t\t}\n",
		New:  "\t\tcase !f.Exists:\n",
		Why:  "a kubeconfig the chart's path does not find reads as absent, which the file controls pass: a profile mismatch hides every file",
	},
	{
		Guard: "TestNodeSettings_DefaultKubeadmWorker", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/nodeposture_kubelet.go",
		Old:  "\tif d == 0 {\n\t\treturn defaultStreamingIdleTimeout, true\n\t}\n",
		New:  "",
		Why:  "kubeadm's 0s placeholder reads as a disabled idle timeout, a false 4.2.5 finding on every kubeadm node",
	},
	{
		Guard: "TestNodeChecks_ManagedFileLimit", Pkg: "./internal/checks",
		File: "internal/checks/k8s_node_files.go",
		Old:  "\tcase \"aws\", \"gcp\", \"azure\":\n",
		New:  "\tcase \"aws\", \"gcp\", \"azure\", \"\":\n",
		Why:  "a self-managed cluster is graded on EKS's 644, so a 644 kubelet config passes CIS Kubernetes 4.1.9 which demands 600",
	},
	{
		Guard: "TestNamespacePSA_PolicyEngineEvidence", Pkg: "./internal/checks",
		File: "internal/checks/k8s_namespace_policy.go",
		Old:  "if level == \"\" && a.Metadata[\"pod_security_engine\"] != \"\" {",
		New:  "if level == \"\" && a.Metadata[\"cluster_policy_engines\"] != \"\" {",
		Why:  "an installed engine with no policies, or Audit-only ones, reads as enforcing pod security and the namespace goes clean",
	},
	{
		Guard: "TestPodSecurityCoverage", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/admission_coverage.go",
		Old:  "if !strings.EqualFold(firstNonEmpty(action, specAction), \"enforce\") {",
		New:  "if firstNonEmpty(action, specAction) == \"\\x00\" {",
		Why:  "a Kyverno podSecurity rule in Audit, which admits everything, is counted as enforcing pod security",
	},
	{
		Guard: "TestPodSecurityCoverage", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/admission_coverage.go",
		Old:  "if action != \"\" && action != \"deny\" {",
		New:  "if action == \"\\x00\" {",
		Why:  "a Gatekeeper constraint in dryrun or warn is counted as enforcing pod security",
	},
	{
		Guard: "TestPolicyEngineChartRBACMatchesReads", Pkg: "./internal/collect/kubernetes",
		File: "deploy/helm-chart/graph/templates/policy-engine-rbac.yaml",
		Old:  "      - k8spspseccomp\n",
		New:  "",
		Why:  "a constraint kind the collector reads is not granted, so the read is forbidden and every namespace falls back to Info",
	},
	{
		Guard: "TestDecodeClusters_ExplicitPoolOptOutAndMissingZones", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/gke_posture.go",
		Old:  "\t\t\tif v, ok := explicitPrivate[p.Name]; ok {\n\t\t\t\treturn !v, true\n\t\t\t}\n",
		New:  "",
		Why:  "a node pool that opts out of private nodes on a private cluster reads as private, hiding nodes with external IPs",
	},
	{
		Guard: "TestCollectLoadBalancing", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/loadbalancing.go",
		Old:  "\tif !found {\n\t\treturn false, \"\", false\n\t}",
		New:  "\tif !found {\n\t\treturn false, \"\", true\n\t}",
		Why:  "an SSL policy that could not be read is graded strong, so a weak TLS proxy goes silent whenever the policy listing fails",
	},
	{
		Guard: "TestFilterCovers", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/logfilter.go",
		Old:  "\t\treturn !ok || !strings.EqualFold(v, x.value)\n",
		New:  "\t\treturn ok && strings.EqualFold(v, x.value)\n",
		Why:  "a negated log filter (methodName != X) matches the change it excludes and counts as the CIS change alert",
	},
	{
		Guard: "TestFilterCovers", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/logfilter.go",
		Old:  "\t\tleft = andExpr{left, right}\n",
		New:  "\t\tleft = orExpr{left, right}\n",
		Why:  "a filter AND-ing a narrowing clause (severity>=ERROR, one project) onto the CIS filter reads as covering every change",
	},
	{
		Guard: "TestCollectLoggingSettings_DeniedOptionalReadsAreNotPartial", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/target.go",
		Old:  "\tif deniedErr(ctx, err) {\n",
		New:  "\tif false && deniedErr(ctx, err) {\n",
		Why:  "a project-scoped deployment without organization grants goes partial every sweep, stopping deletion reconciliation for every asset type",
	},
	{
		Guard: "TestAnnotateIAPBypass", Pkg: "./internal/collect/gcp",
		File: "internal/collect/gcp/posture_join.go",
		Old:  "\t\tunknown := !firewallsKnown\n",
		New:  "\t\tunknown := false\n",
		Why:  "with the firewall listing failed, an IAP backend reads as reachable only through Google's proxies — a clean answer from no data",
	},
	{
		Guard: "TestGCEDefaultSAChecksExemptGKENodes", Pkg: "./internal/checks",
		File: "internal/checks/cspm_extra.go",
		Old:  "return gceDefaultSA(a) && !gceDefaultSAFullScope(a) && !gkeNodeGraded(a)",
		New:  "return gceDefaultSA(a) && !gceDefaultSAFullScope(a)",
		Why:  "every GKE node VM repeats the node pool's default-service-account finding, one per node instead of one per cluster",
	},
	{
		Guard: "TestGCEDefaultSAChecksExemptGKENodes", Pkg: "./internal/checks",
		File: "internal/checks/gcp_compute.go",
		Old:  "return gkeNode(a) && a.Metadata[\"gke_node_pool_graded\"] == \"true\"",
		New:  "return gkeNode(a)",
		Why:  "a GKE node whose cluster listing failed is silenced by its label alone, so a default-SA node with full scope goes unreported",
	},
	{
		Guard: "TestKMSRotationGradesOnlyRotatableKeys", Pkg: "./internal/checks",
		File: "internal/checks/gcp_kms_apikeys.go",
		Old:  "return a.Metadata[\"purpose\"] == \"ENCRYPT_DECRYPT\" && ",
		New:  "return ",
		Why:  "asymmetric signing keys, which cannot rotate automatically, fire the 90-day rotation finding they can never satisfy",
	},
	{
		Guard: "TestStampRDSParameterFacts", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/rds_parameters.go",
		Old:  "\t\t\tv, present := params[s.name]\n\t\t\tif !present {\n\t\t\t\tcontinue // the engine version has no such parameter\n\t\t\t}\n",
		New:  "\t\t\tv := params[s.name]\n",
		Why:  "a parameter group that was never read, or an engine version without the parameter, is stamped with the insecure default and graded as a TLS finding",
	},
	{
		Guard: "TestAuroraMySQLAuditFindingsFireOnce", Pkg: "./internal/checks",
		File: "internal/checks/aws_rds_clusters.go",
		Old:  " && !auroraServerlessV1(a) && !auroraMySQLAuditDisabled(a)\n",
		New:  " && !auroraServerlessV1(a)\n",
		Why:  "a default Aurora MySQL cluster raises two findings — auditing off and audit log not exported — for one root cause",
	},
	{
		Guard: "TestRDSNotEncryptedHandsMembersToTheirCluster", Pkg: "./internal/checks",
		File: "internal/checks/hygiene.go",
		Old:  "return a.Metadata[\"storage_encrypted\"] == \"false\" && !rdsClusterMember(a)\n",
		New:  "return a.Metadata[\"storage_encrypted\"] == \"false\"\n",
		Why:  "an unencrypted Aurora cluster is reported once per member instance on top of the cluster finding",
	},
	{
		Guard: "TestOpenSearchExposureTiers", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/opensearch.go",
		Old:  "	case policyOpen && !fgacGates:\n",
		New:  "	case policyOpen:\n",
		Why:  "a public domain whose open policy is still authenticated by fine-grained access control is graded confirmed-public Critical",
	},
	{
		Guard: "TestOpenSearchDescribesInBatchesAndFailsWhole", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/opensearch.go",
		Old:  "			return nil, fmt.Errorf(\"collectOpenSearchDomains: describe: %w\", err)\n",
		New:  "			continue\n",
		Why:  "a throttled describe batch silently drops up to five domains and the region's listing still reads as complete",
	},
	{
		Guard: "TestOpenSearchAuditLogsStepAsideWithoutFGAC", Pkg: "./internal/checks",
		File: "internal/checks/aws_opensearch.go",
		Old:  "		return a.Metadata[\"audit_logs_enabled\"] == \"false\" && a.Metadata[\"fine_grained_access_control\"] == \"true\"\n",
		New:  "		return a.Metadata[\"audit_logs_enabled\"] == \"false\"\n",
		Why:  "a domain without fine-grained access control gets two findings for one root cause: audit logs cannot exist without FGAC",
	},
	{
		Guard: "TestElastiCacheGroupNodesStepAsideForTheGroup", Pkg: "./internal/checks",
		File: "internal/checks/aws_elasticache.go",
		Old:  "{ return observedNone(a, \"replication_group_id\") }",
		New:  "{ return a.Metadata[\"replication_group_id\"] == \"\" }",
		Why:  "a cache node whose group membership was never read is graded standalone, duplicating its replication group's finding",
	},
	{
		Guard: "TestDMSEndpointSSLGradesOnlySslModeEngines", Pkg: "./internal/checks",
		File: "internal/checks/aws_dms.go",
		Old:  "slices.Contains(dmsSSLModeEngines, a.Metadata[\"engine\"])\n",
		New:  "slices.Contains(dmsSSLModeEngines, a.Metadata[\"engine\"]) || a.Metadata[\"ssl_mode\"] == \"none\"\n",
		Why:  "S3, DynamoDB, Kinesis and other HTTPS-API endpoints, whose SslMode is none by construction, are reported as unencrypted",
	},
	{
		Guard: "TestCollectMSKClusters", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/msk.go",
		Old:  "strconv.FormatBool(eit.InCluster == nil || *eit.InCluster)",
		New:  "strconv.FormatBool(awssdk.ToBool(eit.InCluster))",
		Why:  "a cluster that omits InCluster (the API default, encrypted) is reported as replicating in plaintext",
	},
	{
		Guard: "TestCollectEFS", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/efs.go",
		Old:  "			case known && ok:\n",
		New:  "			case known:\n",
		Why:  "a file system whose automatic-backup setting was never read is reported as in no backup plan",
	},
	{
		Guard: "TestBackupRuleAssigns", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/backup_selection.go",
		Old:  "	case !ok:\n		return tristateUnknown\n",
		New:  "	case !ok:\n		return tristateYes\n",
		Why:  "an unread EFS opt-in is taken as opted in, so a service-wide backup selection is credited with covering file systems it may skip",
	},
	{
		Guard: "TestEFSBackupChecksFireOncePerRootCause", Pkg: "./internal/checks",
		File: "internal/checks/aws_efs_fsx.go",
		Old:  "efsAutomaticBackupsOff(a) && a.Metadata[\"in_backup_plan\"] != \"false\"",
		New:  "efsAutomaticBackupsOff(a)",
		Why:  "a file system no backup plan covers carries two findings for one root cause",
	},
	// ── Redshift posture ────────────────────────────────────────────────
	{
		Guard: "TestStampRedshiftPortWorldOpen", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/redshift.go",
		Old:  "\t\t\tif !parsed {\n\t\t\t\tknown = false\n",
		New:  "\t\t\tif !parsed {\n\t\t\t\t_ = known\n",
		Why:  "a security group whose ingress could not be parsed is graded port-closed, closing a Redshift.15 finding on unreadable evidence",
	},
	{
		Guard: "TestRedshiftClustersPostureAndSubReads", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/redshift.go",
		Old:  "\t\tif v != nil {\n\t\t\tmeta[k] = strconv.FormatBool(*v)\n\t\t}\n",
		New:  "\t\tmeta[k] = strconv.FormatBool(awssdk.ToBool(v))\n",
		Why:  "a field DescribeClusters omitted reads as false, minting unencrypted / no-upgrade findings out of a sparse response",
	},
	{
		Guard: "TestRedshiftPublicAndWorldOpenIsOneFinding", Pkg: "./internal/checks",
		File: "internal/checks/aws_redshift.go",
		Old:  "\t\treturn a.Metadata[\"publicly_accessible\"] == \"true\" && a.Metadata[\"port_world_open\"] != \"true\"\n",
		New:  "\t\treturn a.Metadata[\"publicly_accessible\"] == \"true\"\n",
		Why:  "a public cluster with a world-open port is reported twice for one root cause",
	},
	// ── S3 exposure split ───────────────────────────────────────────────
	{
		Guard: "TestS3PublicFindingsOncePerRootCause", Pkg: "./internal/checks",
		File: "internal/checks/cis.go",
		Old:  "\t\tif s3PublicDataGrant(a) {\n",
		New:  "\t\tif false && s3PublicDataGrant(a) {\n",
		Why:  "a publicly readable bucket is reported by both aws-s3-public-read and aws-s3-public-bucket for one grant",
	},
	{
		Guard: "TestCollectS3Buckets_PublicReadWriteSplit", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/s3.go",
		Old:  "\tknown := policyKnown && (ignore || acl.aclObserved)\n",
		New:  "\tknown := policyKnown\n",
		Why:  "an unread bucket ACL is graded as granting nothing, writing public_read=false and closing a public-read finding on a permission gap",
	},
	{
		Guard: "TestRootMFAChecks", Pkg: "./internal/checks",
		File: "internal/checks/cspm_expanded.go",
		Old:  "a.Metadata[\"console_access\"] != \"false\" && a.Metadata[\"mfa_enabled\"] == \"false\"",
		New:  "a.Metadata[\"console_access\"] == \"true\" && a.Metadata[\"mfa_enabled\"] == \"false\"",
		Why:  "a root account without MFA goes silent whenever the credential report does not say whether root has a password (a root row reading not_supported)",
	},
	{
		Guard: "TestKMSRotationGradesOnlyRotatableAWSKeys", Pkg: "./internal/checks",
		File: "internal/checks/cspm_expanded.go",
		Old:  "a.Metadata[\"key_state\"] == \"Enabled\" && awsKMSRotationGraded(a) && ",
		New:  "a.Metadata[\"key_state\"] == \"Enabled\" && ",
		Why:  "asymmetric, HMAC, imported-material and custom-key-store keys are reported for a rotation AWS cannot turn on",
	},
	{
		Guard: "TestKMSRotationGradesOnlyRotatableAWSKeys", Pkg: "./internal/checks",
		File: "internal/checks/cspm_expanded.go",
		Old:  " &&\n\t\t(observedNone(a, \"multi_region_key_type\") || a.Metadata[\"multi_region_key_type\"] == \"PRIMARY\")",
		New:  "",
		Why:  "every replica of an unrotated multi-Region key gets its own finding, whose fix cannot be applied on a replica",
	},
	{
		Guard: "TestServiceLBScheme_LoadBalancerClass", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/service.go",
		Old:  "\tif awsNLBControllerManaged(svc) {\n\t\treturn awsNLBControllerScheme(svc)\n\t}\n",
		New:  "",
		Why:  "NLBs from the AWS Load Balancer Controller or EKS Auto Mode annotated internal are reported as public load balancers and exposure edges",
	},
	{
		Guard: "TestServiceLBScheme_LoadBalancerClass", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/service.go",
		Old:  "\treturn schemeUnstated\n",
		New:  "\treturn schemeInternal\n",
		Why:  "a controller NLB with no scheme annotation is read as internal and its address dropped, though an existing NLB's scheme or the controller's default can make it internet-facing",
	},
	{
		Guard: "TestServiceAsset_SourceRanges", Pkg: "./internal/collect/kubernetes",
		File: "internal/collect/kubernetes/service.go",
		Old:  "\tif len(raw) == 0 && !isAutoModeNLB(svc) {\n",
		New:  "\tif len(raw) == 0 {\n",
		Why:  "an EKS Auto Mode NLB limited only by the legacy source-ranges annotation, which Auto Mode ignores, is downgraded from world-open",
	},
	{
		Guard: "TestK8sServicePublicLoadBalancer", Pkg: "./internal/checks",
		File: "internal/checks/k8s_workload.go",
		Old:  "\t\tif a.Metadata[\"scheme_assumed\"] == \"true\" || a.Metadata[\"source_restricted\"] == \"true\" {\n",
		New:  "\t\tif a.Metadata[\"source_restricted\"] == \"true\" {\n",
		Why:  "a public LoadBalancer whose scheme an AWS controller chose unseen is reported at High as an observed internet-facing load balancer",
	},
	{
		Guard: "TestK8sServiceTargets_SourceRestrictedServiceIsPossible", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/k8s.go",
		Old:  "\t\treturn asset.PublicAccessPossible\n",
		New:  "\t\treturn asset.PublicAccessConfirmed\n",
		Why:  "a LoadBalancer limited by loadBalancerSourceRanges or on an unstated scheme is drawn as confirmed open to the whole internet",
	},
	{
		Guard: "TestK8sServiceTargets_SourceRestrictedServiceIsPossible", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/k8s.go",
		Old:  "\t\t\tcase betterExposure(e, current):\n",
		New:  "\t\t\tcase false && betterExposure(e, current):\n",
		Why:  "a workload a world-open and a restricted LoadBalancer both select keeps whichever exposure edge was read first, so it can persist as possible and flap between sweeps",
	},
	// ── VM disk scan (agentless, opt-in snapshot reads) ─────────────────
	{
		Guard: "TestDegradedIsUnknown", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old:  "\tif err := lfs.Fault(); err != nil {\n",
		New:  "\tif err := lfs.Fault(); err != nil && false {\n",
		Why: "a disk part that failed to read (unreadable blocks, a hostile size, a cancelled context) is reported " +
			"as a good inventory of whatever the parsers saw, so a half-read disk reads as clean",
	},
	{
		Guard: "TestDegradedIsUnknown_UnreadableBlocks", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old:  "\tif err := lfs.Fault(); err != nil {\n",
		New:  "\tif err := lfs.Fault(); err != nil && false {\n",
		Why: "a disk part that failed to read (unreadable blocks, a hostile size, a cancelled context) is reported " +
			"as a good inventory of whatever the parsers saw, so a half-read disk reads as clean",
	},
	{
		Guard: "TestScanDisk_XFSDegradedIsUnknown", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old:  "\tif err := lfs.Fault(); err != nil {\n",
		New:  "\tif err := lfs.Fault(); err != nil && false {\n",
		Why: "a disk part that failed to read (unreadable blocks, a hostile size, a cancelled context) is reported " +
			"as a good inventory of whatever the parsers saw, so a half-read disk reads as clean",
	},
	{
		Guard: "TestScanDisk_ContextCancelled", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old: "\tif err := ctx.Err(); err != nil {\n" +
			"\t\treturn DiskResult{}, fmt.Errorf(\"ScanDisk: %w\", err)\n",
		New: "\tif err := ctx.Err(); err != nil && false {\n" +
			"\t\treturn DiskResult{}, fmt.Errorf(\"ScanDisk: %w\", err)\n",
		Why: "a cancelled scan reports a read-error gap instead of the context error, so a job that was told to " +
			"stop records a disk as unreadable",
	},
	{
		Guard: "TestScanDisk_HostileSizesStayBounded", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/limitedfs.go",
		Old:  "\tif size > l.maxFile {\n",
		New:  "\tif size > l.maxFile && false {\n",
		Why:  "a file claiming 2^45 bytes passes the per-file cap, so a hostile filesystem decides how much the scanner reads",
	},
	{
		Guard: "TestScanDisk_LanguageManifestsAreNeverRead", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old:  "InventoryKnown: true, LanguageGap: true}\n",
		New:  "InventoryKnown: true, LanguageGap: false}\n",
		Why: "a disk inventory stops declaring that language manifests were never walked, so an OS-only inventory " +
			"reads as complete application coverage",
	},
	{
		Guard: "TestScanDisk_ContentsFindsSecretsAndSkipsSystemTrees", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/contents.go",
		Old:  "if contentSkipDirs[p] {",
		New:  "if false {",
		Why:  "the walk enters the OS's own binary and library trees, so one disk costs the whole read budget on files no workload owns",
	},
	{
		Guard: "TestScanDisk_ContentsReadsLanguagePackages", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/contents.go",
		Old:  "lang.read(p, k.ino, mode, size)\n",
		New:  "\n",
		Why:  "the walk never reads application manifests, so a VM reads as having no vulnerable application dependencies when none were looked at",
	},
	{
		Guard: "TestScanDisk_ContentsListsDockerImages", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/contents.go",
		Old:  "images, imageGap := readDockerImages(ctx, raw)\n",
		New:  "var images []ContainerImage\n\tvar imageGap string\n",
		Why:  "the scan never reads the engine's image list, so a VM running vulnerable containers reads as running none",
	},
	{
		Guard: "TestScanDisk_ContentsMatchesMalwareHash", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/contents.go",
		Old:  "\t\t\tcase modeReg:\n",
		New:  "\t\t\tcase modeLink:\n",
		Why:  "the walk hands no regular file to the scanner, so a disk full of malware and credentials reads as having none",
	},
	{
		Guard: "TestScanDisk_ContentsNotRequestedIsUnknown", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old:  "InventoryKnown: true, LanguageGap: true}\n",
		New:  "InventoryKnown: true, LanguageGap: true, Contents: &ContentResult{Complete: true}}\n",
		Why:  "a disk whose files were never read reports a complete, empty walk, so unread reads as clean",
	},
	{
		Guard: "TestScanDisk_ContentsOverFileBoundIsIncomplete", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/contents.go",
		Old:  "return ContentResult{Hits: res.Hits, Complete: res.Complete,",
		New:  "return ContentResult{Hits: res.Hits, Complete: true,",
		Why:  "a walk that stopped at a bound reports itself complete, so an empty hit list reads as a clean disk",
	},
	{
		Guard: "TestScanDisk_Layouts", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old: "\tcase errors.Is(err, part.ErrNoTable):\n" +
			"\t\treturn []candidate{{0, size}}\n",
		New: "\tcase errors.Is(err, part.ErrNoTable):\n" +
			"\t\treturn nil\n",
		Why: "a bare filesystem with no partition table (the common cloud root volume) yields no candidates and is " +
			"never scanned",
	},
	{
		Guard: "TestScanDisk_XFSRoots", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old:  "bytes.HasPrefix(head, []byte(\"XFSB\"))",
		New:  "bytes.HasPrefix(head, []byte(\"XFSX\"))",
		Why: "an XFS root is handed to the ext4 reader, fails as not-ext4 and is reported unsupported, so every " +
			"RHEL-family disk is a permanent gap",
	},
	{
		Guard: "TestScanDisk_PackageManagers", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/limitedfs.go",
		Old:  "return dir == \"var/lib/rpm\" || dir == \"usr/lib/sysimage/rpm\" || dir == dpkgStatusDir",
		New:  "return dir == \"var/lib/rpm\" || dir == \"usr/lib/sysimage/rpm\"",
		Why: "the files inside the dpkg status.d directory are not allowlisted, so a distroless image's package " +
			"database lists but cannot be read",
	},
	{
		Guard: "TestScanDisk_PartialGoodRootBeatsUnreadableNeighbour", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/scan.go",
		Old:  "\t\tif res, ok := st.scan(ctx, br, c, lim); ok {\n",
		New:  "\t\tif res, ok := st.scan(ctx, br, c, lim); ok || true {\n",
		Why: "the first partition that is not the root ends the scan, so a junk or boot partition ahead of the " +
			"root hides a readable inventory",
	},
	{
		Guard: "TestSnapshotMutationAllowlist", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/awsdisk/provider.go",
		Old:  "func hasTag(tags []ec2types.Tag, key string) bool {\n",
		New: "func hasTag(tags []ec2types.Tag, key string) bool {\n" +
			"\t(struct{ CreateSnapshot func() }{func() {}}).CreateSnapshot()\n",
		Why: "a read-only provider package calls a snapshot-creating method, so cloud state changes outside the " +
			"snapshotter chokepoint with no opt-in",
	},
	{
		Guard: "TestMutatingClientsOnlyInSnapshotter", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/awsdisk/provider.go",
		Old:  "// Clients are the per-region clients for one provider call.\n",
		New: "type snapshotCreator interface {\n" +
			"\tCreateSnapshot(ctx context.Context)\n" +
			"}\n" +
			"\n" +
			"// Clients are the per-region clients for one provider call.\n",
		Why: "a read-only provider interface declares a mutating method, so a client that can create snapshots " +
			"satisfies it and the read path holds write authority",
	},
	{
		Guard: "TestMutatingClientsOnlyInSnapshotter", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/awsdisk/provider.go",
		Old:  "// Clients are the per-region clients for one provider call.\n",
		New: "var _ *ec2.Client\n" +
			"\n" +
			"// Clients are the per-region clients for one provider call.\n",
		Why: "a concrete ec2.Client, which can create and delete snapshots, is named outside the snapshotter package",
	},
	{
		Guard: "TestJobsNeverImportCloudMutators", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old:  "\t\"github.com/riverqueue/river\"\n",
		New: "\t_ \"github.com/aws/aws-sdk-go-v2/service/ec2\"\n" +
			"\t\"github.com/riverqueue/river\"\n",
		Why: "a job imports the EC2 client, so cloud mutation can be built inside a River worker instead of only " +
			"in cmd/graph behind the snapshotter",
	},
	{
		Guard: "TestCreateTaggedProbesThenCreatesWithTagAtCreation", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/aws.go",
		Old:  "\t\t\tTags:         []ec2types.Tag{{Key: aws.String(diskscan.TagKey), Value: aws.String(runID)}},\n",
		New:  "\t\t\tTags:         nil,\n",
		Why: "a snapshot is created without the vulngraph-disk-scan tag, so the delete guard refuses to remove it " +
			"and it lingers, billed, until a person finds it",
	},
	{
		Guard: "TestDeleteOnlyTaggedSnapshots", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/aws.go",
		Old:  "\tif !live[0].Ephemeral {\n",
		New:  "\tif false {\n",
		Why: "a snapshot whose live tags do not show Vulngraph created it is deleted anyway, so the disk-scan role " +
			"can destroy a customer's own backup",
	},
	{
		Guard: "TestCreateTaggedDryRunDenied", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/aws.go",
		Old:  "\tprobe.DryRun = aws.Bool(true)\n",
		New:  "\tprobe.DryRun = aws.Bool(false)\n",
		Why: "the permission probe really creates a snapshot, so a denied-permission connector is not detected and " +
			"a real create runs before the check",
	},
	{
		Guard: "TestAzure_RequiresValidOptIn", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/azure.go",
		Old:  "\tif !optIn.Valid() || optIn.Role() != a.optIn.Role() {\n",
		New:  "\tif false {\n",
		Why: "an Azure snapshot call proceeds on a zero or foreign opt-in, so any holder of the snapshotter can " +
			"mutate cloud state",
	},
	{
		Guard: "TestAzure_CreateTagged", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/azure.go",
		Old:  "\t\tTags:     map[string]*string{diskscan.TagKey: &runID},\n",
		New:  "\t\tTags:     nil,\n",
		Why:  "an Azure snapshot is created untagged, so the delete guard refuses it and the sweeper never lists it",
	},
	{
		Guard: "TestAzure_DeleteTagged", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/azure.go",
		Old:  "\tif _, ok := live.Tags[diskscan.TagKey]; !ok {\n",
		New:  "\tif _, ok := live.Tags[diskscan.TagKey]; !ok && false {\n",
		Why: "an Azure snapshot without the vulngraph-disk-scan tag is deleted, so the disk-scan principal can " +
			"destroy a customer's own snapshot",
	},
	{
		Guard: "TestAzure_GrantRead_RevokedOnEveryErrorPath", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/azure_read.go",
		Old:  "\t\t\tr.revokeQuietly(ctx, rg, name)\n",
		New:  "\t\t\t_, _ = rg, name\n",
		Why:  "a failed read grant is not revoked, so a SAS URL to a customer's disk outlives the scan that asked for it",
	},
	{
		Guard: "TestAzure_DeleteTagged_RefusesOtherResourceGroup", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/azure.go",
		Old:  "\tif !strings.EqualFold(id.ResourceGroupName, a.rg) {\n",
		New:  "\tif false {\n",
		Why: "a snapshot id in another resource group is deleted or granted, so the disk-scan principal acts " +
			"outside the group it was scoped to",
	},
	{
		Guard: "TestAuthorizeRead", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/contracts.go",
		Old:  "\tif grant.Mode != ModeExistingSnapshots && grant.Mode != ModeCreateSnapshots {\n",
		New:  "\tif false {\n",
		Why: "a connector whose disk-scan mode is off, or unknown, gets a read opt-in, so Azure snapshots are " +
			"read with no standing approval",
	},
	{
		Guard: "TestAuthorizeRead", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/contracts.go",
		Old: "\tif slices.Contains(grant.OtherRoles, grant.DiskScanRole) {\n" +
			"\t\treturn ReadOptIn{}, fmt.Errorf(\"AuthorizeRead:",
		New: "\tif false && slices.Contains(grant.OtherRoles, grant.DiskScanRole) {\n" +
			"\t\treturn ReadOptIn{}, fmt.Errorf(\"AuthorizeRead:",
		Why: "the read grant is authorized for a principal that is also the collection or execute principal, so " +
			"the SAS authority rides on a role with other grants",
	},
	{
		Guard: "TestAzure_ReadRequiresValidReadOptIn", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/azure_read.go",
		Old:  "\tif !readIn.Valid() || readIn.Principal() != r.principal {\n",
		New:  "\tif false {\n",
		Why: "an Azure read grant or revoke proceeds on a zero or foreign read opt-in, so any holder of the " +
			"snapshotter can open a SAS on a customer's disk",
	},
	{
		Guard: "TestAzureReader_ReadsAcrossResourceGroupsOfItsSubscription", Pkg: "./internal/scanner/diskscan/snapshotter",
		File: "internal/scanner/diskscan/snapshotter/azure_read.go",
		Old:  "\tif r.sub != \"\" && !strings.EqualFold(id.SubscriptionID, r.sub) {\n",
		New:  "\tif r.sub != \"\" && !strings.EqualFold(id.SubscriptionID, r.sub) && false {\n",
		Why: "a read grant is made on a snapshot in another subscription, so the principal's SAS authority leaves " +
			"the connector's own subscription",
	},
	{
		Guard: "TestSetDiskScanMode_Refusals", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_diskscan.go",
		Old:  "\tcase diskscan.DiskScanModeExistingSnapshots:\n\t\treturn t == TypeAzure\n",
		New:  "\tcase diskscan.DiskScanModeExistingSnapshots:\n\t\treturn false\n",
		Why: "Azure existing_snapshots is enabled with no disk-scan principal, so its SAS grants would use the " +
			"collection principal",
	},
	{
		Guard: "TestVolume_ReadOptInHoldsInBothModesAndNeverCreates", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old:  "\tcase rerr == nil:\n\t\tv.readIn = readIn\n",
		New:  "\tcase rerr == nil:\n\t\t_ = readIn\n",
		Why: "the volume job never mints the read opt-in, so Azure snapshots cannot be read in either mode and " +
			"every volume reads as permission_denied",
	},
	{
		Guard: "TestVolume_AzureExistingSnapshots_GrantIsRevokedOnEveryPath", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old:  "\tdefer v.release(ctx, snap)\n",
		New:  "\tdefer func() { _ = snap }()\n",
		Why: "a snapshot's read SAS is not revoked when a scan of an existing snapshot ends, so a URL to a " +
			"customer's disk outlives the scan",
	},
	{
		Guard: "TestReuseByDiff_ReleasesBaseGrant", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old:  "\tdefer v.release(ctx, others[baseIdx])\n",
		New:  "\t_ = others[baseIdx]\n",
		Why: "an incremental diff leaves the read SAS on the base snapshot live, so a URL to a customer's " +
			"disk outlives the scan",
	},
	{
		Guard: "TestVolume_ExpiredCredentialsAreAGapNeverARetryLoop", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old:  "\tif errors.Is(err, ErrDiskCredentialsExpired) {\n\t\t// The sealed credentials ran out mid-job.",
		New:  "\tif false {\n\t\t// The sealed credentials ran out mid-job.",
		Why: "a job whose sealed credentials expire mid-run returns the error, so River retries it with the same " +
			"dead credentials until attempts run out",
	},
	{
		Guard: "TestPlan_ARunStillInFlightIsNotPlannedAgain", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan.go",
		Old:  "\t\tif !run.Stale(cutoff) {\n\t\t\tbusy = true\n",
		New:  "\t\tif !run.Stale(cutoff) {\n\t\t\tbusy = false\n",
		Why: "a connector with a run in flight is planned again, so a second run's jobs queue behind the first " +
			"and start after their credentials have expired",
	},
	{
		Guard: "TestOpenRefusesExpiredAndForeignEnvelopes", Pkg: "./cmd/graph",
		File: "cmd/graph/diskscan_cloud.go",
		Old:  "\tif errors.Is(err, envelope.ErrExpired) {\n",
		New:  "\tif false {\n",
		Why: "an expired envelope is reported as a tampered one, so an expiry is recorded as read_error and the " +
			"plan treats it as an unreadable disk instead of reading the volume again at once",
	},
	{
		Guard: "TestAWSSessionPoliciesAreExactlyTheSnapshotActions", Pkg: "./cmd/graph",
		File: "cmd/graph/diskscan_aws.go",
		Old:  "`\"ec2:CreateSnapshot\",\"ec2:CreateTags\",\"ec2:DeleteSnapshot\"],\"Resource\":\"*\"}]}`",
		New:  "`\"ec2:CreateSnapshot\",\"ec2:CreateTags\",\"ec2:DeleteSnapshot\",\"ec2:ModifySnapshotAttribute\"],\"Resource\":\"*\"}]}`",
		Why: "the disk-scan session policy allows an action beyond create, tag and delete snapshot, so a " +
			"compromised scanner can share a snapshot with another account",
	},
	{
		Guard: "TestChartDiskScanOffMeansOff", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/secret.yaml",
		Old: "  {{- if .Values.config.diskScanEnabled }}\n" +
			"  # Seals disk-scan credentials for the scanner pod. Derived from secretKey, like\n" +
			"  # the graph engine RPC secret, so it reveals nothing about it: the whole 64-hex\n" +
			"  # SHA-256 digest, which the binary reads as the 32 key bytes. Set\n" +
			"  # secret.diskScanEnvelopeKey (base64 of 32 bytes) for an independent one.\n" +
			"  # Rendered only when disk scanning is on: off means no key exists at all.\n" +
			"  disk-scan-envelope-key: {{ default (printf \"disk-scan-envelope|%s\" .Values.secret.secretKey | sha256sum) .Values.secret.diskScanEnvelopeKey | quote }}\n" +
			"  {{- end }}\n",
		New: "  # Seals disk-scan credentials for the scanner pod. Derived from secretKey, like\n" +
			"  # the graph engine RPC secret, so it reveals nothing about it: the whole 64-hex\n" +
			"  # SHA-256 digest, which the binary reads as the 32 key bytes. Set\n" +
			"  # secret.diskScanEnvelopeKey (base64 of 32 bytes) for an independent one.\n" +
			"  # Rendered only when disk scanning is on: off means no key exists at all.\n" +
			"  disk-scan-envelope-key: {{ default (printf \"disk-scan-envelope|%s\" .Values.secret.secretKey | sha256sum) .Values.secret.diskScanEnvelopeKey | quote }}\n",
		Why: "the disk-scan envelope key is rendered into the Secret even with disk scanning off, so \"off\" still " +
			"leaves a credential-sealing key in the cluster",
	},
	{
		Guard: "TestChartDerivedEnvelopeKeyKeepsTheFullDigest", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/secret.yaml",
		Old:  "secretKey | sha256sum) .Values.secret.diskScanEnvelopeKey",
		New:  "secretKey | sha256sum | trunc 32 | b64enc) .Values.secret.diskScanEnvelopeKey",
		Why:  "the derived disk-scan envelope key keeps 32 hex characters of the digest, so it holds 128 bits instead of 256",
	},
	{
		Guard: "TestChartFrameworksDirOnlyWhenConfigured", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/deployment-serve.yaml",
		Old:  "{{- if .Values.config.frameworksConfigMap }}\n# serve-only: your own requirement frameworks",
		New:  "{{- if true }}\n# serve-only: your own requirement frameworks",
		Why:  "FRAMEWORKS_DIR rendered on serve with no ConfigMap configured, so serve would refuse to start on a directory that is not mounted",
	},
	{
		Guard: "TestDiskScanRoleIsTheSnapshotActionList", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-diskscan-role.yaml",
		Old:  "                    aws:ResourceTag/vulngraph-disk-scan: \"false\"\n",
		New:  "                    aws:ResourceTag/vulngraph-disk-scan: \"true\"\n",
		Why: "the disk-scan role may delete snapshots that do NOT carry the vulngraph-disk-scan tag, so it can " +
			"delete any snapshot in the account",
	},
	{
		Guard: "TestDiskScanReadIsOptIn", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-readonly-role.yaml",
		Old: "  GrantDiskScanRead:\n" +
			"    Type: String\n" +
			"    Default: \"false\"\n",
		New: "  GrantDiskScanRead:\n" +
			"    Type: String\n" +
			"    Default: \"true\"\n",
		Why: "the read-only role reads every snapshot (a whole disk, secrets included) unless the operator opts " +
			"out, instead of only when they opt in",
	},
	{
		Guard: "TestHubDiskScanRoleIsOptIn", Pkg: "./deploy/aws",
		File: "deploy/aws/graph-hub-role.yaml",
		Old: "  DiskScanRoleName:\n" +
			"    Type: String\n" +
			"    Default: \"\"\n",
		New: "  DiskScanRoleName:\n" +
			"    Type: String\n" +
			"    Default: \"graph-diskscan\"\n",
		Why: "the hub may assume the disk-scan role by default, so the snapshot-creating path exists in every " +
			"account that installs the hub without asking for it",
	},
	{
		Guard: "TestSetDiskScanMode_Refusals", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_diskscan.go",
		Old:  "\tif !actor.Admin || actor.ViaAPIKey {\n",
		New:  "\tif false {\n",
		Why: "a non-admin session or an API key changes a connector's disk-scan opt-in, which is the standing " +
			"approval for reading VM disks",
	},
	{
		Guard: "TestSetDiskScanMode_Refusals", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_diskscan.go",
		Old:  "\t\tif confirmation != DiskScanConfirmationFor(c.Type) {\n",
		New:  "\t\tif false {\n",
		Why: "disk scanning is enabled without the typed confirmation, so one stray request grants read access to " +
			"every VM disk",
	},
	{
		Guard: "TestSetDiskScanMode_Refusals", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_diskscan.go",
		Old:  "\t\tif diskScanRoleRequired(c.Type, mode) && role == \"\" {\n",
		New:  "\t\tif false {\n",
		Why: "create_snapshots is enabled with no disk-scan role, so snapshots would be created with the " +
			"collection role's credentials",
	},
	{
		Guard: "TestSetDiskScanMode_Refusals", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_diskscan.go",
		Old:  "\t\tif role != \"\" && slices.Contains(others, role) {\n",
		New:  "\t\tif role != \"\" && slices.Contains(others, role) && false {\n",
		Why: "the disk-scan role may equal the collection, read-only or execute role, so snapshot-creating " +
			"authority is added to a role with other grants",
	},
	{
		Guard: "TestSetDiskScanMode_IsAuditedWithBeforeAfterRoleActor", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service_diskscan.go",
		Old:  "\ts.record(ctx, AuditActionDiskScanChange, id, map[string]any{\n",
		New:  "\ts.record(ctx, AuditActionDiskScanChange+\"_unrecorded\", id, map[string]any{\n",
		Why: "a disk-scan opt-in change is written under a different audit action than connector.disk_scan_change, " +
			"so the change history an auditor queries is empty",
	},
	{
		Guard: "TestValidateResult_NeverCleanForUnreadableDisk", Pkg: "./internal/app/diskscan",
		File: "internal/app/diskscan/service.go",
		Old:  "\tif !slices.Contains(validGaps, r.Gap) {\n",
		New:  "\tif !slices.Contains(validGaps, r.Gap) && false {\n",
		Why: "an unknown inventory with no recognised gap is accepted, so an unreadable disk can be stored in a " +
			"form that reads as clean",
	},
	{
		Guard: "TestLatest", Pkg: "./internal/app/diskscan",
		File: "internal/app/diskscan/service.go",
		Old: "\t\tif r.Gap == GapNone {\n" +
			"\t\t\tr.Gap = GapReadError\n",
		New: "\t\tif false {\n" +
			"\t\t\tr.Gap = GapReadError\n",
		Why: "a stored row claiming neither a known inventory nor a gap is read back as clean instead of as a read error",
	},
	{
		Guard: "TestPackageInventoryKnown", Pkg: "./internal/app/asset",
		File: "internal/app/asset/domain.go",
		Old:  " || v == PackageInventoryDisk",
		New:  "",
		Why: "a VM whose packages came from a disk scan is not recognised as a known inventory, so its " +
			"runs_package edges read as unknown",
	},
	{
		Guard: "TestVolume_NoWriteCallWithoutAnOptIn", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old:  "\tgrant.DiskScanRole, grant.OtherRoles = access.Role, access.OtherRoles\n",
		New:  "",
		Why: "the sealed envelope's role identifiers never reach Authorize, so a disk-scan role equal to the " +
			"collection role still opts in to snapshot creation",
	},
	{
		Guard: "TestVolume_CreatePathRegistersIntentFirstAndAlwaysCleansUp", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old: "\tdefer func() { v.cleanup(ctx, sn, snap, intent.ID) }()\n" +
			"\n",
		New: "\n",
		Why: "a snapshot the job created is not deleted when the scan, the wait or the open fails, so a customer " +
			"disk copy lingers until the sweep finds it",
	},
	{
		Guard: "TestVolume_ExistingSnapshotIsReadAndNeverCreatesOne", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old: "\terr := v.w.svc.RecordPackages(ctx, diskscan.PackageSet{\n" +
			"\t\tAssetID: v.a.AssetID, VolumeRef: v.a.VolumeRef, RunID: v.a.RunID, SnapshotID: snap.ID,\n" +
			"\t\tEcosystem: ecosystem, Packages: pkgs, ObservedAt: observed,\n" +
			"\t})\n" +
			"\tif err != nil {\n" +
			"\t\treturn fmt.Errorf(\"recordKnown: %w\", err)\n" +
			"\t}\n" +
			"\tcveGap := pkginventory.CVEGap(ecosystem, pkginventory.HasSourceNames(pkgs), v.w.advisory, v.w.clock())\n" +
			"\tres := diskscan.VolumeResult{\n" +
			"\t\tSnapshotID: snap.ID, SnapshotSource: source, Encrypted: snap.Encrypted, InventoryKnown: true,\n" +
			"\t\tCVEMatchableKnown: cveGap == \"\", PackageCount: len(pkgs), ObservedAt: observed,\n" +
			"\t}\n" +
			"\tif err := v.record(ctx, res); err != nil {\n" +
			"\t\treturn fmt.Errorf(\"recordKnown: %w\", err)\n" +
			"\t}\n",
		New: "\tcveGap := pkginventory.CVEGap(ecosystem, pkginventory.HasSourceNames(pkgs), v.w.advisory, v.w.clock())\n" +
			"\tres := diskscan.VolumeResult{\n" +
			"\t\tSnapshotID: snap.ID, SnapshotSource: source, Encrypted: snap.Encrypted, InventoryKnown: true,\n" +
			"\t\tCVEMatchableKnown: cveGap == \"\", PackageCount: len(pkgs), ObservedAt: observed,\n" +
			"\t}\n" +
			"\tif err := v.record(ctx, res); err != nil {\n" +
			"\t\treturn fmt.Errorf(\"recordKnown: %w\", err)\n" +
			"\t}\n" +
			"\terr := v.w.svc.RecordPackages(ctx, diskscan.PackageSet{\n" +
			"\t\tAssetID: v.a.AssetID, VolumeRef: v.a.VolumeRef, RunID: v.a.RunID, SnapshotID: snap.ID,\n" +
			"\t\tEcosystem: ecosystem, Packages: pkgs, ObservedAt: observed,\n" +
			"\t})\n" +
			"\tif err != nil {\n" +
			"\t\treturn fmt.Errorf(\"recordKnown: %w\", err)\n" +
			"\t}\n",
		Why: "the result that says the inventory is known is stored before the packages it vouches for, so a crash " +
			"between the two leaves a known inventory with no packages",
	},
	{
		Guard: "TestSweep_DeletesOnlyExpiredTaggedSnapshots", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_sweep.go",
		Old:  "\t\tif !snap.Ephemeral || snap.CreatedAt.IsZero()",
		New:  "\t\tif snap.CreatedAt.IsZero()",
		Why:  "the sweep deletes an old snapshot without the Vulngraph tag, so it removes a customer's own backup",
	},
	{
		Guard: "TestOverlay_Precedence", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_diskscan.go",
		Old:  "\tif asset.PackageInventoryKnown(meta) && !best.ObservedAt.UTC().Truncate(24*time.Hour).After(observedOn(meta)) {\n",
		New:  "\tif false {\n",
		Why: "a disk inventory older than the one the agent or SSM already recorded overwrites it, so fresher " +
			"package evidence is replaced by staler",
	},
	{
		Guard: "TestScannerGrantsNameRealObjects",
		Pkg:   "./internal/migrate",
		File:  "internal/migrate/scanner.go",
		Old:   "\t\"GRANT SELECT ON disk_scan_connector_modes TO \" + ScannerRole,\n",
		New:   "\t\"GRANT SELECT ON disk_scan_connector_modes, connectors TO \" + ScannerRole,\n",
		Why:   "The disk reader needs its connector-mode view, without access to connector credentials.",
	},
	{
		Guard: "TestByoaCannotMarkClean", Pkg: "./internal/app/pkginv",
		File: "internal/app/pkginv/verdict.go",
		Old:  "\tcase !s.Complete:\n",
		New:  "\tcase false:\n",
		Why: "a bring-your-own-agent submission that says complete=false is believed anyway, so a partial package " +
			"list reads as a full inventory",
	},
	{
		Guard: "TestByoaCannotMarkClean", Pkg: "./internal/app/pkginv",
		File: "internal/app/pkginv/verdict.go",
		Old:  "\tcase now.Sub(s.ObservedAt) > FreshFor:\n",
		New:  "\tcase false:\n",
		Why: "a month-old capture is believed as current, so a source that stopped reporting still reads as a " +
			"clean inventory",
	},
	{
		Guard: "TestDecodeRequest", Pkg: "./internal/app/pkginv",
		File: "internal/app/pkginv/validate.go",
		Old: "\tvar req Request\n" +
			"\tif err := dec.Decode(&req); err != nil {\n",
		New: "\treq := Request{Complete: true}\n" +
			"\tif err := dec.Decode(&req); err != nil {\n",
		Why: "an omitted complete field defaults to true, so a submission that never claimed completeness is " +
			"treated as a complete inventory",
	},
	{
		Guard: "TestLatest", Pkg: "./internal/app/pkginv",
		File: "internal/app/pkginv/service.go",
		Old:  "\t\tif r.InventoryKnown && now.Sub(r.ObservedAt) > FreshFor {\n",
		New:  "\t\tif r.InventoryKnown && now.Sub(r.ObservedAt) > 1000*FreshFor {\n",
		Why: "a stored known inventory never ages into a stale gap, so an agent that stops reporting keeps its VM " +
			"reading as clean",
	},
	{
		Guard: "TestPackageInventory_WrongScope_403", Pkg: "./internal/app/pkginv",
		File: "internal/app/pkginv/domain.go",
		Old:  "\treturn p.KeyID != \"\" && p.Scope == scopeInventory && p.OwnerRole == roleAdmin\n",
		New:  "\treturn p.KeyID != \"\" && p.OwnerRole == roleAdmin\n",
		Why: "an API key of any scope may submit package inventory, so a read-only key can rewrite what the graph " +
			"believes is installed",
	},
	{
		Guard: "TestPackageInventory_WrongScope_403", Pkg: "./internal/app/pkginv",
		File: "internal/app/pkginv/domain.go",
		Old:  "\treturn p.KeyID != \"\" && p.Scope == scopeInventory && p.OwnerRole == roleAdmin\n",
		New:  "\treturn p.KeyID != \"\" && p.Scope == scopeInventory\n",
		Why: "an inventory key whose owner was demoted from admin still submits, so demoting the owner does not " +
			"switch the key off",
	},
	{
		Guard: "TestSandboxCorpus", Pkg: "./internal/collect/github",
		File: "internal/collect/iac/workflow_untrusted.go",
		Old:  "\t\"pull_request_target\": true,\n",
		New:  "\t\"pull_request_target\": true,\n\t\"pull_request\":        true,\n",
		Why: "a plain pull_request from a fork runs with no secrets and a read-only token; counting it as outsider " +
			"input reports every such workflow as an exposed credential path",
	},
	{
		Guard: "TestNamedEntryQueriesCoverEveryTier", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/named_queries.go",
		Old:  "MATCH (a:Asset)-[e:ExposedToInternet]->(net:Asset {id: 'internet'})\nWHERE a.score >= 61",
		New:  "MATCH (a:Asset {exposed: 1})-[e:ExposedToInternet]->(net:Asset {id: 'internet'})\nWHERE a.score >= 61",
		Why:  "requiring the confirmed-only exposed flag makes the entry-point query empty for every possible-tier asset (load balancers, ECS, API gateways)",
	},
	{
		Guard: "TestRequireAuth_AgentTokenRefusedWhenFederationIsOff", Pkg: "./internal/app/auth",
		File: "internal/app/auth/handler.go",
		Old:  "\tcase h.agentTokens != nil && strings.HasPrefix(token, AgentTokenPrefix):\n\t\treturn h.agentTokens\n",
		New:  "\tcase strings.HasPrefix(token, AgentTokenPrefix):\n\t\treturn h.apikeys\n",
		Why:  "a gpa_ token is checked as an API key when agent federation is off, so a feature the operator left off authenticates",
	},
	{
		Guard: "TestVerify", Pkg: "./internal/app/agentidentity",
		File: "internal/app/agentidentity/service.go",
		Old:  "if !s.enabled || len(plaintext) != tokenLen",
		New:  "if len(plaintext) != tokenLen",
		Why:  "access tokens issued while agent federation was on keep authenticating after the operator turns it off",
	},
	{
		Guard: "TestExchange_Refusals", Pkg: "./internal/app/agentidentity",
		File: "internal/app/agentidentity/service.go",
		Old:  "return c.Subject != peek.Subject || !slices.Contains(peek.Audience, c.Audience)",
		New:  "return !slices.Contains(peek.Audience, c.Audience)",
		Why:  "any workload token from the registered issuer and audience exchanges for the identity, whatever its subject",
	},
	{
		Guard: "TestExchange_Refusals", Pkg: "./internal/app/agentidentity",
		File: "internal/app/agentidentity/service.go",
		Old:  "if claims.Issuer != ident.Issuer || claims.Subject != ident.Subject {",
		New:  "if _ = claims; false {",
		Why:  "the identity is picked from unverified claims and the verified ones are never compared with the registration",
	},
	{
		Guard: "TestExchange_Refusals", Pkg: "./internal/app/agentidentity",
		File: "internal/app/agentidentity/service.go",
		Old:  "\t\treturn Exchange{}, s.refuse(ctx, ReasonVerification, peek.Issuer, ident.ID, err)\n",
		New:  "\t\t_ = err\n",
		Why:  "a token whose signature fails verification still gets an access token",
	},
	{
		Guard: "TestDecodeStrict_RejectsTrailingValuesAndOversizedBodies", Pkg: "./internal/app/agentidentity",
		File: "internal/app/agentidentity/handler.go",
		Old:  "\tif _, err := dec.Token(); !errors.Is(err, io.EOF) {\n",
		New:  "\tif _, err := dec.Token(); false && !errors.Is(err, io.EOF) {\n",
		Why:  "a PATCH or exchange body with a second JSON value is accepted past the first",
	},
	{
		Guard: "TestExchange_FailureAuditRowsAreBoundedPerIdentity", Pkg: "./internal/app/agentidentity",
		File: "internal/app/agentidentity/throttle.go",
		Old:  "\tcase e.audited < failureAuditsPerWindow:\n",
		New:  "\tcase true:\n",
		Why:  "anyone who knows a registered identity's claims writes an audit row per bad token",
	},
	{
		Guard: "TestWorkloadVerifier_RefusesNonIDTokenTyp", Pkg: "./internal/app/auth",
		File: "internal/app/auth/workloadtoken.go",
		Old:  "\tif err := checkWorkloadTyp(tok.Header); err != nil {\n",
		New:  "\tif err := checkWorkloadTyp(map[string]any{\"alg\": tok.Method.Alg()}); err != nil {\n",
		Why:  "an access or logout token the issuer signs with the same keys is exchanged as a workload identity",
	},
	{
		Guard: "TestWorkloadVerifier_HonoursTheJWKsAlgorithm", Pkg: "./internal/app/auth",
		File: "internal/app/auth/idtoken.go",
		Old:  "\tif k.alg != \"\" && k.alg != method {\n",
		New:  "\tif false {\n",
		Why:  "a key whose JWK declares one algorithm verifies tokens signed with another",
	},
	{
		Guard: "TestGetAsset_NonInventoryTypeIsNotFound", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service.go",
		Old:  "\tif isNonInventoryType(a.Type) {\n\t\treturn Asset{}, fmt.Errorf(\"GetInventory: %w\", ErrNotFound)",
		New:  "\tif false {\n\t\treturn Asset{}, fmt.Errorf(\"GetInventory: %w\", ErrNotFound)",
		Why: "GET /api/assets/{id} and the chat and MCP asset tools return IaC declaration rows, which no list " +
			"shows and which can hold values a later sync stopped storing",
	},
	{
		Guard: "TestParseTFState_DropsNonJoinableTypeIDs", Pkg: "./internal/collect/iac",
		File: "internal/collect/iac/tfstate.go",
		Old:  "\t\t\tif _, ok := TFIdentifierTypes[r.Type]; ok {\n",
		New:  "\t\t\tif true {\n",
		Why:  "a random_string's or random_id's generated value is kept as the resource id and stored as target_id",
	},
	{
		Guard: "TestVolume_ListedSnapshotOverCapNeverOpens", Pkg: "./internal/jobs",
		File: "internal/jobs/diskscan_volume.go",
		Old:  "\tif v.overCap(snap) {\n",
		New:  "\tif false && v.overCap(snap) {\n",
		Why: "a listed snapshot of an oversize volume is opened, and opening an EBS snapshot pages every block " +
			"token into memory",
	},
	{
		Guard: "TestReadManifests_EntryCapMarksIncomplete", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "\t\tif w.entries++; w.entries > w.maxEntries {\n",
		New:  "\t\tif w.entries++; false {\n",
		Why:  "a layer of millions of zero-byte entries grows the walk's path set without bound inside the stream cap",
	},
	{
		Guard: "TestReadLayer_ZstdLargeWindowRejected", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/layerwalk.go",
		Old:  "zstd.NewReader(br, zstd.WithDecoderMaxWindow(maxZstdWindow), zstd.WithDecoderConcurrency(1))",
		New:  "zstd.NewReader(br, zstd.WithDecoderConcurrency(1))",
		Why:  "a zstd layer's frame header can make the scanner allocate the library's 512 MiB default window",
	},
	{
		Guard: "TestIaCScanBudgetSpentWithholdsTheTerraformClaim", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "repositoryCache(ctx).degrade(coveragePartial, kindIaCTFEval)", New: "_ = kindIaCTFEval",
		Why: "a Terraform scan that ran out of budget would claim complete, and every finding it never reached would close as fixed",
	},
	{
		Guard: "TestReconcileIaCFindings_UndecidedStaysOpen", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_iac.go",
		Old:  "emittedIDs[f.ID] || held[f.ID] ||", New: "emittedIDs[f.ID] ||",
		Why: "a finding whose check went unknown this sweep would close as fixed on the strength of missing evidence",
	},
	{
		Guard: "TestReconcileIaCFindings_PerSource", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_iac.go",
		Old:  " || !scans[f.ResourceID][iacSourceOf(f)] {", New: " {",
		Why: "a complete Terraform scan would close manifest findings whose own scan was partial",
	},
	{
		Guard: "TestSubmit_BusyWhenEverySlotIsInUse", Pkg: "./internal/app/iacplan",
		File: "internal/app/iacplan/service.go",
		Old:  "\tcase s.slots <- struct{}{}:\n\t\tdefer func() { <-s.slots }()\n\tdefault:\n\t\treturn Result{}, ErrBusy\n", New: "\tcase s.slots <- struct{}{}:\n\t\tdefer func() { <-s.slots }()\n\tdefault:\n",
		Why: "with no judge slot bound, any number of read plans decode and translate at once, each to several times its 32 MiB body",
	},
	{
		Guard: "TestSubmit_BusyWhenEveryBufferIsInUse", Pkg: "./internal/app/iacplan",
		File: "internal/app/iacplan/service.go",
		Old:  "\tcase s.buffers <- struct{}{}:\n\t\ts.perKey[key]++\n\t\treturn true\n\tdefault:\n\t\treturn false\n", New: "\tdefault:\n\t\ts.perKey[key]++\n\t\treturn true\n",
		Why: "with no buffer bound, every in-flight plan request holds its 32 MiB body in memory, bounded only by the request rate",
	},
	{
		Guard: "TestParsePlan_SensitiveAtAnyDepth", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/plan.go",
		Old:  "if planPartlyFlagged(sens[name]) || planSecretAttr.MatchString(name) {", New: "if planFlag(sens[name]) || planSecretAttr.MatchString(name) {",
		Why: "a secret nested inside a plan attribute (one environment variable) would be decoded and read",
	},
	{
		Guard: "TestParsePlan_SensitiveAtAnyDepth", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/plan.go",
		Old:  "\tif planFlag(sensitive) {\n", New: "\tif false && planFlag(sensitive) {\n",
		Why: "a wholly sensitive planned resource would be decoded, and its unread attributes taken as provider defaults",
	},
	{
		Guard: "TestPlanSplitTypesCoverTranslatorLookups", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/plan.go",
		Old:  "\"aws_sqs_queue_policy\": true,", New: "",
		Why: "a split resource missing from the plan reader leaves its parent reading the provider default",
	},
	{
		Guard: "TestEvalCty_ElementCapOnAssembledValues", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_eval.go",
		Old:  "|| size > maxValueBytes || elementCount(v) > maxElements || numberOutOfRange(v) {", New: "|| size > maxValueBytes || numberOutOfRange(v) {",
		Why: "a value assembled from large locals past the element bound reaches cty's quadratic comparisons and conversions",
	},
	{
		Guard: "TestEvalCty_DepthCaps", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  "w.maxDepth > maxExprDepth", New: "w.maxDepth < 0",
		Why: "an expression nested past the depth cap is evaluated, and evaluation recurses once per level",
	},
	{
		Guard: "TestEvalCty_DepthCaps", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  "w.maxCalls > maxCallDepth", New: "w.maxCalls < 0",
		Why: "nested calls past the cap multiply growth (each jsonencode doubles its input) before any value is checked",
	},
	{
		Guard: "TestEvalCty_VariableReadsAreCharged", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_eval.go",
		Old:  "\t\t\t\tcost += s.varSize[name]\n", New: "\t\t\t\tcost += 0\n",
		Why: "a variable read by name or literal key that is not charged lets a 4 KiB template read a large variable hundreds of times for free",
	},
	{
		Guard: "TestEvalCty_VariableReadsAreCharged", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_eval.go",
		Old:  "\t\t\t\tcost += s.varSize[n]\n", New: "\t\t\t\tcost += 0\n",
		Why: "the whole var object read through (var).x or a computed key must be charged as every variable it holds",
	},
	{
		Guard: "TestPreflight_NestingCap", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight.go",
		Old:  "if nestingDepth(content) > maxNesting {", New: "if false && nestingDepth(content) > maxNesting {",
		Why: "Terraform nested tens of thousands deep overflows the parser's stack, a fatal error",
	},
	{
		Guard: "TestPreflight_TotalByteCap", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight.go",
		Old:  "if total+len(content) > maxRepoTerraformBytes {", New: "if false && total+len(content) > maxRepoTerraformBytes {",
		Why: "a repository's syntax trees cost about a hundred times their source; uncapped, one repository's Terraform holds gigabytes",
	},
	{
		Guard: "TestScan_WallLimitKillsTheChild", Pkg: "./internal/scanner/iac/sandbox",
		File: "internal/scanner/iac/sandbox/sandbox.go",
		Old:  "ctx, cancel := context.WithTimeout(ctx, limits.Wall)", New: "ctx, cancel := context.WithCancel(ctx)",
		Why: "a sandboxed scan with no deadline holds a worker slot for as long as its input keeps it busy",
	},
	{
		Guard: "TestScan_CPULimitKillsTheChild", Pkg: "./internal/scanner/iac/sandbox",
		File: "internal/scanner/iac/sandbox/limits_unix.go",
		Old:  "&syscall.Rlimit{Cur: sec, Max: sec + 1}", New: "&syscall.Rlimit{Cur: sec * 1000, Max: sec*1000 + 1}",
		Why: "a child with no effective CPU limit burns CPU until the wall clock kills it",
	},
	{
		Guard: "TestSubmit_OneKeyCannotHoldEveryBuffer", Pkg: "./internal/app/iacplan",
		File: "internal/app/iacplan/service.go",
		Old:  "\tif s.perKey[key] >= maxBufferedPlansPerKey {\n\t\treturn false\n\t}\n", New: "",
		Why: "one CI key could take every plan buffer and refuse every other pipeline",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "\t\t\tf.operator(opSplat)\n", New: "",
		Why: "a chain of splats recurses the parser once each; uncounted, it overflows the stack under the nesting cap",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "\t\t\t\tif class >= 0 {\n\t\t\t\t\tf.operator(class)\n", New: "\t\t\t\tif class >= 0 {\n",
		Why: "conditional and binary-operator chains recurse the parser once per operator; uncounted, they overflow the stack under the nesting cap",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "\t\tf.nest++\n", New: "",
		Why: "nested template directives recurse the parser once per level and overflow its stack",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "\t\tcase c == '#' || (c == '/' && i+1 < len(content) && content[i+1] == '/'):\n", New: "\t\tcase false:\n",
		Why: "a closer inside a comment would hide real nesting from the scan",
	},
	{
		Guard: "TestMergeOverrides_ModuleInputs", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_config.go",
		Old:  "case \"resource\", \"data\", \"variable\", \"module\":", New: "case \"resource\", \"data\", \"variable\":",
		Why: "an override of a module input would be ignored, and the called module judged on the value the override replaced",
	},
	{
		Guard: "TestMergeOverrides_DynamicBlocks", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_config.go",
		Old:  "if b.Type == \"dynamic\" && len(b.Labels) == 1 {", New: "if false && b.Type == \"dynamic\" && len(b.Labels) == 1 {",
		Why: "an override dynamic block would leave the static world-open block it replaces in the merged configuration",
	},
	{
		Guard: "TestRetryByDirectoryLeavesOutOnlyTheFailingModule", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\t\t\tfailed[d] = failureReason(err)\n\t\t\tcontinue\n", New: "\t\t\tfailed[d] = failureReason(err)\n",
		Why: "a module that fails on its own would be scanned again with the rest, and one bad file would blind the whole repository",
	},
	{
		Guard: "TestIaCPostureMetadataKeepsTheSourcesThatWereMeasured", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\t\tif c.Failed {\n\t\t\tfailed = true\n\t\t\tcontinue\n\t\t}\n", New: "",
		Why: "a failed scan would publish its counts as zero rather than unmeasured",
	},
	{
		Guard: "TestIaCPostureMetadataKeepsTheSourcesThatWereMeasured", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\tif !failed {\n\t\tout[\"iac_checks_evaluated\"]", New: "\tif _ = failed; true {\n\t\tout[\"iac_checks_evaluated\"]",
		Why: "totals over a source that failed would read as the repository's whole IaC posture",
	},
	{
		Guard: "TestScanTerraformSkipsTheRetryWhenCancelled", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\tscan.Truncated = true\n\treturn scan, gaps, true\n", New: "\treturn scan, gaps, true\n",
		Why: "a scan that failed or was narrowed by the retry would claim complete, and what it left out would close as fixed",
	},
	{
		Guard: "TestScanTerraformSkipsTheRetryWhenCancelled", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\tif ctx.Err() == nil {\n", New: "\tif true {\n",
		Why: "a sync already cancelled would start up to nine more sandboxed scans",
	},
	{
		Guard: "TestIaCScanFailureIsNotCachedUnderTheTree", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\trepositoryCache(ctx).markIncomplete()\n\tvar failed map[string]string\n", New: "\tvar failed map[string]string\n",
		Why: "a failure of the worker's (memory, a deadline) would be cached under the tree SHA, and the repository never scanned again until it changed",
	},
	{
		Guard: "TestIaCScanChildCrashRetriesTheOtherModules", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "iac.ScanOptions{VariablesUnknown: true}", New: "iac.ScanOptions{}",
		Why: "a called module retried on its own would be judged on its variable defaults, not its caller's inputs, and raise findings that are not there",
	},
	{
		Guard: "TestIaCScanChildCrashRetriesTheOtherModules", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\tif dir == \".\" {\n\t\treturn \"the repository root\"\n\t}\n", New: "",
		Why: "the gap would name the repository root as \"./\"",
	},
	{
		Guard: "TestScanWith_VariablesUnknown", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_eval.go",
		Old:  "\tif ev.variablesUnknown {\n", New: "\tif false {\n",
		Why: "a module scanned without its caller would read its defaults as the caller's inputs",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "func identByte(c byte) bool { return identStart(c) || c == '-' ||", New: "func identByte(c byte) bool { return identStart(c) ||",
		Why: "a heredoc named EOT-X would never close and hide the real nesting after it, and a hyphenated name would count as a chain of minus signs",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "('A' <= c && c <= 'Z') || c >= 0x80\n", New: "('A' <= c && c <= 'Z')\n",
		Why: "a heredoc with a non-ASCII name would never close and hide the real nesting after it",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "parent.inner = max(parent.inner, 1+child.depth())", New: "parent.inner = max(parent.inner, 1); _ = child",
		Why: "operators inside nested brackets would not add up, and !(!(...)) under the cap overflows the parser's stack",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "\tfor higher := class + 1; higher < opClasses; higher++ {\n\t\tf.run[higher] = 0\n", New: "\tfor higher := class + 1; higher < opClasses; higher++ {\n",
		Why: "every comparison in a long && chain would count as one chain with it, and real validation conditions would be left out as too deep",
	},
	{
		Guard: "TestNestingDepth_LexicalStructure", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/preflight_scan.go",
		Old:  "\t\td += n\n", New: "\t\td = max(d, n)\n",
		Why: "a product chain under a sum nests as deep as both chains together; counted as the longer one, it passes the cap and overflows the stack",
	},
	{
		Guard: "TestChildMemoryLimits", Pkg: "./internal/scanner/iac/sandbox",
		File: "internal/scanner/iac/sandbox/sandbox.go",
		Old:  "return memory + max(256<<20, memory/4)", New: "return memory",
		Why: "a child at its budget would hit RLIMIT_DATA before the Go runtime collects, and a near-cap repository would fail",
	},
	{
		Guard: "TestDeriveWorkerWithSandbox", Pkg: "./internal/memlimit",
		File: "internal/memlimit/memlimit.go",
		Old:  "derived := cgroupLimit - sandboxReserve - reserve", New: "derived := cgroupLimit - reserve",
		Why: "the worker's Go budget would count the sandbox children's memory as its own, and the two together exceed the container",
	},
	{
		Guard: "TestDeriveWorkerWithSandbox", Pkg: "./internal/memlimit",
		File: "internal/memlimit/memlimit.go",
		Old:  "share := cgroupLimit*sharePercent/100 - sandboxReserve;", New: "share := cgroupLimit * sharePercent / 100;",
		Why: "on a large worker the share bound would leave no room for the sandbox children, and the container would OOM-kill the worker",
	},
	{
		Guard: "TestApplyWorkerMemoryKeepsGOMEMLIMIT", Pkg: "./cmd/graph",
		File: "cmd/graph/main.go",
		Old:  "\tb := apply(getenv, plan.Total)\n", New: "\tb := apply(getenv, 0)\n",
		Why: "the worker's Go budget would leave no room for the sandbox children it starts",
	},
	{
		Guard: "TestApplyWorkerMemoryKeepsGOMEMLIMIT", Pkg: "./cmd/graph",
		File: "cmd/graph/main.go",
		Old:  "plan := sandbox.PlanMemory(cgroupLimit, configured, ceiling)", New: "plan := sandbox.PlanMemory(cgroupLimit, configured, cgroupLimit); _ = ceiling",
		Why: "a sandbox plan past the ceiling would drop the worker's Go budget below its floor, and GOMEMLIMIT would not be applied",
	},
	{
		Guard: "TestPlanMemory", Pkg: "./internal/scanner/iac/sandbox",
		File: "internal/scanner/iac/sandbox/budget.go",
		Old:  "if per := childMemory(min(maxChildMemory, total/int64(n))); per >= minChildMemory {", New: "if per := childMemory(maxChildMemory); true {",
		Why: "children sized without the container limit can exceed it together and take the worker with them",
	},
	{
		Guard: "TestScan_ChildEnvironmentIsMinimal", Pkg: "./internal/scanner/iac/sandbox",
		File: "internal/scanner/iac/sandbox/sandbox.go",
		Old:  "return []string{ChildEnv + \"=\" + string(lim), fmt.Sprintf(\"GOMEMLIMIT=%d\", softLimit(limits.Memory))}", New: "return append(os.Environ(), ChildEnv+\"=\"+string(lim), fmt.Sprintf(\"GOMEMLIMIT=%d\", softLimit(limits.Memory)))",
		Why: "the child parsing untrusted input would inherit the worker's credentials",
	},
	{
		Guard: "TestScan_CancelIsNotATimeout", Pkg: "./internal/scanner/iac/sandbox",
		File: "internal/scanner/iac/sandbox/sandbox.go",
		Old:  "\tcase parent.Err() != nil:\n\t\treturn iac.Result{}, &Failure{Reason: \"cancelled\"}\n", New: "\tcase parent == nil:\n",
		Why: "a scan the caller abandoned would be reported as one that ran out of time",
	},
	{
		Guard: "TestScan_BespokeRulesReportUndecided", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/iac.go",
		Old:  "\t\t\tif undecided {\n", New: "\t\t\tif false && undecided {\n",
		Why: "a bespoke IaC rule silent on an unresolved attribute would read as fixed and close its finding",
	},
	{
		Guard: "TestMeter_SpendsTheBudget", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  "\tm.left -= int64(n)\n", New: "\tm.left -= 0\n",
		Why: "an IaC scan's evaluation budget that is never spent lets one repository's Terraform burn hours of worker CPU",
	},
	{
		Guard: "TestMeteredFunctions_ChargeQuadraticArguments", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  "\t\t\tif !m.charge(cost) {\n\t\t\t\treturn m.refuse()\n", New: "\t\t\tif false && !m.charge(cost) {\n\t\t\t\treturn m.refuse()\n",
		Why: "a function call not charged for its arguments lets distinct or a tuple conversion run quadratic work for free",
	},
	{
		Guard: "TestMeteredFunctions_ChargeQuadraticArguments", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  "\t\t\t\t\tcost += n * n\n", New: "\t\t\t\t\tcost += n\n",
		Why: "distinct is quadratic in cty; charged by size it costs over a minute per attribute on a 15k-element literal",
	},
	{
		Guard: "TestCollectionSizeGates", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  "\t\tw.tooWide = w.tooWide || len(e.Exprs) > maxElements\n", New: "\t\tw.tooWide = w.tooWide || len(e.Exprs) < 0\n",
		Why: "a literal of tens of thousands of elements reaches cty's quadratic conversions and conditionals unbounded (gigabytes in seconds)",
	},
	{
		Guard: "TestCollectionSizeGates", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  "if !charged || size > maxValueBytes || elementCount(v) > maxElements {", New: "if !charged || size > maxValueBytes {",
		Why: "a function that builds a collection past the element bound hands a quadratic input to every expression that reads it",
	},
	{
		Guard: "TestParse_DeepExpressionsAreUnknown", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_bounds.go",
		Old:  " || w.maxTries > maxTryDepth\n", New: "\n",
		Why: "nested try and can multiply evaluation at every level; uncapped, a short expression runs for minutes",
	},
	{
		Guard: "TestParseHCL_NestedForNotEvaluated", Pkg: "./internal/scanner/iac",
		File: "internal/scanner/iac/terraform_eval.go",
		Old:  "\tif hasFor(expr) || outOfBounds(expr) {\n\t\treturn cty.NilVal, false\n",
		New:  "\tif false && hasFor(expr) || outOfBounds(expr) {\n\t\treturn cty.NilVal, false\n",
		Why: "a few hundred bytes of nested for expressions in a repository's .tf keep the scan evaluating for hours, " +
			"with no context to cancel it",
	},
	{
		Guard: "TestLimitedFS_SymlinkToRootResolvesRoot", Pkg: "./internal/scanner/diskscan",
		File: "internal/scanner/diskscan/limitedfs.go",
		Old:  "\t\t\tfinal = stack[len(stack)-1]\n\t\t\tcomps = append(strings.Split(target",
		New:  "\t\t\tcomps = append(strings.Split(target",
		Why:  "a symlink to / resolves to the directory holding the link, so a disk path reads the wrong directory",
	},
	{
		Guard: "TestChartWorkloadsMountNoAPITokenUnlessTheyCallTheAPI", Pkg: "./cmd/graph",
		File: "deploy/helm-chart/graph/templates/clickhouse.yaml",
		Old:  "      automountServiceAccountToken: false\n",
		New:  "",
		Why: "the bundled ClickHouse pod mounts the namespace default account's API token though it never calls " +
			"the Kubernetes API",
	},
	{
		Guard: "TestCodeFixNeverImportsTheExecutor", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/track.go",
		Old:  "\t\"github.com/vulngraph/vulngraph/internal/app/finding\"\n\t\"github.com/vulngraph/vulngraph/pkg/log\"\n",
		New:  "\t\"github.com/vulngraph/vulngraph/internal/app/finding\"\n\t_ \"github.com/vulngraph/vulngraph/internal/app/executor\"\n\t\"github.com/vulngraph/vulngraph/pkg/log\"\n",
		Why:  "the code-fix tracking starts importing the executor: a pull request an agent opens could then be followed by a cloud change nobody approved, in a package that exists to run nothing (ADR 107)",
	},
	{
		Guard: "TestExecute_RefusesACodeFixProposal", Pkg: "./internal/app/agentwork",
		File: "internal/app/agentwork/service.go",
		Old:  "\tif own.Kind == ProposalCodeFix {\n",
		New:  "\tif false && own.Kind == ProposalCodeFix {\n",
		Why:  "an approved code_fix proposal reaches the run function: a person's yes to opening a pull request would be carried out as if it were a cloud action",
	},
	{
		Guard: "TestDecideGate", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/gate.go",
		Old:  "\tcase r.State == asset.ReviewUnknown || (r.State != asset.ReviewRequired && r.State != asset.ReviewNotRequired):\n\t\treturn needsApproval(\"the repo's review rule could not be read, so GitHub is not known to enforce a review\")\n",
		New:  "\tcase false:\n",
		Why:  "an unreadable or garbled review rule stops failing closed: a branch with no known protection would let the agent open the pull request without a person's approval",
	},
	{
		Guard: "TestDecideGate", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/gate.go",
		Old:  "covered := codeowners != asset.CodeownersNoMatch && codeowners != asset.CodeownersAbsent",
		New:  "covered := codeowners == asset.CodeownersMatched",
		Why:  "a CODEOWNERS file that was read but not stored stops counting as possibly covering the path, so a missing code-owner review rule opens the gate",
	},
	{
		Guard: "TestLink_Refusals", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/link.go",
		Old:  "\tcase covered > 0:\n",
		New:  "\tcase true:\n",
		Why:  "a pull request that changes none of the planned path is linked, so an approval for one file covers a change somewhere else",
	},
	{
		Guard: "TestLink_VulngraphApprovalGateNeedsAnApprovedProposal", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/link.go",
		Old:  "\t\tif plan.Gate.Kind == GateVulngraphApproval {\n",
		New:  "\t\tif false && plan.Gate.Kind == GateVulngraphApproval {\n",
		Why:  "a pull request is linked under the vulngraph_approval gate with no approved proposal, so a person's approval is skipped",
	},
	{
		Guard: "TestCodeFixService_WiresTheSeamsItGatesOn", Pkg: "./cmd/graph",
		File: "cmd/graph/codefix.go",
		Old:  ".WithRepoHosts(repoHosts{svc: d.Connectors})",
		New:  "",
		Why:  "the repo-host check is no longer wired into the code-fix service: a repo on github.com and on an enterprise server is planned from whichever host's review rule was stored, and nothing fails",
	},
	{
		Guard: "TestCodeFixService_WiresTheSeamsItGatesOn", Pkg: "./cmd/graph",
		File: "cmd/graph/codefix.go",
		Old:  "WithApprovers(d.Approvers).",
		New:  "",
		Why:  "approvers are no longer wired into the code-fix service: an approval or a tag is not held to its admin still holding their authority, or every link under an approval is refused, and nothing fails to build",
	},
	{
		Guard: "TestCodeFixService_WiresTheSeamsItGatesOn", Pkg: "./cmd/graph",
		File: "cmd/graph/codefix.go",
		Old:  ".WithExecutions(d.Executions)",
		New:  "",
		Why:  "executed proposals are no longer read for the executor channel of precedents, so the channel is silently never recorded",
	},
	{
		Guard: "TestCodeFixService_WiresTheSeamsItGatesOn", Pkg: "./cmd/graph",
		File: "cmd/graph/codefix.go",
		Old:  ".WithSyncInterval(d.SyncInterval)",
		New:  "",
		Why:  "the configured sync interval no longer reaches the staleness bound, so a longer interval makes healthy repos read as stale",
	},
	{
		Guard: "TestDiscover_ATokenAloneIsNeverAuthority", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/discover.go",
		Old:  "\tif !strings.EqualFold(c.HeadRepo, t.Repo) || !strings.EqualFold(c.BaseRepo, t.Repo) {\n",
		New:  "\tif false {\n",
		Why:  "a tag matches a pull request from a fork or into another repo, so anyone who can read a tagged pull request can have theirs linked to the finding",
	},
	{
		Guard: "TestDiscover_AMatchedPullRequestStillHasToPassLink", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/discover.go",
		Old:  "\t\terr = s.checkIssuer(ctx, t)\n",
		New:  "\t\t_ = s.checkIssuer(ctx, t)\n",
		Why:  "a tag still links after the admin it was issued to lost their rights",
	},
	{
		Guard: "TestDiscover_ATagIsBoundToWhereTheFixWent", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/link.go",
		Old:  "\tif t := in.tag; t != nil && (",
		New:  "\tif t := in.tag; false && t != nil && (",
		Why:  "a tag still links when where to fix it has moved since it was issued",
	},
	{
		Guard: "TestPrecedentsFor_AScopedSplitIsNotCutByThePoolAndSaysWhatIsHidden", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/precedent.go",
		Old:  "\t\tout.ScopeLimited = total(all) > total(channels)\n",
		New:  "\t\tout.ScopeLimited = total(all) < 0\n",
		Why:  "a credential limited to some accounts is shown a smaller picture of how a check was fixed with no word that anything was left out",
	},
	{
		Guard: "TestTag_OnlyToACredentialAllowedToLink", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/tag.go",
		Old:  "\tif !key.Limits.AllowsTool(LinkTool) {\n",
		New:  "\tif false {\n",
		Why:  "a credential not allowed link_pull_request is given a tag, and discovery then links its pull requests",
	},
	{
		Guard: "TestDiscover_APullRequestOlderThanTheTagIsNotIt", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/discover.go",
		Old:  "\tif c.CreatedAt.IsZero() || c.CreatedAt.Before(t.CreatedAt) {\n",
		New:  "\tif false {\n",
		Why:  "a pull request opened before the tag, edited to add the trailer, is taken for the agent's",
	},
	{
		Guard: "TestDiscover_AProposalsTagMatchesItsExactBranchOnly", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/discover.go",
		Old:  "\treturn t.ProposalID == \"\" && hasTrailer(c.Body, t.Token)\n",
		New:  "\treturn hasTrailer(c.Body, t.Token)\n",
		Why:  "a copied trailer claims the pull request of a proposal a person approved",
	},
	{
		Guard: "TestDiscover_AMatchedPullRequestStillHasToPassLink", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/discover.go",
		Old:  "\t\terr = s.checkAgent(ctx, t)\n",
		New:  "\t\t_ = s.checkAgent(ctx, t)\n",
		Why:  "a tag still links after the credential it was issued to was revoked, demoted or narrowed",
	},
	{
		Guard: "TestDiscover_TwoPullRequestsCarryingOneTagLinkNeither", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/discover.go",
		Old:  "\t\t\tdefault:\n\t\t\t\t// Two pull requests claim one tag",
		New:  "\t\t\tcase -1:\n\t\t\t\t// Two pull requests claim one tag",
		Why:  "the first of two pull requests carrying one tag is linked, so a decoy opened first wins it",
	},
	{
		Guard: "TestDiscover_RepoThatCannotBeListedAreStillStamped", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/discover.go",
		Old:  "\t\ts.markScanned(ctx, repoTags, now)\n\t\topen, err",
		New:  "\t\topen, err",
		Why:  "repos whose listing fails stay at the front of the queue and starve the healthy ones",
	},
	{
		Guard: "TestRecordExecutorFixes_CountsAFindingOnce", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/precedent.go",
		Old:  "\t\tdone[p.FindingID] = true\n",
		New:  "",
		Why:  "one finding with two executions is recorded and counted twice",
	},
	{
		Guard: "TestTrack_APrecedentThatCannotBeStoredLeavesTheMergeToBeCreditedAgain", Pkg: "./internal/app/codefix",
		File: "internal/app/codefix/track.go",
		Old:  "\t\tif err := s.recordPR(ctx, l, v.finding, v.asset, now); err != nil {\n",
		New:  "\t\tif err := error(nil); err != nil {\n",
		Why:  "a merge is credited without its precedent being stored first, so a failed write loses the precedent for good",
	},
	{
		Guard: "TestCollectWithinBudget_UnawareCollectorCutAtDeadlineIsForcedPartial", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tres.Partial = true\n\treturn res, streamed, budgetNote",
		New:  "\treturn res, streamed, budgetNote",
		Why:  "a collector that ignores its deadline and returns nil is written as a complete sweep, so assets it never read are retired",
	},
	{
		Guard: "TestReconcileDeletions_PartialResultRetiresNothing", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_reconcile.go",
		Old:  "\tcanReconcile := !res.Partial\n",
		New:  "\tcanReconcile := true\n",
		Why:  "a partial sweep deletes stored assets and resolves their findings as resource_gone for things it simply did not read",
	},
	{
		Guard: "TestBackfilledChecksFP", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_record.go",
		Old:  "stored, current string, budgetCut bool) string {\n\tif budgetCut {\n\t\treturn stored\n\t}\n",
		New:  "stored, current string, budgetCut bool) string {\n",
		Why:  "a sweep cut off by its deadline marks the check backfill done for assets it never read",
	},
	{
		Guard: "TestRecheckedDay", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_record.go",
		Old:  "stored, today string, budgetCut bool) string {\n\tif budgetCut {\n\t\treturn stored\n\t}\n",
		New:  "stored, today string, budgetCut bool) string {\n",
		Why:  "a sweep cut off by its deadline marks the day's time-dependent re-check done for assets it never read",
	},
	{
		Guard: "TestCollectWithinBudget_OnlyADeadlineCutCarriesANote", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tif !errors.Is(context.Cause(collectCtx), errCollectionBudget) {\n",
		New:  "\tif false {\n",
		Why:  "every partial result reads as a budget cut, so a role missing one permission never finishes its backfill or daily re-check",
	},
	{
		Guard: "TestCollect_RegionCutMidwayIsNamedUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "swept.finish(region, ctx.Err(), leads)",
		New:  "swept.finish(region, nil, leads)",
		Why:  "a region cut off mid-fan-out is reported read, so the connector note undercounts what was not read and the region goes to the back of the next sweep",
	},
	{
		Guard: "TestCollect_SilentlyCutRegionIsUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "swept.finish(region, ctx.Err(), leads)",
		New:  "swept.finish(region, nil, leads)",
		Why:  "a region whose calls return nothing wrong after the deadline is reported read, so its partial inventory is taken as a full read",
	},
	{
		Guard: "TestRunGlobalScope_CutWhenTheDeadlinePassedWithoutAFailure", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\tif err := ctx.Err(); err != nil {\n\t\treturn took, err\n\t}\n\tif scoped.Err() != nil {\n",
		New:  "\tif false {\n",
		Why:  "a scope whose collectors swallow the deadline's errors is reported read",
	},
	{
		Guard: "TestRunGlobalScope_HeldToItsShare", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\tglobalServicesShare = 2\n",
		New:  "\tglobalServicesShare = 1\n",
		Why:  "global services behind other scopes may hold the whole collection budget again, so one slow IAM read leaves every scope behind it unread",
	},
	{
		Guard: "TestRunGlobalScope_HeldToItsShare", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\t\tbudgetReason(ctx, result, shareCutReason(share, budget, unfinished))\n",
		New:  "\t\t\t_ = unfinished\n",
		Why:  "a share cut is not named, so the connector note falls back to the generic text though the collection budget did not run out",
	},
	{
		Guard: "TestCollect_GlobalServicesHoldOnlyTheirShare", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\t\tbudgetReason(ctx, result, shareCutReason(share, budget, unfinished))\n",
		New:  "\t\t\t_ = unfinished\n",
		Why:  "a sweep whose global services were cut at their share says nothing of it in the connector note",
	},
	{
		Guard: "TestCollect_GlobalServicesNeedingMostOfTheBudgetMakeProgress", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\treturn budget - budget/regionsReserve\n",
		New:  "\t\treturn budget / globalServicesShare\n",
		Why:  "global services that lead get only half the budget too, so ones that need more than half are never read in full and the sweep is partial forever",
	},
	{
		Guard: "TestRunGlobalScope_HeldToItsShare", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\treturn budget - budget/regionsReserve\n",
		New:  "\t\treturn budget\n",
		Why:  "leading global services may hold the whole budget, so the regions get no reserve and do not advance",
	},
	{
		Guard: "TestServiceTiming_UnfinishedAreTheOnesTheEndCut", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/globalservices.go",
		Old:  "\t\tt.unfinished[name] = true\n",
		New:  "\t\t_ = name\n",
		Why:  "the share-cut note cannot name which global services were left unread",
	},
	{
		Guard: "TestCollect_GlobalServicesHoldOnlyTheirShare", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "scoped, cancel = context.WithDeadlineCause(ctx, time.Now().Add(share), errGlobalServicesShare)",
		New:  "scoped, cancel = context.WithDeadlineCause(ctx, deadline.Add(share-share), errGlobalServicesShare)",
		Why:  "global services run on to the sweep's deadline and the regions behind them never start",
	},
	{
		Guard: "TestCollect_GlobalServicesHoldOnlyTheirShare", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "var errGlobalServicesShare = errors.New(\"global services used their share of the collection budget\")",
		New:  "var errGlobalServicesShare = context.DeadlineExceeded",
		Why:  "a share cut reads as the deadline, so global services that led are stamped read and wait a full rotation before they are read again",
	},
	{
		Guard: "TestSweepLedger", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "var errGlobalServicesShare = errors.New(\"global services used their share of the collection budget\")",
		New:  "var errGlobalServicesShare = context.DeadlineExceeded",
		Why:  "a scope cut by its share while leading is stamped read though it never had the whole budget",
	},
	{
		Guard: "TestCollectRoles_ReadsTheAuthorizationListing", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "if lu := r.RoleLastUsed; lu != nil && lu.LastUsedDate != nil {",
		New:  "if lu := r.RoleLastUsed; false && lu != nil && lu.LastUsedDate != nil {",
		Why:  "every role is described with GetRole even when its listing row carries the last-used date",
	},
	{
		Guard: "TestCollectRoles_ReadsTheAuthorizationListing", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "cache.put(awssdk.ToString(p.Arn), doc)",
		New:  "_ = doc",
		Why:  "the customer-managed documents the listing carried are fetched again, two calls per policy",
	},
	{
		Guard: "TestCollectRoles_ReadsTheAuthorizationListing", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "boundaryARN = awssdk.ToString(pb.PermissionsBoundaryArn)",
		New:  "_ = pb",
		Why:  "the listed permission boundary is dropped, so the role's grant is graded uncapped",
	},
	{
		Guard: "TestIAMCollection_UnreadBoundaryRetainsSeverity", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "boundaryObserved := r.PermissionsBoundary == nil || boundaryARN != \"\"",
		New:  "boundaryObserved := true",
		Why:  "a boundary listed without its ARN reads as no boundary, so an unread cap grades the role uncapped",
	},
	{
		Guard: "TestCollectRoles_InlineWithoutDocumentIsIncomplete", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_principals.go",
		Old:  "\t\tif ip.PolicyDocument == nil {\n\t\t\tp.complete = false // listed without its document: unread, not empty\n\t\t\tcontinue\n\t\t}\n",
		New:  "",
		Why:  "an inline policy listed without its document is graded as an empty grant and the subset published as the whole",
	},
	{
		Guard: "TestCollectRoles_ListingPageErrorFailsTheRead", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "return nil, fmt.Errorf(\"listRoleDetails: iam:GetAccountAuthorizationDetails: %w\", err)",
		New:  "return roles, nil",
		Why:  "a listing cut short by a failed page is taken as every role, so the unlisted roles read as deleted",
	},
	{
		Guard: "TestCollectRoles_PerRoleReadsAreBounded", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "const iamConcurrency = 6",
		New:  "const iamConcurrency = 1",
		Why:  "the per-role reads run one at a time again, a sequential round trip per role",
	},
	{
		Guard: "TestCollectRoles_PerRoleReadsAreBounded", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "if err := forEachBounded(len(roles), iamConcurrency, func(i int) error {",
		New:  "if err := forEachBounded(len(roles), len(roles), func(i int) error {",
		Why:  "every role's reads start at once and flood IAM's per-account rate",
	},
	{
		Guard: "TestCollectRoles_GetRoleFailure_OmitsLastUsed", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "\t\treturn \"\", false\n\t}\n\tif lu := gr.Role.RoleLastUsed",
		New:  "\t\treturn roleNeverUsed, true\n\t}\n\tif lu := gr.Role.RoleLastUsed",
		Why:  "a failed GetRole reads as an observed never-used role",
	},
	{
		Guard: "TestIAMRetryer_AdaptiveAndCountsThrottles", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam.go",
		Old:  "\t\to.RetryMaxAttempts = 0\n\t\to.Retryer = throttleCounter{",
		New:  "\t\to.Retryer = throttleCounter{",
		Why:  "an ambient AWS_MAX_ATTEMPTS cuts the IAM retries back down, so a throttled fan-out gives up",
	},
	{
		Guard: "TestIAMRetryer_AdaptiveAndCountsThrottles", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam.go",
		Old:  "\t\tt.n.Add(1)\n",
		New:  "\t\t_ = t.n\n",
		Why:  "throttled retries go uncounted, so the timing line cannot say IAM throttled the sweep",
	},
	{
		Guard: "TestCollect_GlobalServicesLogTheirTiming", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/globalservices.go",
		Old:  "\ttiming.log(ctx, accountID, time.Since(globalStarted))\n",
		New:  "",
		Why:  "no line says which global service held the scope",
	},
	{
		Guard: "TestCollect_GlobalServicesLogTheirTiming", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam.go",
		Old:  "\tvar rootTook, rolesTook, usersTook time.Duration\n\tdefer func() {",
		New:  "\tvar rootTook, rolesTook, usersTook time.Duration\n\tdefer func() {\n\t\tif ctx.Err() == nil && rolesTook >= 0 {\n\t\t\treturn\n\t\t}",
		Why:  "the IAM timing line is left out, so a failed or cut IAM read does not say where its time went",
	},
	{
		Guard: "TestSweepLedger", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "if cut == nil || (led && errors.Is(cut, context.DeadlineExceeded)) {",
		New:  "if cut == nil || (false && errors.Is(cut, context.DeadlineExceeded)) {",
		Why:  "a scope cut while leading keeps its old stamp and leads every sweep after",
	},
	{
		Guard: "TestCollect_OverBudgetScopeDoesNotStarveTheOthers", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "if cut == nil || (led && errors.Is(cut, context.DeadlineExceeded)) {",
		New:  "if cut == nil || (false && errors.Is(cut, context.DeadlineExceeded)) {",
		Why:  "a scope too big for the whole budget leads every sweep, so no other scope is read again",
	},
	{
		Guard: "TestRegionsFor_EachRegionOnce", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regions.go",
		Old:  "if r = strings.TrimSpace(r); r != \"\" && !slices.Contains(out, r) {",
		New:  "if r = strings.TrimSpace(r); r != \"\" {",
		Why:  "a region configured twice is swept twice and named twice in the sweep's reads, which Postgres refuses to stamp",
	},
	{
		Guard: "TestWithoutDisabled_LooksUpFromTheHomeRegion", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regions.go",
		Old:  "lookupCfg = withRegion(cfg, optInLookupRegion(configured))",
		New:  "lookupCfg = withRegion(cfg, configured[0])",
		Why:  "the opt-in lookup asks a configured region, which may be one the account never enabled",
	},
	{
		Guard: "TestSlowReads", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "func slowIAMReads(o *iam.Options) { o.HTTPClient = withSlowReads(o.HTTPClient) }",
		New:  "func slowIAMReads(*iam.Options) {}",
		Why:  "IAM's account-wide reports, which compute before answering, time out on the one-minute window",
	},
	{
		Guard: "TestSweepLedger", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "if cut == nil || (led && errors.Is(cut, context.DeadlineExceeded)) {",
		New:  "if cut == nil || (led && errors.Is(cut, cut)) {",
		Why:  "a scope cancelled seconds into the sweep while leading is stamped read, so it loses its turn for a shutdown",
	},
	{
		Guard: "TestCollect_RegionCutMidwayIsNamedUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "if cut == nil || (led && errors.Is(cut, context.DeadlineExceeded)) {",
		New:  "if cut == nil || (led && errors.Is(cut, cut)) {",
		Why:  "a scope cancelled seconds into the sweep while leading is stamped read, so it loses its turn for a shutdown",
	},
	{
		Guard: "TestWithoutDisabled_LooksUpFromTheHomeRegion", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regions.go",
		Old:  "return globalRegionFor(configured[0])",
		New:  "return \"us-east-1\"",
		Why:  "a GovCloud or China connector asks us-east-1 for opt-in statuses, which its credentials cannot sign for",
	},
	{
		Guard: "TestSlowReads_OnlyTheAccountWideCalls", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_groups.go",
		Old:  "}, slowIAMReads)",
		New:  "})",
		Why:  "GetAccountAuthorizationDetails, which computes before it answers, times out on the one-minute window",
	},
	{
		Guard: "TestSlowReads_OnlyTheAccountWideCalls", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_root.go",
		Old:  "&iam.GenerateCredentialReportInput{}, slowIAMReads)",
		New:  "&iam.GenerateCredentialReportInput{})",
		Why:  "GenerateCredentialReport times out on the one-minute window",
	},
	{
		Guard: "TestSlowReads_OnlyTheAccountWideCalls", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_root.go",
		Old:  "&iam.GetCredentialReportInput{}, slowIAMReads)",
		New:  "&iam.GetCredentialReportInput{})",
		Why:  "GetCredentialReport times out on the one-minute window",
	},
	{
		Guard: "TestSlowReads", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "return b, set && d == awsReadTimeout",
		New:  "return b, true || (set && d == awsReadTimeout)",
		Why:  "any *BuildableClient, the SDK default or a caller's, is taken for the collector's and replaced",
	},
	{
		Guard: "TestSlowReads", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "return withReadWindow(b, slowReadTimeout)",
		New:  "return withReadWindow(awshttp.NewBuildableClient().WithTimeout(b.GetTimeout()), slowReadTimeout)",
		Why:  "the slow calls get a fresh client without AWS_CA_BUNDLE's root CAs, so behind a TLS-inspecting proxy they fail",
	},
	{
		Guard: "TestCollect_GlobalServicesAreUnreadOnlyWhenCut", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\tif ctx.Err() != nil {\n\t\t\tswept.notStarted(scopes[i:])",
		New:  "\t\tif ctx.Err() != nil {\n\t\t\tswept.notStarted(scopes[i+1:])",
		Why:  "global services skipped after the deadline are not reported unread",
	},
	{
		Guard: "TestCollect_NextSweepStartsWithTheLeastRecentlyRead", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\treturn reads[a].Compare(reads[b])\n",
		New:  "\t\treturn reads[a].Compare(reads[a])\n",
		Why:  "a sweep that always hits its deadline reads the same head of the region list forever and the tail ages out",
	},
	{
		Guard: "TestCollect_NextSweepStartsWithTheLeastRecentlyRead", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\tresult.ReadScopes = l.read\n",
		New:  "\tresult.ReadScopes = nil\n",
		Why:  "no scope is reported read in full, so sync never stamps a read and every sweep runs in the plain order",
	},
	{
		Guard: "TestCollect_EqualScopesHalfBudgetReadsEveryScope", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\treturn reads[a].Compare(reads[b])\n",
		New:  "\t\treturn reads[b].Compare(reads[a])\n",
		Why:  "the most recently read scopes lead, so the same scopes are read every sweep and the rest are never read",
	},
	{
		Guard: "TestSweepScopes_EveryScopeReadInTurn", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\treturn reads[a].Compare(reads[b])\n",
		New:  "\t\treturn reads[b].Compare(reads[a])\n",
		Why:  "the most recently read scopes lead, so some scope waits forever for a sweep that has time for it",
	},
	{
		Guard: "TestSweepScopes", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\t\treturn reads[a].Compare(reads[b])\n",
		New:  "\t\treturn reads[a].Compare(reads[a])\n",
		Why:  "the order ignores when each scope was last read, so the same tail is unread every sweep",
	},
	{
		Guard: "TestScopeReads_CarryToTheNextSweep", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tout[collect.ScopeReadsConfigKey] = collect.EncodeScopeReads(reads)\n",
		New:  "",
		Why:  "the stored read times never reach the collector, so every sweep runs in the plain order and the tail ages out",
	},
	{
		Guard: "TestScopeReads_StoreFailuresFallBackToThePlainOrder", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tif len(read) == 0 {\n\t\treturn\n\t}\n\tif err := store.RecordScopeReads",
		New:  "\tif true {\n\t\treturn\n\t}\n\tif err := store.RecordScopeReads",
		Why:  "a sweep's full reads are never recorded, so the scopes it read lead the next sweep again",
	},
	{
		Guard: "TestScopeReads_RoundTrip", Pkg: "./internal/collect",
		File: "internal/collect/collect.go",
		Old:  "strconv.FormatInt(reads[scope].UnixNano(), 10)",
		New:  "strconv.FormatInt(reads[scope].Unix(), 10)",
		Why:  "read times lose their scale between sync and the collector, so the order is not the least recently read",
	},
	{
		Guard: "TestWithoutDisabled", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regions.go",
		Old:  "&ec2.DescribeRegionsInput{AllRegions: awssdk.Bool(true)}",
		New:  "&ec2.DescribeRegionsInput{}",
		Why:  "without AllRegions AWS omits the disabled regions, so their not-opted-in status is never seen and they are swept",
	},
	{
		Guard: "TestWithoutDisabled", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regions.go",
		Old:  "sweeping every configured region\")\n\t\treturn configured\n\t}\n\tdisabled",
		New:  "sweeping every configured region\")\n\t\treturn nil\n\t}\n\tdisabled",
		Why:  "an unread opt-in status drops every configured region instead of sweeping them as before",
	},
	{
		Guard: "TestCollect_NotOptedInRegionIsNotSwept", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regions.go",
		Old:  "if awssdk.ToString(r.OptInStatus) == notOptedIn {",
		New:  "if false {",
		Why:  "a configured region the account never enabled is swept, every call there refused",
	},
	{
		Guard: "TestCollect_NoEnabledConfiguredRegionIsPartial", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\tif len(regions) == 0 {\n\t\tmarkNoEnabledRegion(&result)",
		New:  "\tif false {\n\t\tmarkNoEnabledRegion(&result)",
		Why:  "a sweep whose configured regions are all disabled reads nothing and reports a clean sweep",
	},
	{
		Guard: "TestGuardDutyUnread_UnreadScopesCloseNothing", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "if u.complete > 0 && len(result.UnreadScopes) == 0 && !u.regionsUnknown {",
		New:  "if u.complete > 0 && !u.regionsUnknown {",
		Why:  "a budget-cut sweep closes the GuardDuty listing-unread finding for regions it never read",
	},
	{
		Guard: "TestGuardDutyUnread_UnreadScopesCloseNothing", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "if u.complete > 0 && len(result.UnreadScopes) == 0 && !u.regionsUnknown {",
		New:  "if u.complete > 0 && len(result.UnreadScopes) == 0 {",
		Why:  "a sweep that fell back to the base region closes the GuardDuty listing-unread finding for regions it never enumerated",
	},
	{
		Guard: "TestBaseConfig_SilentEndpointFailsFast", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "return c.WithReadTimeout(window).",
		New:  "return c.",
		Why:  "an endpoint that never answers holds its call, its region and the whole sweep until the collection deadline",
	},
	{
		Guard: "TestBaseConfig_PooledConnectionKeepsHalfTheWindow", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "tr.IdleConnTimeout = window / 2",
		New:  "tr.IdleConnTimeout = 90 * time.Second",
		Why:  "a pooled connection idles away most of the read window, so a prompt answer on it times out",
	},
	{
		Guard: "TestConnectFailure", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "if !errors.As(err, &opErr) || opErr.Op != \"dial\" {",
		New:  "if !errors.As(err, &opErr) {",
		Why:  "a read timeout or reset on a connection that was made reads as an unreachable endpoint, so a slow but reachable region is skipped",
	},
	{
		Guard: "TestConnectFailure", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "\tvar dnsErr *net.DNSError\n\tif errors.As(err, &dnsErr) {\n\t\treturn \"DNS lookup failed\"",
		New:  "\tvar dnsErr *net.DNSError\n\tif false && errors.As(err, &dnsErr) {\n\t\treturn \"DNS lookup failed\"",
		Why:  "a region whose endpoint name does not resolve from the collector is not seen as unreachable and spends every call's retries",
	},
	{
		Guard: "TestConnectFailure", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "if errors.As(err, &opErr) && opErr.Op == \"proxyconnect\" {",
		New:  "if errors.As(err, &opErr) && opErr.Op == \"proxy-connect\" {",
		Why:  "a proxy that is down gets no verdict, so behind HTTPS_PROXY an unreachable region burns every call's retries again",
	},
	{
		Guard: "TestConnectFailure", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "\t\treturn \"connection timed out\"\n\t}\n\treturn \"\"\n}",
		New:  "\t\treturn \"connection timed out\"\n\t}\n\treturn \"connection failed\"\n}",
		Why:  "a local fault (out of file descriptors, a cancelled dial) reads as the network path, so a healthy region is skipped as unreachable",
	},
	{
		Guard: "TestAWSHTTPClient_ConnectTimeouts", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "tr.OnProxyConnectResponse = proxyConnectResponse",
		New:  "tr.OnProxyConnectResponse = nil",
		Why:  "a proxy's 502 to CONNECT stays a bare status text, so a region the proxy cannot reach gets no verdict",
	},
	{
		Guard: "TestProbeRegion", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\tcase ctx.Err() != nil:\n\t\treturn regionProbe{cut: true}",
		New:  "\tcase false:\n\t\treturn regionProbe{cut: true}",
		Why:  "a dial the collection deadline cut reads as an unreachable endpoint, so a region the deadline stopped is reported as a network fault",
	},
	{
		Guard: "TestProbeRegion", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "return probeOutcome{class: class, source: credentialsSource(err)}",
		New:  "return probeOutcome{class: class}",
		Why:  "STS that cannot be reached for credentials is blamed on every region's endpoints",
	},
	{
		Guard: "TestCredentialBoundOutlastsAReadWindowAndARetry", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "var credentialBound = 150 * time.Second",
		New:  "var credentialBound = 150 * time.Millisecond",
		Why:  "a fetch that waits out one read window and then succeeds calls a working account's STS unreachable",
	},
	{
		Guard: "TestCollect_SilentSTSStopsTheSweepWithinBounds", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\tif fault := settleSweepCredentials(ctx, cfg); fault != \"\" {\n",
		New:  "\tif fault := settleSweepCredentials(ctx, cfg); false && fault != \"\" {\n",
		Why:  "the account check is the first call to find STS silent, minutes later, under an error that does not name STS",
	},
	{
		Guard: "TestCollect_SilentSTSStopsTheSweepWithinBounds", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\tfault, _ := settleCredentials(ctx, cfg)\n\treturn fault",
		New:  "\t_, _ = settleCredentials, cfg\n\treturn \"\"",
		Why:  "the account check is the first call to find STS silent, minutes later, under an error that does not name STS",
	},
	{
		Guard: "TestSettleCredentials_ARefusalIsNotUnreachable", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\t\tdefault:\n\t\t\tlog.FromContext(ctx).Warn().Err(err).Msg(\"credential fetch refused; the calls will fail on it as ever\")\n\t\t\treturn \"\", false\n",
		New:  "\t\tdefault:\n\t\t\tlog.FromContext(ctx).Warn().Err(err).Msg(\"credential fetch refused; the calls will fail on it as ever\")\n",
		Why:  "STS refusing the role is fetched again until the bound and then reads as STS unreachable, a permission fault reported as the network's",
	},
	{
		Guard: "TestSettleWith", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\t\t\tif lastConnect != \"\" {\n",
		New:  "\t\t\tif lastConnect != \"\" || true {\n",
		Why:  "one DNS or dial blip on the credential fetch stops the whole sweep",
	},
	{
		Guard: "TestCredentialsSource", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\t\tcase \"ec2imds\", \"endpoint-credentials\":\n\t\t\treturn baseSource\n",
		New:  "",
		Why:  "an unreachable instance or task role endpoint is reported as STS unreachable",
	},
	{
		Guard: "TestCollect_AccountCheckOnASilentSTSNamesSTS", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "fmt.Errorf(\"Collect: %w\", withCredentialsFault(err))",
		New:  "fmt.Errorf(\"Collect: %w\", err)",
		Why:  "an account check that failed on a silent STS fails under the bare call, not naming STS",
	},
	{
		Guard: "TestWithCredentialsFault", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\t\tif t, ok := err.(interface{ Timeout() bool }); ok && t.Timeout() {\n",
		New:  "\t\tif t, ok := err.(interface{ Timeout() bool }); ok && t.Timeout() && false {\n",
		Why:  "a read window that ran out under url.Error is not seen as STS not answering",
	},
	{
		Guard: "TestFailedToConnect", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "return errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil",
		New:  "return false",
		Why:  "net/http's minute for a CONNECT answer through an https:// proxy is not capped, three attempts a call",
	},
	{
		Guard: "TestSweepLedger_Skipped", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\tif cut == nil {\n\t\tl.unreachable = append(l.unreachable, scope)",
		New:  "\tif cut == nil || true {\n\t\tl.unreachable = append(l.unreachable, scope)",
		Why:  "a region the deadline also cut is named unreachable alone, so the budget note leaves out a scope the deadline left unread",
	},
	{
		Guard: "TestCollect_FullyUnreachableRegionKeepsGuardDutyUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\t\tswept.skipped(region, nil)\n\t\t\tgdUnread.unreachableRegion(region, probe.other)\n",
		New:  "",
		Why:  "a region skipped whole reaches no unread ledger, so a complete listing beside it closes the GuardDuty listing-unread finding on a falsely clean sweep",
	},
	{
		Guard: "TestCollect_FullyUnreachableRegionKeepsGuardDutyUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\t\tswept.skipped(region, nil)\n\t\t\tgdUnread.unreachableRegion",
		New:  "\t\t\tgdUnread.unreachableRegion",
		Why:  "a region skipped whole is missing from the unread scopes, so every reader of them takes the sweep for a full read",
	},
	{
		Guard: "TestCollect_FullyUnreachableRegionKeepsGuardDutyUnread", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\t\tgdUnread.unreachableRegion(region, probe.other)\n",
		New:  "",
		Why:  "the GuardDuty listing-unread finding does not name a region skipped whole, so its listing reads as not owed",
	},
	{
		Guard: "TestReportDenied_UnreachableWins", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "return denied && ec2Down == \"\"",
		New:  "return denied",
		Why:  "a region whose EC2 endpoint is unreachable is also reported denied, so the owner is told two contradictory causes",
	},
	{
		Guard: "TestCutScopes_LeaveTheUnreachableToTheirOwnNote", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\t\tif !slices.Contains(res.UnreachableScopes, s) {\n",
		New:  "\t\tif !slices.Contains(res.UnreachableScopes, s) || true {\n",
		Why:  "the budget note counts unreachable regions among the scopes the deadline left unread",
	},
	{
		Guard: "TestHTTPSProxy_HeldConnectIsBoundOnlyByTheProbe", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\t\tclass = fmt.Sprintf(\"no answer within %s\", probeTimeout())\n",
		New:  "",
		Why:  "behind an https:// proxy that holds the CONNECT, the probe finds nothing and every call waits net/http's minute",
	},
	{
		Guard: "TestProbeRegion", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "\tcase oth.source != \"\":\n",
		New:  "\tcase false:\n",
		Why:  "STS failing the second probe's credentials reads as the region's Lambda endpoint being unreachable",
	},
	{
		Guard: "TestConnectFailure", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_offered.go",
		Old:  "if errors.As(err, &held) {",
		New:  "if false && errors.As(err, &held) {",
		Why:  "a proxy that holds the CONNECT gets no verdict, so its calls are not capped and the retryer spends net/http's minute three times",
	},
	{
		Guard: "TestCapConnectRetries", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "tr.DialContext = boundProxyConnect(tr.DialContext)",
		New:  "_ = boundProxyConnect",
		Why:  "a proxy that holds the CONNECT holds each attempt for net/http's minute",
	},
	{
		Guard: "TestCapConnectRetries", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/proxy_connect.go",
		Old:  "if bytes.HasPrefix(p, []byte(\"CONNECT \")) {",
		New:  "if bytes.HasPrefix(p, []byte(\"NOCONNECT \")) {",
		Why:  "no connection is seen to open with CONNECT, so a held CONNECT is never bounded",
	},
	{
		Guard: "TestCollect_FullyUnreachableRegionIsSkippedWhole", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "if probe.ec2 != \"\" && probe.other != \"\" {",
		New:  "if false && probe.other != \"\" {",
		Why:  "a region neither probed endpoint of which connects runs every non-EC2 task into its connect timeouts, about ten times the probe's cost",
	},
	{
		Guard: "TestCollect_FullyUnreachableRegionIsSkippedWhole", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\t\totherProbe = lambdaProbe(rcfg)\n",
		New:  "\t\t\t_ = rcfg\n",
		Why:  "only EC2 is probed, so a fully unreachable region is taken for an EC2-only fault and its other tasks all run",
	},
	{
		Guard: "TestCollect_EC2UnreachableRegionSkipsEveryEC2Task", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/regional_services.go",
		Old:  "if h.skipEC2 && ec2 != \"\" && svc.host(region) == ec2 {",
		New:  "if h.skipEC2 && ec2 == \"-\" && svc.host(region) == ec2 {",
		Why:  "the catalogue's EC2 services (network ACLs, transit gateways, VPN, launch templates and the rest) still dial the unreachable EC2 endpoint",
	},
	{
		Guard: "TestProbeRegion_BoundedByItsOwnTimeout", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "pctx, cancel := context.WithTimeout(ctx, probeTimeout())",
		New:  "pctx, cancel := context.WithCancel(ctx)",
		Why:  "a proxy that holds the CONNECT holds the probe for net/http's minute per attempt, and the region is not found unreachable",
	},
	{
		Guard: "TestCollect_EC2UnreachableRegionSkipsEveryEC2Task", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "ec2Down := probe.ec2",
		New:  "ec2Down := probe.ec2[:0]",
		Why:  "a region whose EC2 endpoint the collector's network cannot reach runs every EC2 call into a connect timeout and holds the sweep",
	},
	{
		Guard: "TestCollect_EC2UnreachableRegionSkipsEveryEC2Task", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\tif ec2Down != \"\" {\n\t\t\ttasks = nil",
		New:  "\t\tif false {\n\t\t\ttasks = nil",
		Why:  "the EC2 reads of a region whose EC2 endpoint is unreachable still run, each into its connect timeouts",
	},
	{
		Guard: "TestCollect_UnreachableRegionIsSkippedFast", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "func (l *sweepLedger) skipped(scope string, cut error) {\n",
		New:  "func (l *sweepLedger) skipped(scope string, cut error) {\n\tl.read = append(l.read, scope)\n",
		Why:  "a region whose EC2 listings were never read is stamped read, so its absent inventory passes as a full read",
	},
	{
		Guard: "TestCollect_UnreachableRegionIsSkippedFast", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/unread.go",
		Old:  "\tl.unread = append(l.unread, scope)\n\tif cut == nil {\n\t\tl.unreachable = append(l.unreachable, scope)\n\t}\n",
		New:  "\tl.unread = append(l.unread, scope)\n\t_ = cut\n",
		Why:  "an unreachable region is not named unreachable, so the budget note counts a network fault among the deadline's unread scopes",
	},
	{
		Guard: "TestCollect_ProbeCutByTheDeadline", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\tif probe.cut {\n",
		New:  "\t\tif false {\n",
		Why:  "a region whose probe the deadline cut fans out its calls on a dead context and is stamped read for leading",
	},
	{
		Guard: "TestCollect_STSUnreachableStopsTheSweepOnce", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\tif probe.credentials != \"\" {\n",
		New:  "\t\tif false {\n",
		Why:  "STS that cannot be reached is reported once per region as that region's EC2 endpoint being unreachable",
	},
	{
		Guard: "TestUnreachableRegionsApply", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "if connectFailure(f.err) != \"\" {\n\t\t\tn++",
		New:  "if connectFailure(f.err) != \"\" || true {\n\t\t\tn++",
		Why:  "every failed read of the region's other services counts as unreachable, so a permission gap there reads as the network",
	},
	{
		Guard: "TestCollect_UnreachableRegionIsSkippedFast", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\tunreachable.apply(ctx, &result)\n",
		New:  "\t_ = unreachable\n",
		Why:  "the connector's note does not say the region was unreachable, so a network fault reads as a slow account or a permission gap",
	},
	{
		Guard: "TestUnreachableRegionsApply", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "budgetReason(ctx, result, fmt.Sprintf(\n\t\t\"%d %s not fully read",
		New:  "_ = append(result.PartialReasons, fmt.Sprintf(\n\t\t\"%d %s not fully read",
		Why:  "an unreachable region flags the sweep partial without saying why, so the owner cannot tell an egress problem from a permission one",
	},
	{
		Guard: "TestCollect_UnreachableRegionDoesNotLead", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "swept.finish(region, ctx.Err(), leads)",
		New:  "swept.finish(region, ctx.Err(), i == 0)",
		Why:  "an always-unreachable region takes the lead, so a region too big for the budget behind it is never stamped and starves every scope after it",
	},
	{
		Guard: "TestCollect_EC2UnreachableRegionSkipsEveryEC2Task", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "gdUnread.failed(region, err)",
		New:  "gdUnread.note(region, guardDutyErrReason(err))",
		Why:  "a GuardDuty listing that could not connect is reported as a failed read, and its finding tells the owner to grant permissions",
	},
	{
		Guard: "TestGuardDutyUnread_UnreachableListingNamesTheEgress", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/guardduty.go",
		Old:  "\t\tif u.unreachable[r] {\n",
		New:  "\t\tif false {\n",
		Why:  "the listing-unread finding tells the owner to grant GuardDuty permissions for a region the collector's network cannot reach",
	},
	{
		Guard: "TestCapConnectRetries", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/region_reach.go",
		Old:  "if *failures >= maxConnectAttempts {",
		New:  "if false {",
		Why:  "a call that cannot connect spends all of the retryer's attempts on connect timeouts",
	},
	{
		Guard: "TestCapConnectRetries", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "config.WithAPIOptions([]func(*middleware.Stack) error{capConnectRetries}),",
		New:  "config.WithAPIOptions([]func(*middleware.Stack) error{}),",
		Why:  "the connect-attempt cap is never installed on the collector's clients, so it caps nothing",
	},
	{
		Guard: "TestAWSHTTPClient_ConnectTimeouts", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "WithDialerOptions(func(d *net.Dialer) { d.Timeout = awsConnectTimeout }).",
		New:  "WithDialerOptions(func(d *net.Dialer) { d.Timeout = 30 * time.Second }).",
		Why:  "a dial to a blackholed endpoint waits the SDK's 30 s, so the probe takes three times longer to find an unreachable region",
	},
	{
		Guard: "TestAWSHTTPClient_ConnectTimeouts", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/auth.go",
		Old:  "tr.TLSHandshakeTimeout = awsConnectTimeout",
		New:  "tr.TLSHandshakeTimeout = 10 * time.Second",
		Why:  "the TLS handshake ignores the collector's connect timeout",
	},
	{
		Guard: "TestBuildContextPack_EPSSKnownOnlyFromALoadedScore", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "if s.epss != nil && s.epss.Loaded() {",
		New:  "if s.epss != nil {",
		Why:  "a catalog that has not loaded yet answers no score, and the context reports EPSS as measured",
	},
	{
		Guard: "TestServeFindingReadService_EPSSWiredWhenProviderExists", Pkg: "./cmd/graph",
		File: "cmd/graph/serve_epss.go",
		Old:  "svc.WithEPSS(scorer) // live EPSS probability for CVE findings",
		New:  "_ = scorer",
		Why:  "the serve read service is built without the EPSS provider, so every finding context reports EPSS 0",
	},
	{
		Guard: "TestContext_FactorsKnownFollowsTheRead", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/service.go",
		Old:  "out.FactorsKnown = factorsKnown",
		New:  "out.FactorsKnown = factorsKnown || true",
		Why:  "a failed factors read is served as a measured empty breakdown",
	},
	{
		Guard: "TestContext_ReasoningKnownFollowsTheRead", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/service.go",
		Old:  "case err == nil:",
		New:  "case true:",
		Why:  "a failed reasoning read is served as never reasoned",
	},
	{
		Guard: "TestSummarizeBlast_BoundsGraphListsAndKeepsCounts", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "if len(assets) <= limit {",
		New:  "if true {",
		Why:  "the blast graph lists grow with the package count and push the context past the MCP result cap",
	},
	{
		Guard: "TestBoundedGraphEdges_PrivilegeEscalationFirst", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "capped := len(out) > limit",
		New:  "capped := false",
		Why:  "the blast graph edge list is unbounded between the kept assets",
	},
	{
		Guard: "TestSummarizeBlast_CompleteWalkOverDisplayCapIsNotTruncated", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "s.GraphAssetsTruncated = len(kept) < len(br.Assets)\n",
		New:  "s.GraphAssetsTruncated = len(kept) < len(br.Assets)\n\ts.Truncated = s.Truncated || s.GraphAssetsTruncated\n",
		Why:  "the display cap of the graph list leaks into Blast.Truncated, so a complete walk re-reasons and reads as a lower bound",
	},
	{
		Guard: "TestClassifyDeploy", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "case !ev.ImageLineage || ev.Truncated || !inv.Complete():",
		New:  "case !ev.ImageLineage || ev.Truncated:",
		Why:  "a package nothing was found running is called absent while a container runtime has no workload inventory: absence of evidence read as clean",
	},
	{
		Guard: "TestBuildWorkloadInventory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "return w.Sources > 0 && !w.Truncated && len(w.Unread) == 0",
		New:  "return !w.Truncated && len(w.Unread) == 0",
		Why:  "an estate with no workload inventory source at all counts as fully inventoried, so every package is absent",
	},
	{
		Guard: "TestKEV_FloorFollowsDeployState", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\tif state == asset.DeployAbsent {\n\t\tfactor.Floor = ThresholdHigh",
		New:  "\tif state != asset.DeployDeployed {\n\t\tfactor.Floor = ThresholdHigh",
		Why:  "an unknown deploy state is treated as absent, so a KEV package in an uninventoried estate loses its page floor",
	},
	{
		Guard: "TestKEV_FloorFollowsDeployState", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\t\tfactor.Floor = ThresholdHigh\n",
		New:  "\t\tfactor.Floor = ThresholdPage\n",
		Why:  "the KEV floor ignores deploy state, so a package that provably runs nowhere still pages",
	},
	{
		Guard: "TestSupplyChainExposure_UnknownDeployStateFactor", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain.go",
		Old:  "\t\tif state == asset.DeployAbsent || !de.imageLineage {",
		New:  "\t\tif state != asset.DeployDeployed || !de.imageLineage {",
		Why:  "an unknown deploy state earns no factor, so a critical with an unread lineage stays in monitor like a proven-absent one",
	},
	{
		Guard: "TestPackageDeployState", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain.go",
		Old:  "if asset.NeedsInventory(ev) && s.Inventory != nil {",
		New:  "if false {",
		Why:  "the scorer never reads workload inventory coverage, so a package no workload runs is classified without it",
	},
	{
		Guard: "TestPackageContext_DeployStateAndExposureFromImageLineage", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "path.RepoRead == LineageUnavailable || path.WorkloadRead == LineageUnavailable",
		New:  "false",
		Why:  "a lineage read that failed is classified like one that found nothing, so the context reports absent for a package it never looked up",
	},
	{
		Guard: "TestPackageContext_DeployStateAndExposureFromImageLineage", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "(path.DeployState == asset.DeployAbsent || path.runtimeProven)",
		New:  "true",
		Why:  "exposure of a package with unknown deploy state is reported as measured none instead of unknown",
	},
	{
		Guard: "TestPackageContext_UnreadSBOMLineageIsAGapOnlyForAPackageItCouldCarry", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "\tsbomGapOnly := path.runtimeOnly && path.RepoRead == LineageUnknown\n",
		New:  "\tsbomGapOnly := false\n",
		Why:  "the context calls a distro package's exposure unknown beside a must-fix contained verdict that rests on its runtime lineage",
	},
	{
		Guard: "TestPackageContext_UnreadSBOMLineageIsAGapOnlyForAPackageItCouldCarry", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "\tsbomGapOnly := path.runtimeOnly && path.RepoRead == LineageUnknown\n",
		New:  "\tsbomGapOnly := path.RepoRead == LineageUnknown\n",
		Why:  "a language package with repository SBOMs unread reads as measured unexposed, though an unread repository may deploy it",
	},
	{
		Guard: "TestAssessSupplyChainMustFix_ContainedNeedsEveryDeployPathRead", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\t\treturn supplyChainContained(ctx, f, scReach)\n",
		New:  "\t\treturn MustFixContained, \"package is deployed but not internet-reachable — internal/lateral risk only\"\n",
		Why:  "a package is contained while the repository SBOMs that could deploy it elsewhere are unread, beside a context that calls its exposure unknown",
	},
	{
		Guard: "TestAssessSupplyChainMustFix_ContainedNeedsEveryDeployPathRead", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_supply_chain.go",
		Old:  "\tcase asset.RuntimeOnlyPackage(f.ResourceID):\n",
		New:  "\tcase asset.RuntimeOnlyPackage(f.ResourceID) && false:\n",
		Why:  "a distro package proven unreachable on its only deploy path is dropped to blank for an SBOM lineage that cannot carry it",
	},
	{
		Guard: "TestSupplyChainExposure_RepoSBOMFullyRead", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain.go",
		Old:  "\treturn cov.FullyRead(), nil\n",
		New:  "\treturn cov.Read > 0, nil\n",
		Why:  "a partly read SBOM coverage vouches for the repository lineage, so a package is contained while unread repositories may deploy it",
	},
	{
		Guard: "TestRuntimeOnlyPackage", Pkg: "./internal/app/asset",
		File: "internal/app/asset/domain.go",
		Old:  "var runtimeOnlyPurlTypes = []string{\"apk\", \"deb\", \"rpm\", \"alpm\"}",
		New:  "var runtimeOnlyPurlTypes = []string{\"apk\", \"deb\", \"rpm\", \"alpm\", \"golang\"}",
		Why:  "a language package, which a repository manifest can declare, is contained on its runtime lineage with its SBOM lineage unread",
	},
	{
		Guard: "TestRuntimeProven", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "\treturn ClassifyDeploy(ev, inv) == DeployDeployed && !ev.Truncated && (!ev.ImageLineage || inv.Complete())\n",
		New:  "\treturn ClassifyDeploy(ev, inv) == DeployDeployed && !ev.Truncated\n",
		Why:  "a package running on one inventoried ECS service is proven to run nowhere else while an EKS cluster nothing inventories may run its image",
	},
	{
		Guard: "TestAssessMustFix_DistroPackageContainedNeedsRuntimeProof", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_supply_chain.go",
		Old:  "\tproven, err := scReach.PackageRuntimeProven(ctx, f.ResourceID)\n",
		New:  "\tproven, err := scReach.PackageRuntimeProven(ctx, f.ResourceID)\n\tproven, err = true, nil\n",
		Why:  "an unreached package node reads ReachNone whether or not anything runs it, so an image no workload runs, or one an uninventoried cluster may run, is contained",
	},
	{
		Guard: "TestAssessMustFix_DistroPackageContainedNeedsRuntimeProof", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain.go",
		Old:  "\tif asset.NeedsInventory(ev) && s.Inventory != nil {\n",
		New:  "\tif !ev.Running && asset.NeedsInventory(ev) && s.Inventory != nil {\n",
		Why:  "a running package's inventory is never read, so no package on an inventoried ECS service can ever be proven contained",
	},
	{
		Guard: "TestPackageDeployState_RunningPackageIsDeployedButUnprovenWithoutInventory", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain.go",
		Old:  "\t\t\tif !ev.Running {\n\t\t\t\treturn asset.DeployUnknown, asset.WorkloadInventory{}, false,",
		New:  "\t\t\tif true {\n\t\t\t\treturn asset.DeployUnknown, asset.WorkloadInventory{}, false,",
		Why:  "an inventory read failure, which only withholds the runtime proof, fails the score of every running package",
	},
	{
		Guard: "TestPackageContext_DeployedExposureNeedsEveryRuntimeInventoried", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "(path.DeployState == asset.DeployAbsent || path.runtimeProven)",
		New:  "path.DeployState != asset.DeployUnknown",
		Why:  "the context measures a deployed package as unexposed while an uninventoried cluster may run it, beside a must-fix that leaves it uncontained",
	},
	{
		Guard: "TestRenderAdjudicationContext_BlastKnownness", Pkg: "./internal/jobs",
		File: "internal/jobs/adjudicate.go",
		Old:  "\tcase pack.Blast.Known && pack.Blast.LowerBound != \"\":\n",
		New:  "\tcase false && pack.Blast.Known && pack.Blast.LowerBound != \"\":\n",
		Why:  "the adjudicator reads an AWS role's floor as a complete count, so \"1 reachable asset\" reads as reaches little",
	},
	{
		Guard: "TestDecide_BlastRadiusLowerBound_PropagatesToDecisionAuditAndCache", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\t\t// The floor flag is only meaningful on a measured walk.\n\t\tBlastRadiusLowerBound:       blastKnown && blastIsFloor(br),\n",
		New:  "\t\t// The floor flag is only meaningful on a measured walk.\n\t\tBlastRadiusLowerBound:       false,\n",
		Why:  "a decision on a floor loses the flag, so the webhook, the alert and the refine prompt show a bare count",
	},
	{
		Guard: "TestDecide_BlastRadiusLowerBound_PropagatesToDecisionAuditAndCache", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\t\t\tBlastRadiusLowerBound: blastKnown && blastIsFloor(br),\n",
		New:  "",
		Why:  "the reasoning cache entry loses the flag, so the governance queue and its approval email show a floor as a complete count",
	},
	{
		Guard: "TestDecide_BlastRadiusLowerBound_PropagatesToDecisionAuditAndCache", Pkg: "./internal/app/respond",
		File: "internal/app/respond/audit.go",
		Old:  "\t\t\"blast_radius_lower_bound\":        d.BlastRadiusLowerBound,\n",
		New:  "",
		Why:  "the audit details lose the flag, so the Decisions page and the refine prompt read a floor as complete",
	},
	{
		Guard: "TestDecisionWebhook_CarriesBlastRadiusLowerBound", Pkg: "./internal/app/respond",
		File: "internal/app/respond/webhook.go",
		Old:  "\t\t\tBlastRadiusLowerBound: d.BlastRadiusLowerBound,\n",
		New:  "",
		Why:  "a webhook receiver routing on blast_radius reads a floor as a complete small reach",
	},
	{
		Guard: "TestRefineBlastRadius_LowerBound", Pkg: "./internal/app/respond",
		File: "internal/app/respond/refine_handler.go",
		Old:  "\tif floor, _ := details[\"blast_radius_lower_bound\"].(bool); floor {\n",
		New:  "\tif floor, _ := details[\"blast_radius_lower_bound\"].(bool); false && floor {\n",
		Why:  "the refine prompt tells the model a floor is the decision's whole reach",
	},
	{
		Guard: "TestCoVe_DestructiveActionOnAFloorNeedsAHuman", Pkg: "./internal/app/respond",
		File: "internal/app/respond/cove.go",
		Old:  "\t} else if destructive(plan.ActionClass) && blastKnown && br.LowerBound != \"\" {\n",
		New:  "\t} else if false && destructive(plan.ActionClass) && blastKnown && br.LowerBound != \"\" {\n",
		Why:  "the circuit breaker clears a destructive action on an AWS role whose floor sits under its threshold, though the unmodelled grants may exceed it",
	},
	{
		Guard: "TestResolve_ApprovalPayloadCarriesBlastRadiusLowerBound", Pkg: "./internal/app/govern",
		File: "internal/app/govern/resolve_targets.go",
		Old:  "\t\tp.BlastRadiusLowerBound = p.BlastRadiusLowerBound || e.BlastRadiusLowerBound\n",
		New:  "\t\tp.BlastRadiusLowerBound = p.BlastRadiusLowerBound && e.BlastRadiusLowerBound\n",
		Why:  "one exact finding clears the cluster's floor flag, so the approval payload shows a floored max as complete",
	},
	{
		Guard: "TestClusterQueue_BlastRadiusLowerBound", Pkg: "./internal/app/govern",
		File: "internal/app/govern/service.go",
		Old:  "\t\tit.BlastRadiusLowerBound = it.BlastRadiusLowerBound || e.BlastRadiusLowerBound\n",
		New:  "\t\tit.BlastRadiusLowerBound = it.BlastRadiusLowerBound && e.BlastRadiusLowerBound\n",
		Why:  "the queue card shows a cluster's floored max as a complete count",
	},
	{
		Guard: "TestBlastRadiusText_LowerBound", Pkg: "./internal/app/govern",
		File: "internal/app/govern/email_notifier.go",
		Old:  "\tif r.BlastRadiusLowerBound {\n",
		New:  "\tif false && r.BlastRadiusLowerBound {\n",
		Why:  "the approval email, the human-authorization surface, shows a floor as a confident small number",
	},
	{
		Guard: "TestDecisionBlastText", Pkg: "./cmd/graph",
		File: "cmd/graph/alert_adapters.go",
		Old:  "\tcase d.BlastRadiusLowerBound:\n",
		New:  "\tcase false:\n",
		Why:  "the decision alert shows a floor as a bare count",
	},
	{
		Guard: "TestRepoSBOMCoverage_ReusesTheReadBriefly", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_lineage.go",
		Old:  "\tif !c.at.IsZero() && now.Sub(c.at) < sbomCoverageTTL {\n",
		New:  "\tif !c.at.IsZero() {\n",
		Why:  "a coverage read is reused forever, so a repository SBOM read after it never makes the repository lineage complete",
	},
	{
		Guard: "TestBuildWorkloadInventory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "managedClusterTypes = []string{\"eks_cluster\", \"gke_cluster\", \"oci_oke_cluster\", \"azure_aks_cluster\"}",
		New:  "managedClusterTypes = []string{\"eks_cluster\", \"gke_cluster\", \"oci_oke_cluster\"}",
		Why:  "AKS clusters are collected but not counted as runtimes, so an estate with ECS and AKS reads absent for the images AKS runs",
	},
	{
		Guard: "TestBuildWorkloadInventory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "case fresh(a) && a.Metadata[\"standalone_tasks\"] == \"0\":",
		New:  "case fresh(a):",
		Why:  "an ECS cluster whose running images were not read, or that runs standalone tasks with no runs_image edge, vouches for an inventory it does not have",
	},
	{
		Guard: "TestBuildWorkloadInventory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "fresh := func(a Asset) bool { return a.LastSeen.After(now.Add(-graphschema.EdgeFreshnessWindow)) }",
		New:  "fresh := func(a Asset) bool { return a.LastSeen.After(now.Add(-inventoryGoneAfter)) }",
		Why:  "an inventory source is trusted for 7 days though the runs_image edges it vouches for expire after 48 hours",
	},
	{
		Guard: "TestBuildWorkloadInventory_DeadConnectorDoesNotHideALiveCluster", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "return deleted[a.ID] || (!hw.IsZero() && a.LastSeen.Before(hw.Add(-inventoryGoneAfter)))",
		New:  "return deleted[a.ID] || (!hw.IsZero() && a.LastSeen.Before(now.Add(-inventoryGoneAfter)))",
		Why:  "a cluster is gone by its own age, so a dead connector drops a live uninventoried cluster from the gap and its images read absent",
	},
	{
		Guard: "TestPackageContext_WorkloadsPastTheCapAreNotReadAsUnexposed", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "path.WorkloadRead = readWorst(path.WorkloadRead, LineageTruncated)",
		New:  "_ = LineageTruncated",
		Why:  "workloads cut from the listed sample leave the read complete, so an exposed workload past the cap reads as not exposed",
	},
	{
		Guard: "TestBuildWorkloadInventory_RevokedAccountRoleDoesNotHideItsClusters", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "return RuntimeScope{Type: a.Type, ConnectorID: a.Metadata[\"prov_connector_id\"], AccountID: a.AccountID, Region: a.Region}",
		New:  "return RuntimeScope{Type: a.Type, Region: a.Region}",
		Why:  "liveness is judged per type for the whole estate, so a dead connector or a revoked account role drops its live uninventoried clusters from the gap",
	},
	{
		Guard: "TestBuildWorkloadInventory_DeadConnectorDoesNotHideALiveCluster", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "return RuntimeScope{Type: a.Type, ConnectorID: a.Metadata[\"prov_connector_id\"], AccountID: a.AccountID, Region: a.Region}",
		New:  "return RuntimeScope{Type: a.Type, AccountID: a.AccountID, Region: a.Region}",
		Why:  "liveness ignores the connector, so one live connector's fresh clusters of a type hide a dead connector's",
	},
	{
		Guard: "TestBuildWorkloadInventory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "\t\t\tif !gone(a) {\n\t\t\t\tinv.Unread = append(inv.Unread, unread(a))\n\t\t\t}\n\t\t\tcontinue",
		New:  "\t\t\tcontinue",
		Why:  "a self-hosted Kubernetes connector that has gone quiet is skipped instead of unread, though it no longer vouches for its pods",
	},
	{
		Guard: "TestBuildWorkloadInventory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "\t\tcase !gone(a):\n\t\t\tinv.Unread = append(inv.Unread, unread(a))\n\t\t}\n\t}\n\tfor _, t := range managedClusterTypes",
		New:  "\t\t}\n\t}\n\tfor _, t := range managedClusterTypes",
		Why:  "a stale Cloud Run service is ignored instead of unread",
	},
	{
		Guard: "TestService_WorkloadInventory_GoneUsesTheScopeHighWaterAndDeletionProofs", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_retirement.go",
		Old:  "if !observedBeforeDeletion(a.LastSeen, proofs[a.ID]) {",
		New:  "if false {",
		Why:  "a deletion proof older than the last sighting still marks a cluster that reappeared as gone",
	},
	{
		Guard: "TestService_WorkloadInventory_GoneUsesTheScopeHighWaterAndDeletionProofs", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "if highWater, err = s.repo.RuntimeHighWaters(ctx); err != nil {",
		New:  "if highWater, err = map[RuntimeScope]time.Time{}, error(nil); err != nil {",
		Why:  "the service never fetches the scope high-water marks, so no stale runtime is ever judged against its own scope",
	},
	{
		Guard: "TestService_WorkloadInventory_GoneUsesTheScopeHighWaterAndDeletionProofs", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "if deleted, err = s.VerifyDeletedAssets(ctx, stale); err != nil {",
		New:  "if err != nil {",
		Why:  "the service never reads deletion proofs, so a deleted runtime with live peers elsewhere stays in the gap forever",
	},
	{
		Guard: "TestBuildWorkloadInventory_QuietRegionStaysUnread", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "return RuntimeScope{Type: a.Type, ConnectorID: a.Metadata[\"prov_connector_id\"], AccountID: a.AccountID, Region: a.Region}",
		New:  "return RuntimeScope{Type: a.Type, ConnectorID: a.Metadata[\"prov_connector_id\"], AccountID: a.AccountID}",
		Why:  "liveness ignores the region, so a region the collector can no longer read ages against fresh peers elsewhere and its live uninventoried runtimes read as gone",
	},
	{
		Guard: "TestService_WorkloadInventory_DeletionProofsAreReadInBatches", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_retirement.go",
		Old:  "chunk := ids[start:min(start+deletionProofBatch, len(ids))]",
		New:  "chunk := ids[start:]",
		Why:  "the deletion-proof read is unbounded, so one IN clause carries every stale id",
	},
	{
		Guard: "TestClassifyGHASErr", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "\tcase strings.Contains(msg, \"not accessible by\"):\n\t\treturn skipPermission\n",
		New:  "\tcase strings.Contains(msg, \"not accessible by\"):\n\t\treturn skipUnlicensed\n",
		Why: "a 403 for a permission the App was never granted is read as a repository without the feature, so a " +
			"connector that cannot read any alert reports its alerts as absent",
	},
	{
		Guard: "TestCollectGHAS_MissingAppPermissionIsUnknownAndNamed", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "\t\tif n := s.denied[kind]; n > 0 {\n",
		New:  "\t\tif n := s.denied[kind]; n > 1<<40 {\n",
		Why: "a missing alerts permission no longer marks the sweep partial, and the connector reads healthy with its " +
			"alerts unknown",
	},
	{
		Guard: "TestCollectGHAS_RefusedPermissionIsNotAskedForTheRestOfTheOrg", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "\t\t\t\t\t\tcsDenied.Store(true)\n",
		New:  "\t\t\t\t\t\t_ = 0\n",
		Why: "every repository of an org is asked for code-scanning alerts after the App was refused the permission, " +
			"spending the installation's request budget on answers already known",
	},
	{
		Guard: "TestCollectGHAS_PermissionAnswerCarriesThroughDoJSON", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  "\t\t\tmessage:     errorMessage(peekBody(resp)),\n",
		New:  "\t\t\tmessage:     \"\",\n",
		Why: "the 403 message never reaches the classifier, so every refusal is an unexplained 403 and a licensing or " +
			"permission answer cannot be told apart",
	},
	{
		Guard: "TestSweepCost", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  "\t\t\treq.Header.Set(\"If-None-Match\", etag)\n", New: "\t\t\t_ = etag\n",
		Why: "every GET of an unchanged repository is asked unconditionally again, and each one is charged to the " +
			"installation's hourly budget instead of coming back a free 304",
	},
	{
		Guard: "TestSweepCost", Pkg: "./internal/collect/github",
		File: "internal/collect/github/repository_sources.go",
		Old:  "\t\ttreeSHA := cache.heads[r.FullName]\n", New: "\t\ttreeSHA := \"\"\n",
		Why: "an unchanged repository lists its whole tree every sweep only to learn it did not change",
	},
	{
		Guard: "TestSweepCost", Pkg: "./internal/collect/github",
		File: "internal/collect/github/repository_sources.go",
		Old:  "\tc.prefetchSources(ctx, baseURL, token, r)\n", New: "",
		Why: "a changed repository reads each of up to a thousand files with a REST request of its own",
	},
	{
		Guard: "TestCappedReadsAreStillTheTreesDerivation", Pkg: "./internal/collect/github",
		File: "internal/collect/github/identity_harvest.go",
		Old:  "\tif capped > 0 {\n", New: "\tif capped > 0 {\n\t\tcache.markIncomplete()\n",
		Why: "a repository over the harvest cap is never stored, so the largest repositories are read in full " +
			"every sweep and spend the budget the rest of the installation needs",
	},
	{
		Guard: "TestCappedReadsAreStillTheTreesDerivation", Pkg: "./internal/collect/github",
		File: "internal/collect/github/k8s_ingest.go",
		Old:  "\t\tif len(paths) >= k8sManifestMaxFiles {\n", New: "\t\tif len(paths) >= k8sManifestMaxFiles {\n\t\t\trepositoryCache(ctx).markIncomplete()\n",
		Why: "a repository over the manifest cap is never stored and is read in full every sweep",
	},
	{
		Guard: "TestEmptyRepositoryTreeIsAskedOncePerRead", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\tif cache.empty(key) {\n", New: "\tif false && cache.empty(key) {\n",
		Why: "each reader of an empty repository asks for its tree again and is told 409 again",
	},
	{
		Guard: "TestCollectReviewRequirements_TimedOutBatchIsSplit", Pkg: "./internal/collect/github",
		File: "internal/collect/github/reviewrequirement.go",
		Old:  "\tif !splittable || len(batch) < 2*reviewMinSplit || ctx.Err() != nil {\n", New: "\tif _ = splittable; true {\n",
		Why: "a batch GitHub times out on is never asked again in smaller parts, so every repository in it stays unknown " +
			"and a code fix in any of them waits for a person's approval",
	},
	{
		Guard: "TestCollectReviewRequirements_TimedOutBatchIsSplit", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ratelimit.go",
		Old:  "\tno, _ := ctx.Value(noServerRetryKey{}).(bool)\n\treturn !no\n", New: "\t_, _ = ctx.Value(noServerRetryKey{}).(bool)\n\treturn true\n",
		Why: "a review query GitHub timed out on is sent twice more as it was before it is split, tripling the cost of an outage",
	},
	{
		Guard: "TestCollectReviewRequirements_RateLimitIsNotSplit", Pkg: "./internal/collect/github",
		File: "internal/collect/github/reviewrequirement.go",
		Old:  "\t\tif len(e.Path) == 0 && e.Type == \"RATE_LIMITED\" {\n", New: "\t\tif false && e.Type == \"RATE_LIMITED\" {\n",
		Why: "a GraphQL rate limit is split as if the query were too large, spending more of a budget that is gone",
	},
	{
		Guard: "TestCollectReviewRequirements_PhaseBudgetBoundsAnOutage", Pkg: "./internal/collect/github",
		File: "internal/collect/github/reviewrequirement.go",
		Old:  "\tctx, cancel := context.WithTimeout(ctx, reviewPhaseBudget)\n", New: "\tctx, cancel := context.WithCancel(ctx)\n",
		Why: "a GraphQL outage holds the review phase, and the source scan waiting on it, until the sweep's deadline",
	},
	{
		Guard: "TestTerraformCapIsStillTheTreesDerivation", Pkg: "./internal/collect/github",
		File: "internal/collect/github/iac.go",
		Old:  "\t\t\t// The cap stops every read of the same tree at the same file, so\n",
		New:  "\t\t\trepositoryCache(ctx).markIncomplete()\n\t\t\t// The cap stops every read of the same tree at the same file, so\n",
		Why:  "a repository over the Terraform cap is never stored and is read in full every sweep",
	},
	{
		Guard: "TestGHASAlertReadsHideSecretsAndAreNeverKept", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "/orgs/%s/secret-scanning/alerts?state=open&hide_secret=true&per_page=%d", New: "/orgs/%s/secret-scanning/alerts?state=open&per_page=%d",
		Why: "the org's open secret-scanning listing comes back with every leaked secret's plaintext in the body",
	},
	{
		Guard: "TestGHASAlertReadsHideSecretsAndAreNeverKept", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "/repos/%s/secret-scanning/alerts?state=open&hide_secret=true&per_page=%d", New: "/repos/%s/secret-scanning/alerts?state=open&per_page=%d",
		Why: "a repository's open secret-scanning listing comes back with every leaked secret's plaintext in the body",
	},
	{
		Guard: "TestGHASAlertReadsHideSecretsAndAreNeverKept", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_closed.go",
		Old:  "/orgs/%s/secret-scanning/alerts?state=resolved&sort=updated&direction=desc&hide_secret=true",
		New:  "/orgs/%s/secret-scanning/alerts?state=resolved&sort=updated&direction=desc",
		Why:  "the org's resolved secret-scanning listing comes back with each secret's plaintext in the body",
	},
	{
		Guard: "TestGHASAlertReadsHideSecretsAndAreNeverKept", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_closed.go",
		Old:  "/repos/%s/secret-scanning/alerts?state=resolved&sort=updated&direction=desc&hide_secret=true",
		New:  "/repos/%s/secret-scanning/alerts?state=resolved&sort=updated&direction=desc",
		Why:  "a repository's resolved secret-scanning listing comes back with each secret's plaintext in the body",
	},
	{
		Guard: "TestGHASAlertReadsHideSecretsAndAreNeverKept", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  " && etags != nil && etagCacheable(req) {", New: " && etags != nil {",
		Why: "GHAS alert bodies are kept in the ETag cache across sweeps, in memory, for as long as the worker runs",
	},
	{
		Guard: "TestETagStoreBoundsEveryInstallationTogether", Pkg: "./internal/collect/github",
		File: "internal/collect/github/conditional.go",
		Old:  "\tfor total > s.max {\n", New: "\tfor false && total > s.max {\n",
		Why: "every installation keeps its own full cache, so the worker's ETag memory grows with the connector count",
	},
	{
		Guard: "TestETagStoreBoundsEveryInstallationTogether", Pkg: "./internal/collect/github",
		File: "internal/collect/github/conditional.go",
		Old:  "\t\tif name != scope && now.Sub(other.lastUsed) > s.idle {\n", New: "\t\tif false && now.Sub(other.lastUsed) > s.idle {\n",
		Why: "a deleted connector's or rotated installation's cache is held for as long as the worker runs",
	},
	{
		Guard: "TestSBOMRateLimitStopsTheSecondPass", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sweep_read.go",
		Old:  "\tif len(after) > 0 && rateLimited {\n", New: "\tif len(after) > 0 && false {\n",
		Why: "after GitHub rate limited the SBOM reads, the second pass asks again for every repository the heads query missed",
	},
	{
		Guard: "TestCollectReviewRequirements_PhaseBudgetBoundsAnOutage", Pkg: "./internal/collect/github",
		File: "internal/collect/github/reviewrequirement.go",
		Old:  "\t\tif errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil {\n",
		New:  "\t\tif false && errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil {\n",
		Why:  "a review phase that ran out of budget leaves its tail unknown without saying why or how many",
	},
	{
		Guard: "TestETagCacheIsKeptPerInstallation", Pkg: "./internal/collect/github",
		File: "internal/collect/github/conditional.go",
		Old:  "\treturn context.WithValue(ctx, etagScopeKey{}, baseURL+\"\\x00\"+installationID)\n",
		New:  "\treturn context.WithValue(ctx, etagScopeKey{}, baseURL+\"\\x00\"+installationID[:0])\n",
		Why:  "one installation's kept body answers another installation's request, and its reads evict the other's entries",
	},
	{
		Guard: "TestETagCacheErrorPaths", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  "\tif resp.StatusCode != wantStatus {\n\t\tetags.forget(key)\n", New: "\tif resp.StatusCode != wantStatus {\n",
		Why: "a resource that answered 404 or 403 keeps its old body, and a later 304 would serve it as current",
	},
	{
		Guard: "TestETagCacheErrorPaths", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  "\tif resp.StatusCode == http.StatusNotModified && cached != nil {\n",
		New: "\tif resp.StatusCode == http.StatusNotModified && cached == nil {\n\t\treturn nil\n\t}\n" +
			"\tif resp.StatusCode == http.StatusNotModified && cached != nil {\n",
		Why: "a 304 with no kept body decodes nothing and reads as a successful, empty answer",
	},
	{
		Guard: "TestPrefetchLeavesFilesRESTWouldNotInlineToTheirReader", Pkg: "./internal/collect/github",
		File: "internal/collect/github/source_prefetch.go",
		Old:  "\t\tif e.Size < prefetchMaxFileBytes && e.Size <= iacMaxFileBytes && isGitSHA(e.SHA) {\n",
		New:  "\t\tif e.Size <= iacMaxFileBytes && isGitSHA(e.SHA) {\n",
		Why:  "a file REST skips as too large to inline is read as text when its batch succeeds, so its rows flip between sweeps",
	},
	{
		Guard: "TestSweepWithSomeHeadsUnreadReadsEverySBOM", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sweep_read.go",
		Old:  "\t\tmaps.Copy(treeSHAs, cache.heads)\n", New: "\t\ttreeSHAs = cache.heads\n",
		Why: "a repository the heads query missed reads its SBOM without the tree its sources listed, so it is never stored and is read again every sweep",
	},
	{
		Guard: "TestSBOMReadAllowed", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom_budget.go",
		Old:  "\treturn remaining-sbomCallsPerRead > max(sbomBudgetFloorMin, limit/sbomBudgetFloorShare)\n", New: "\treturn remaining|limit >= 0\n",
		Why: "the SBOM reads spend the REST budget the source scan running beside them needs",
	},
	{
		Guard: "TestRateStateIsKeptPerResource", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ratelimit.go",
		Old:  "\t} else if resource != \"\" {\n\t\tgetRateStateFor(token, resource).update(resp)\n\t\treturn\n\t}\n", New: "\t}\n",
		Why: "a GraphQL answer overwrites what is left of the REST budget, so REST requests wait for a window they still have",
	},
	{
		Guard: "TestPeekBodyLeavesTheBodyReadable", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ratelimit.go",
		Old:  "\t}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}\n",
		New:  "\t}{io.MultiReader(bytes.NewReader(nil), resp.Body), resp.Body}\n",
		Why: "reading a 403 body to classify it leaves the caller an empty body, which read as a secondary limit " +
			"that has no message",
	},
	{
		Guard: "TestCollectPackages_ReadBudgetBoundsASweepAndTheRestIsReadNext", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom.go",
		Old:  "\t\tbudget = readBudget\n",
		New:  "\t\tbudget = len(candidates)\n",
		Why: "every repository of a large installation is read in one sweep again, and the SBOM phase spends the rest " +
			"of the installation's request budget and fails the remainder",
	},
	{
		Guard: "TestPlanSBOMReads", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom_budget.go",
		Old:  "\t\treturn a.lastAttempt.Before(b.lastAttempt)\n",
		New:  "\t\treturn a.lastAttempt.After(b.lastAttempt)\n",
		Why: "the most recently attempted repositories are read first, so the same few are read every sweep and the " +
			"rest are never reached",
	},
	{
		Guard: "TestCollectPackages_RateLimitStopsTheSweepsReads", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom.go",
		Old:  "\t\t\t\tcase sbomRateLimited:\n\t\t\t\t\trateLimited.Store(true)\n",
		New:  "\t\t\t\tcase sbomRateLimited:\n",
		Why: "a rate-limited read no longer stops the sweep, so every remaining repository asks GitHub in turn and " +
			"keeps hitting the limit",
	},
	{
		Guard: "TestCollectPackages_RetryDelaysAreRemembered", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom.go",
		Old:  "\t\tif now.Before(st.Until) {\n",
		New:  "\t\tif false && now.Before(st.Until) {\n",
		Why: "a repository without the dependency graph, or one that failed, is asked for again every sweep and holds " +
			"a place in the read budget that another repository needs",
	},
	{
		Guard: "TestSBOMRollup", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom_budget.go",
		Old:  "\treturn r.rateLimited + r.failed + r.skipped + r.backoff\n",
		New:  "\treturn r.rateLimited + r.failed + r.backoff\n",
		Why: "repositories deferred by the read budget are not counted unread, so a sweep that read a fraction of the " +
			"estate reports no reason and the connector reads healthy",
	},
	{
		Guard: "TestClassifySBOMErr", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom_budget.go",
		Old:  "\tcase errors.Is(err, errRateLimitWait):\n\t\treturn sbomRateLimited\n",
		New:  "\tcase errors.Is(err, errRateLimitWait):\n\t\treturn sbomFailed\n",
		Why: "rate-limit starvation is recorded as a failed read with a retry delay, so the sweep keeps asking GitHub " +
			"and the repository is shut out for an hour",
	},
	{
		Guard: "TestCollect_DeadlineDuringSourceScanKeepsTheReadPart", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  "\t\treturn cutResult(result, repos, sources.Read, closures, cutPhase), nil\n",
		New:  "\t\tcut := cutResult(result, repos, sources.Read, closures, cutPhase)\n\t\tcut.CompletedEnumerations = result.CompletedEnumerations\n\t\treturn cut, nil\n",
		Why:  "a sweep the deadline cut still claims its listings complete, so an unread repository or what it declares can be retired for its absence",
	},
	{
		Guard: "TestCollect_DeadlineDuringSourceScanKeepsTheReadPart", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sweep_cut.go",
		Old:  "\t\tif a.Type == \"github_repo\" && !read[a.ID] {\n",
		New:  "\t\tif false {\n",
		Why:  "an unread repository is written with the facts the cut left unread missing, overwriting what the last sweep that read it saw",
	},
	{
		Guard: "TestCollect_DeadlineDuringSourceScanKeepsTheReadPart", Pkg: "./internal/collect/github",
		File: "internal/collect/github/repository_sources.go",
		Old:  "\t\t\tif ctx.Err() != nil {\n\t\t\t\tout.Workflows.Complete = false\n\t\t\t\treturn\n\t\t\t}\n",
		New:  "",
		Why:  "a repository the deadline cut mid-scan counts as read and its incomplete rows are kept",
	},
	{
		Guard: "TestSweepOrder_LeastRecentlyReadFirst", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sweep_cut.go",
		Old:  "\tslices.SortStableFunc(out, func(a, b repo) int { return reads[a.FullName].Compare(reads[b.FullName]) })\n",
		New:  "\t_ = reads\n",
		Why:  "every sweep reads repositories in the listing order, so one the budget always cuts never reaches the same tail",
	},
	{
		Guard: "TestCollect_SBOMRollupReachesThePartialReasons", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  "\t\tif sbomRollup.gap() {\n\t\t\tcauses.gap(reason)\n\t\t} else {\n\t\t\tcauses.budget(reason)\n\t\t}\n",
		New:  "\t\t_ = reason\n",
		Why: "the SBOM rollup is logged but never reaches the connector, so an operator sees a partial sweep with no " +
			"reason",
	},
	{
		Guard: "TestRepositoryDeploymentEvidence", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "\t\tif !path.sbomFullyRead() {\n",
		New:  "\t\tif false && !path.sbomFullyRead() {\n",
		Why: "a package's repository read is complete while most repository SBOMs were never read, and the narrative " +
			"says no repository depends on it",
	},
	{
		Guard: "TestRepositoryDeploymentEvidence", Pkg: "./internal/app/respond",
		File: "internal/app/asset/domain.go",
		Old:  "func (c RepoSBOMCoverage) FullyRead() bool { return c.Read > 0 && c.Unread == 0 }",
		New:  "func (c RepoSBOMCoverage) FullyRead() bool { return c.Unread == 0 }",
		Why: "an estate with no repository SBOM read at all counts as fully read, because nothing is unread out of " +
			"nothing",
	},
	{
		Guard: "TestFingerprintRepoRead", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "p.SBOMKnown && p.SBOM.Read > 0 && p.SBOM.Unread*sbomUnreadTolerance",
		New:  "p.SBOMKnown && p.SBOM.Unread*sbomUnreadTolerance",
		Why: "an estate with no SBOM coverage at all, every repository without a dependency graph, fingerprints as a " +
			"complete read, so a verdict reasoned with coverage stays cached after coverage disappears",
	},
	{
		Guard: "TestFingerprintRepoRead", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "p.SBOM.Unread*sbomUnreadTolerance <= p.SBOM.Total()",
		New:  "p.SBOM.Unread*sbomUnreadTolerance < p.SBOM.Total()",
		Why:  "exactly one unread SBOM in sbomUnreadTolerance leaves the tolerated bucket and re-reasons every supply-chain finding",
	},
	{
		Guard: "TestSupplyChainFingerprintIgnoresOneDeferredRepository", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "fmt.Sprintf(\"sc:sbom_not_enabled=%t\", p.SBOMKnown && p.SBOM.NotEnabled > 0)",
		New:  "fmt.Sprintf(\"sc:sbom_not_enabled=%t\", false)",
		Why: "a repository turning its dependency graph off changes the narrative but never the fingerprint, so the " +
			"cached verdict is not re-reasoned",
	},
	{
		Guard: "TestRepoSBOMCoverageCountsQueryShape", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_lineage.go",
		Old:  "`SELECT if(seen > now() - INTERVAL ` + strconv.Itoa(int(graphschema.EdgeFreshnessWindow.Seconds())) + ` SECOND, cov, '') AS bucket",
		New:  "`SELECT cov AS bucket",
		Why: "a dead connector's 'complete' stamps vouch until the table's TTL after its depends_on edges have aged " +
			"out, so every package reads as depended on by no repository with the read complete",
	},
	{
		Guard: "TestRepoSBOMCoverageCountsQueryShape", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_lineage.go",
		Old:  "max(seen) OVER (PARTITION BY splitByChar('/', id)[1]) AS owner_seen",
		New:  "max(seen) OVER () AS owner_seen",
		Why: "the listing window follows the newest repository of any connector, so a live second connector pushes a " +
			"dead one's unread repositories out of the count and the read reads complete",
	},
	{
		Guard: "TestAddCoverageBucket", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_lineage.go",
		Old:  "\tcase SBOMCoverageNotEnabled:\n\t\tout.NotEnabled += n\n",
		New:  "",
		Why: "a repository without a dependency graph counts as unread, so an estate holding a single one keeps the " +
			"repository read unknown for good",
	},
	{
		Guard: "TestRepositoryLineageResponseReportsWithoutSBOMOnlyWhenKnown", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/handler.go",
		Old:  "\t\tif sc.SBOMKnown {\n\t\t\tn, read, unread := int(sc.SBOM.NotEnabled)",
		New:  "\t\tif true {\n\t\t\tn, read, unread := int(sc.SBOM.NotEnabled)",
		Why: "a failed or skipped coverage read reports 0 repositories without an SBOM, an unknown count standing in " +
			"for a measurement",
	},
	{
		Guard: "TestSyncNote", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_record.go",
		Old:  "\tparts = append(parts, reasons...)\n",
		New:  "\t_ = reasons\n",
		Why: "the collector's reasons for a partial sweep are dropped, and the connector shows only a deadline note or " +
			"nothing",
	},
	{
		Guard: "TestEveryAWSPartialFlagNamesItsCause", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/aws.go",
		Old:  "\t\tnotePartial(ctx, region, what, errorClass(err))\n",
		New:  "",
		Why: "every best-effort AWS skip flags the sweep partial without naming the family, region or error class, so the " +
			"connector shows only the generic fallback note",
	},
	{
		Guard: "TestEveryAWSPartialFlagNamesItsCause", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/route53.go",
		Old:  "\t\t\t\t\tnotePartial(ctx, zoneID, \"route53 record sets\", errorClass(err))\n",
		New:  "",
		Why:  "a hosted zone whose records could not be listed flags the sweep partial with no reason",
	},
	{
		Guard: "TestSyncRecordsTheCollectorsPartialReasons", Pkg: "./internal/jobs",
		File: "internal/jobs/sync.go",
		Old:  "syncNote(partialNote, res.PartialReasons, ciemUnread, unreachableSince(res, reads, c.CreatedAt, now))",
		New:  "syncNote(partialNote, nil, ciemUnread, unreachableSince(res, reads, c.CreatedAt, now))",
		Why:  "a sync records its note from the deadline alone, so a connector missing a permission shows as healthy",
	},
	{
		Guard: "TestSyncRecordsTheCollectorsPartialReasons", Pkg: "./internal/jobs",
		File: "internal/jobs/sync.go",
		Old:  "syncNote(partialNote, res.PartialReasons, ciemUnread, unreachableSince(res, reads, c.CreatedAt, now))",
		New:  "syncNote(partialNote, res.PartialReasons, \"\", unreachableSince(res, reads, c.CreatedAt, now))",
		Why:  "a sweep CIEM made partial (its SCP evidence unreadable) records no reason, so the connector shows only the generic fallback note",
	},
	{
		Guard: "TestRespondWorker_CancelsWhenFindingNoLongerQualifies", Pkg: "./internal/jobs",
		File: "internal/jobs/respond.go",
		Old:  "\tcase f.Score < enrich.ThresholdPipeline:\n",
		New:  "\tcase false:\n",
		Why:  "a queued decide reasons over a finding whose score has since dropped below the pipeline threshold",
	},
	{
		Guard: "TestRespondWorker_CancelsWhenFindingNoLongerQualifies", Pkg: "./internal/jobs",
		File: "internal/jobs/respond.go",
		Old:  "\tcase f.Resolved():\n",
		New:  "\tcase false:\n",
		Why:  "a queued decide proposes a fix for a finding resolved since it was queued",
	},
	{
		Guard: "TestRespondWorker_CancelsWhenFindingNoLongerQualifies", Pkg: "./internal/jobs",
		File: "internal/jobs/respond.go",
		Old:  "\tif suppressed {\n\t\treturn f, \"suppressed\", nil\n",
		New:  "\tif suppressed && false {\n\t\treturn f, \"suppressed\", nil\n",
		Why:  "a queued decide proposes a fix for a finding a person suppressed since it was queued",
	},
	{
		Guard: "TestRespondWorker_DecidesOnTheFreshRow", Pkg: "./internal/jobs",
		File: "internal/jobs/respond.go",
		Old:  "\td, err := w.respond.Decide(ctx, f)\n",
		New:  "\td, err := w.respond.Decide(ctx, job.Args.Finding)\n",
		Why:  "the decision records the enqueue-time score and band instead of the finding's current ones",
	},
	{
		Guard: "TestRespondWorker_ReadErrorRetries", Pkg: "./internal/jobs",
		File: "internal/jobs/respond.go",
		Old:  "\t\treturn finding.Finding{}, \"\", fmt.Errorf(\"current %s: %w\", id, err)\n",
		New:  "\t\treturn finding.Finding{ID: id}, \"\", nil\n",
		Why:  "a failed re-read of the finding reads as a known answer instead of an error River retries",
	},
	{
		Guard: "TestRespondWorker_ReRead_SeesTheEnrichmentItWasQueuedFor", Pkg: "./internal/jobs",
		File: "internal/jobs/respond.go",
		Old:  "f, err := w.findings.Get(dbutil.ReadOwnWrites(ctx), id)\n",
		New:  "f, err := w.findings.Get(ctx, id)\n\t_ = dbutil.ReadOwnWrites\n",
		Why:  "the re-read lands on a replica without the enrichment insert, sees score 0 and cancels the decision for good",
	},
	{
		Guard: "TestDecide_CacheHit_UnusablePlanTextReReasons", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "if textErr := CheckPlanText(summary, rationale); textErr != nil {",
		New:  "if textErr := error(nil); textErr != nil {",
		Why:  "a cached placeholder or control-token plan is replayed for up to maxCacheAge instead of reasoned again",
	},
	{
		Guard: "TestDecide_CacheHit_UnusablePlanTextReReasons", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "if textErr := CheckPlanText(summary, rationale); textErr != nil {",
		New:  "if textErr := CheckPlanText(cached.Summary, cached.Rationale); textErr != nil {",
		Why:  "a cached plan is checked before it is cleaned, so \"none.\u201d}<br><br>\" passes as a plan and is replayed as \"none.\"",
	},
	{
		Guard: "TestDecide_CacheHit_UnusablePlanText_ReasonFails", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "if delErr := s.cache.DeleteForFindings(ctx, []string{pack.Finding.ID}); delErr != nil {",
		New:  "if delErr := error(nil); delErr != nil {",
		Why:  "an unusable cached plan stays on the record when the re-reason that should replace it fails",
	},
	{
		Guard: "TestParsePlan_ControlTokens", Pkg: "./internal/reason",
		File: "internal/reason/reason.go",
		Old:  "summary, rationale := respond.CleanPlanText(p.Summary), respond.CleanPlanText(p.Rationale)",
		New:  "summary, rationale := p.Summary, p.Rationale",
		Why:  "a leaked model control token such as <|end|>, or a copied JSON closer and <br>, is kept in the recorded summary or rationale",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\t\tif strings.HasSuffix(m, \"\\n\") {\n",
		New:  "\t\tif false {\n",
		Why:  "a <br> the model wrote before a newline joins the two lines with a space",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "loc != nil && unpairedQuote(text, text[loc[0]:]) {",
		New:  "loc != nil {",
		Why:  "a plan that ends quoting {\"Effect\": \"Deny\"} or os.environ[\"X\"] loses its closing quote and bracket",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\t\treturn strings.Count(text, \"\u201d\") > strings.Count(text, \"\u201c\")\n",
		New:  "\t\treturn true\n",
		Why:  "a plan ending in a paired typographic quote ([\u201cprod\u201d]) loses it as if it were JSON residue",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\t\tcase r == '\"' && backslashes%2 == 0:\n",
		New:  "\t\tcase r == '\"':\n",
		Why:  "an escaped quote inside a quoted value is counted, so the value's real closing quote reads as residue and is cut",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "lineBreak.ReplaceAllStringFunc(stripInvisible(StripControlTokens(text)), func",
		New:  "lineBreak.ReplaceAllStringFunc(StripControlTokens(text), func",
		Why:  "a zero-width space the model leaked stays in the rationale, after its last word",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "&& !joinsTwo(rs, i) {",
		New:  "&& i >= 0 {",
		Why:  "plan cleaning breaks an emoji ZWJ sequence and a Persian word's zero-width non-joiner",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "&& !joinsTwo(rs, i) {",
		New:  "&& i < 0 {",
		Why:  "a zero-width joiner leaked at the end of a rationale, joining nothing, is kept",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\treturn trimDoubledStop(trimStrayQuote(trimUnpairedClosers(text)))\n}",
		New:  "\treturn trimDoubledStop(trimStrayQuote(text))\n}",
		Why:  "a rationale ends \"…running it.}\" with the close of a JSON object it never opened",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\treturn trimDoubledStop(trimStrayQuote(trimUnpairedClosers(text)))\n}",
		New:  "\treturn trimDoubledStop(trimUnpairedClosers(text))\n}",
		Why:  "a rationale ends \"…depends on it.'\" with the close of a string literal it never opened",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\tif quoteClosesOpened(rs) {\n",
		New:  "\tif false {\n",
		Why:  "a plan that ends quoting 'observe.' loses the quote that closes it",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "var doubledStop = regexp.MustCompile(`([^.])\\.\\.$`)",
		New:  "var doubledStop = regexp.MustCompile(`(.)\\.\\.$`)",
		Why:  "an ellipsis at the end of a rationale loses a full stop",
	},
	{
		Guard: "TestCleanPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\tif strings.ContainsAny(text, \"{[\") {\n\t\treturn text\n\t}\n",
		New:  "",
		Why:  "a plan quoting code that opens a bracket earlier loses a closer it wrote",
	},
	{
		Guard: "TestContext_CachedPlanTextIsCleaned", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/service.go",
		Old:  "\t\t\tRationale:        respond.CleanPlanText(reasonEntry.Rationale),\n",
		New:  "\t\t\tRationale:        reasonEntry.Rationale,\n",
		Why:  "a cached plan's rationale shows its LLM residue in the finding context and MCP get_finding_context",
	},
	{
		Guard: "TestCleanDetailsText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\t\ttext = strings.TrimSpace(text[:loc[0]])\n",
		New:  "\t\t_ = loc\n",
		Why:  "a recorded decision's summary keeps the model's copied JSON closer (\"…on it.”}\") on the Decisions page",
	},
	{
		Guard: "TestDecide_CacheHit_CleansCachedPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "summary, rationale := CleanPlanText(cached.Summary), CleanPlanText(cached.Rationale)",
		New:  "summary, rationale := cached.Summary, cached.Rationale",
		Why:  "a cached plan recorded with model markup or a control token is replayed with it, or reasoned again though it is a plan",
	},
	{
		Guard: "TestQueueResponse_SummaryWithoutModelMarkup", Pkg: "./internal/app/govern",
		File: "internal/app/govern/handler.go",
		Old:  "Summary:               respond.CleanPlanText(it.Summary),",
		New:  "Summary:               it.Summary,",
		Why:  "a queue item recorded before plans were cleaned shows \"”}<br>\" residue in its summary",
	},
	{
		Guard: "TestFixedVersion_PyPIAcrossAdvisories", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/fixed_version.go",
		Old:  "\t\treturn normalizePyPIName(advisory) == normalizePyPIName(installed)\n",
		New:  "\t\treturn advisory == installed\n",
		Why:  "an image that installed \"Brotli\" matches no advisory entry for \"brotli\", so its fix reads \"No fixed version identified\"",
	},
	{
		Guard: "TestFixedVersion_PyPI", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/fixed_version.go",
		Old:  "\t\tcase \"PyPI\":\n\t\t\treturn comparePyPIRelease\n",
		New:  "",
		Why:  "a PyPI advisory whose range starts above 0 names no fix, so one such advisory hides the fix every other advisory agrees on",
	},
	{
		Guard: "TestAssessImpact_DependentReasonsFollowEdgeTypes", Pkg: "./internal/app/respond",
		File: "internal/app/respond/impact.go",
		Old:  "imp.Dependents, dependentReasons(dependents)))",
		New:  "imp.Dependents, \" (DNS, execution identity, or OIDC access)\"))",
		Why:  "an image shipping a package is described as DNS, execution identity or OIDC access",
	},
	{
		Guard: "TestBuildNarrative_SentenceTitleJoinsSubject", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/narrative.go",
		Old:  "\tlead := strings.TrimRight(strings.TrimSpace(f.Title), \".\")\n",
		New:  "\tlead := f.Title\n",
		Why:  "a GuardDuty title that ends in a full stop reads \"…IP address. on arn:…\" in the risk story",
	},
	{
		Guard: "TestFallback_UnmountedOAuthIsProblem404", Pkg: "./internal/httpsrv",
		File: "internal/httpsrv/server.go",
		Old:  "\tmux.Handle(wellKnownPattern, apiFallback(mux))\n",
		New:  "",
		Why:  "with MCP OAuth off, /.well-known/oauth-authorization-server answers the SPA's index.html with a 200",
	},
	{
		Guard: "TestFallback_NonAPIWrongMethodIsProblem405", Pkg: "./internal/httpsrv",
		File: "internal/httpsrv/fallback.go",
		Old:  "\t\tif r.Method == http.MethodGet || r.Method == http.MethodHead {\n",
		New:  "\t\tif true {\n",
		Why:  "a POST matching no route (POST /oauth/register with MCP OAuth off) gets index.html with a 200",
	},
	{
		Guard: "TestListQueryCursorBindsEpochNanoseconds", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_list.go",
		Old:  "\torder := \" ORDER BY last_seen DESC, id ASC\"\n",
		New:  "\torder := \" ORDER BY last_seen DESC, id DESC\"\n",
		Why:  "a sync batch sharing one last_seen lists reverse-alphabetically, and the id-ascending cursor then skips or repeats rows",
	},
	{
		Guard: "TestListQueryCursorBindsEpochNanoseconds", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo.go",
		Old:  "` ORDER BY last_seen DESC,a.id ASC`",
		New:  "` ORDER BY last_seen DESC,a.id DESC`",
		Why:  "the hydrated page is re-sorted reverse-alphabetically after the key select ordered it by id ascending",
	},
	{
		Guard: "TestCursorRefusesAnUnversionedCursor", Pkg: "./internal/app/asset",
		File: "internal/app/asset/cursor.go",
		Old:  "\tparts := strings.SplitN(string(raw), \"|\", 3)\n",
		New:  "\tparts := append([]string{cursorVersion}, strings.SplitN(string(raw), \"|\", 2)...)\n",
		Why:  "a cursor cut in the old id-descending order is resumed under id ascending, skipping or repeating rows",
	},
	{
		Guard: "TestStripControlTokens", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "return strings.TrimRight(jsonCloserResidue.ReplaceAllString(head, \"\"), \" \\t\\r\\n\")",
		New:  "return strings.TrimRight(head, \" \\t\\r\\n\\\"'}]\")",
		Why:  "cutting a control token also strips a closing quote or bracket that belongs to the text, so \"1.2.3\" reads as \"1.2.3",
	},
	{
		Guard: "TestCheckPlanText", Pkg: "./internal/app/respond",
		File: "internal/app/respond/plan_text.go",
		Old:  "\tcase controlToken.MatchString(text):\n",
		New:  "\tcase false:\n",
		Why:  "a cached plan that carries a leaked control token passes the reuse check",
	},
	{
		Guard: "TestClassifyGHASErr", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "\t\treturn skipNotEnabled\n\t}\n\treturn skipOther\n}",
		New:  "\t\treturn skipNotEnabled\n\t}\n\treturn skipPermission\n}",
		Why: "a 403 nothing explains, or one that merely carries the permissions header GitHub sends broadly, is read as " +
			"a missing permission instead of a failed read",
	},
	{
		Guard: "TestClassifyGHASErr", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "strings.Contains(msg, \"scanning is disabled\")",
		New:  "strings.Contains(msg, \"disabled\")",
		Why: "\"Repository access has been disabled\" is read as a repository with the feature off, so a blocked " +
			"repository reports no alerts",
	},
	{
		Guard: "TestCollectPackages_RetryDelaysAreRemembered", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom.go",
		Old:  "\t\t\tif st.NotEnabled {\n",
		New:  "\t\t\tif false {\n",
		Why: "a repository inside its not-enabled delay reports deferred (unknown) instead of not_enabled, and counts as " +
			"waiting to be read",
	},
	{
		Guard: "TestSBOMRollup_NotEnabledRepositoriesNeverKeepASweepPartial", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom_budget.go",
		Old:  "\treturn r.rateLimited + r.failed + r.skipped + r.backoff\n",
		New:  "\treturn r.rateLimited + r.notEnabled + r.failed + r.skipped + r.backoff\n",
		Why: "repositories with the dependency graph off are counted as waiting to be read, so every sweep of an " +
			"installation with one of them is partial for good",
	},
	{
		Guard: "TestRepoSBOMCoverageCountsQueryShape", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_lineage.go",
		Old:  "- INTERVAL ` + strconv.Itoa(int(repoListingWindow.Seconds())) + ` SECOND",
		New:  "- INTERVAL ` + strconv.Itoa(100000000) + ` SECOND",
		Why: "repositories deleted from the installation stay in the coverage count until the table's TTL, so their " +
			"stale rows hold repo_read unknown for months",
	},
	{
		Guard: "TestSupplyChainFingerprintIgnoresOneDeferredRepository", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "p.SBOM.Unread*sbomUnreadTolerance <= p.SBOM.Total()",
		New:  "p.SBOM.Unread == 0",
		Why: "one repository deferred for a sweep flips the reasoning fingerprint of every supply-chain finding and " +
			"sends each back to the LLM",
	},
	{
		Guard: "TestSupplyChainExposureFingerprintIgnoresOneDeferredRepository", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "edgeKnown, why = sc.fingerprintExposureKnown, \"\"",
		New:  "edgeKnown, why = sc.ExposureKnown, \"\"",
		Why: "one repository SBOM deferred for a sweep makes every package finding's exposure unknown in the " +
			"fingerprint and sends each back to the LLM",
	},
	{
		Guard: "TestSupplyChainExposureFingerprintIgnoresOneDeferredRepository", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "known, fpKnown = false, false",
		New:  "known = false",
		Why:  "a failed exposure read inside the SBOM tolerance is fingerprinted as clean, so a plan reasoned on a clean read is reused",
	},
	{
		Guard: "TestSupplyChainExposureFingerprintIgnoresOneDeferredRepository", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "path.fingerprintExposureKnown = fpKnown || tier == asset.PublicAccessPossible",
		New:  "path.fingerprintExposureKnown = fpKnown",
		Why:  "a possible-tier exposure fingerprints as unknown when coverage is worse, re-reasoning a finding whose evidence did not change",
	},
	{
		Guard: "TestSupplyChainExposureFingerprintIgnoresOneDeferredRepository", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "asset.PublicAccessConfirmed, true, true",
		New:  "asset.PublicAccessConfirmed, true, false",
		Why:  "a confirmed-exposed package fingerprints as unknown exposure whenever coverage is worse",
	},
	{
		Guard: "TestRepositoryLineageSkipsTheCoverageReadWhenTruncated", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "\tif path.RepoRead == LineageComplete {\n\t\tcoverage, coverageErr :=",
		New:  "\tif true {\n\t\tcoverage, coverageErr :=",
		Why:  "a lookup that hit its cap still pays for the estate-wide coverage query",
	},
	{
		Guard: "TestRepositoryDeploymentEvidence", Pkg: "./internal/app/respond",
		File: "internal/app/respond/repository_lineage.go",
		Old:  "\tif !p.SBOMKnown || p.SBOM.NotEnabled == 0 {\n",
		New:  "\tif true {\n",
		Why: "repositories without a dependency graph vanish from the narrative, so a package's absence reads as clean " +
			"where it was never observable",
	},
	{
		Guard: "TestRepositoryLineageResponseCarriesTheRepositoriesWithoutAnSBOM", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/handler.go",
		Old:  "\t\t\tout.RepositoryLineage.WithoutSBOM = &n\n",
		New:  "\t\t\t_ = n\n",
		Why: "the count of repositories without a dependency graph never reaches the API, so a client cannot tell " +
			"uncovered repositories from clean ones",
	},
	{
		Guard: "TestMergeImageAssets_RegistryFactsSurviveAnyOrder", Pkg: "./internal/collect",
		File: "internal/collect/image_merge.go",
		Old:  "\t\tassets[idx[0]] = mergeImageRows(rows)\n",
		New:  "\t\tassets[idx[0]] = assets[idx[len(idx)-1]]\n",
		Why: "the last collected row for a digest replaces the others, so an ECS task's row erases the ECR listing's " +
			"in_registry and pushed_at",
	},
	{
		Guard: "TestLocations_WorkloadClusterIsNeverARegion", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_locations.go",
		Old:  "Cluster: workloadCluster(w),",
		New:  "Cluster: w.Region,",
		Why:  "an ECS service's or Cloud Run service's region is reported as the cluster it runs in",
	},
	{
		Guard: "TestLocations_RegistryVerdictKeepsUnknownApartFromFalse", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_locations.go",
		Old:  "\t\tInRegistryKnown: listed,\n",
		New:  "\t\tInRegistryKnown: true,\n",
		Why:  "an image only seen running reads as known not to be in any registry",
	},
	{
		Guard: "TestScanImage_EmitsFindingsAssetsEdges", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/imagevuln.go",
		Old:  "\t\tType:   \"package\",\n\t\tRegion: \"global\",\n",
		New:  "\t\tType:   \"package\",\n\t\tProvider: asset.ProviderKubernetes,\n\t\tRegion: \"global\",\n",
		Why:  "every package found in an image is attributed to Kubernetes, including those in ECR and ECS images",
	},
	{
		Guard: "TestMergeImageAssets_TieBreakIsTotal", Pkg: "./internal/collect",
		File: "internal/collect/image_merge.go",
		Old:  "\tif ma, mb := canonicalMap(a.Metadata), canonicalMap(b.Metadata); ma != mb {\n\t\treturn ma < mb\n\t}\n",
		New:  "",
		Why:  "two rows of a digest that tie on every named field merge to whichever was collected first",
	},
	{
		Guard: "TestIngest_CarriesForwardFactsTheWriterDoesNotKnow", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\treturn s.carryForward(ctx, assets)\n",
		New:  "\treturn assets, nil\n",
		Why: "a Kubernetes or other-account workload's image row replaces the stored row whole and erases the ECR " +
			"listing's in_registry and pushed_at; an image scan erases a package's SBOM provider",
	},
	{
		Guard: "TestIngest_CarriesForwardFactsTheWriterDoesNotKnow", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\treturn at.Unix() > 0 && now.Sub(at) <= CarriedFactHorizon\n",
		New:  "\treturn at.Unix() > 0\n",
		Why:  "a registry listing of any age keeps vouching that the image is in the registry",
	},
	{
		Guard: "TestLocations_RegistryVerdictKeepsUnknownApartFromFalse", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\treturn at.Unix() > 0 && now.Sub(at) <= CarriedFactHorizon\n",
		New:  "\treturn at.Unix() > 0\n",
		Why:  "a stored verdict of any age reads as in the registry",
	},
	{
		Guard: "TestLocations_RegistryVerdictKeepsUnknownApartFromFalse", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_locations.go",
		Old:  "\tlisted := row.Metadata[MetaInRegistry] == \"true\" && CarriedFactFresh(listedAt, now)\n",
		New:  "\tlisted := row.Metadata[MetaInRegistry] == \"true\" && (CarriedFactFresh(listedAt, now) || true)\n",
		Why:  "a row carried at 71 hours and never rewritten reads in the registry until its TTL",
	},
	{
		Guard: "TestIngest_CarriesForwardFactsTheWriterDoesNotKnow", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\tstring(ProviderGitHub), string(ProviderAWS), string(ProviderGCP), string(ProviderAzure),\n",
		New:  "\tstring(ProviderGitHub), string(ProviderAWS), string(ProviderGCP), string(ProviderAzure), string(ProviderKubernetes),\n",
		Why:  "the kubernetes provider earlier image scans stamped on every package is carried forever",
	},
	{
		Guard: "TestIngest_CarriesForwardFactsTheWriterDoesNotKnow", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\tif a.Metadata[MetaPushedAt] == \"\" && prev.PushedAt != \"\" {\n",
		New:  "\tif prev.PushedAt != \"\" {\n",
		Why:  "a carried push time overwrites the one the writer itself knows",
	},
	{
		Guard: "TestIngest_DoesNotModifyTheCallersRows", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\t\t\tout = slices.Clone(assets)\n",
		New:  "\t\t\tout = slices.Clip(assets)\n",
		Why: "carried facts land in the sync job's own rows, so its stored hashes never match the next sweep's and " +
			"the connector never short-circuits",
	},
	{
		Guard: "TestIngest_DoesNotModifyTheCallersRows", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\tout := maps.Clone(m)\n",
		New:  "\tout := m\n\t_ = maps.Clone[map[string]string]\n",
		Why:  "carried facts are written into the caller's metadata maps",
	},
	{
		Guard: "TestIngest_LeavesAFreshListingRowAlone", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\t\tif !ok || !needsCarry(a) {\n",
		New:  "\t\tif !ok {\n",
		Why:  "a listing's own row in a batch with a carried row of the same digest gains a carried listing time",
	},
	{
		Guard: "TestIngest_LeavesAFreshListingRowAlone", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\t\treturn a.Metadata[MetaInRegistry] != \"true\"\n",
		New:  "\t\treturn true\n",
		Why:  "a listing's own row is carried over from an older listing",
	},
	{
		Guard: "TestDiffFields_CarriedRegistryFactsAreNotRemovals", Pkg: "./internal/app/asset",
		File: "internal/app/asset/change.go",
		Old:  "if carriedUnknown(k, next) || !loggedMetadataKey(k) || ObservationOnlyChange(\"meta:\"+k, ov[0], ov[1]) {",
		New:  "if !loggedMetadataKey(k) || ObservationOnlyChange(\"meta:\"+k, ov[0], ov[1]) {",
		Why:  "every workload sweep logs the carried in_registry, pushed_at and in_registry_as_of as removed",
	},
	{
		Guard: "TestIngest_CarriedFactsKeepTheirListingTime", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "a.Metadata[MetaInRegistryAsOf] = prev.RegistryListedAt.UTC().Format(time.RFC3339)",
		New:  "a.Metadata[MetaInRegistryAsOf] = now.UTC().Format(time.RFC3339)",
		Why:  "every carry refreshes the listing time, so an image deleted from the registry reads as listed for as long as a workload runs it",
	},
	{
		Guard: "TestIngest_FailedStoredFactsReadWritesWithoutThem", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "read as unknown\")\n\t\treturn assets, nil\n",
		New:  "read as unknown\")\n\t\treturn nil, nil\n",
		Why: "a failed stored-facts read drops the rows, so a sweep or an image scan loses its write over facts " +
			"whose absence only makes the result unknown",
	},
	{
		Guard: "TestIngest_CarriedProviderKeepsItsSourceTime", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\t\tif prev.Provider == \"\" || !CarriedFactFresh(prev.ProviderAt, now) {\n",
		New:  "\t\tif prev.Provider == \"\" {\n",
		Why:  "a provider whose source stopped writing the package is carried by every image scan forever",
	},
	{
		Guard: "TestIngest_CarriesForwardFactsTheWriterDoesNotKnow", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "\t\tif prev.Provider == \"\" || !CarriedFactFresh(prev.ProviderAt, now) {\n",
		New:  "\t\tif prev.Provider == \"\" {\n",
		Why:  "a provider whose source last wrote it past the horizon is still carried",
	},
	{
		Guard: "TestIngest_CarriedProviderKeepsItsSourceTime", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "MetaProviderAsOf, prev.ProviderAt.UTC().Format(time.RFC3339))",
		New:  "MetaProviderAsOf, now.UTC().Format(time.RFC3339))",
		Why:  "every carry refreshes the provider's source time, so a package the SBOM dropped stays github forever",
	},
	{
		Guard: "TestDiffFields_CarriedProviderTimeIsNotARemoval", Pkg: "./internal/app/asset",
		File: "internal/app/asset/change.go",
		Old:  "\tcase MetaInRegistryAsOf, MetaProviderAsOf:\n",
		New:  "\tcase MetaInRegistryAsOf:\n",
		Why:  "every image scan logs the carried provider_as_of as removed",
	},
	{
		Guard: "TestCancelledCarryCannotEraseStoredFacts", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_carried.go",
		Old:  "if ctxErr := ctx.Err(); ctxErr != nil {",
		New:  "if ctxErr := ctx.Err(); ctxErr != nil && false {",
		Why:  "a sync cancelled while the carried facts are read still writes, under its detached budget, and erases the stored registry facts",
	},
	{
		Guard: "TestCapResult", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_cap.go",
		Old:  "\tfields, ok := decodeFields(payload)\n",
		New:  "\treturn string(payload[:maxResultBytes]), noticeFor(t)\n\tfields, ok := decodeFields(payload)\n",
		Why:  "an over-cap MCP result is cut at a byte offset, so the client receives invalid JSON that does not say how to page",
	},
	{
		Guard: "TestCapResult", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_cap.go",
		Old:  "\t\tif t.NextCursorDropped && f.key == \"next_cursor\" {\n",
		New:  "\t\tif false && f.key == \"next_cursor\" {\n",
		Why:  "a shortened page keeps its next_cursor, so paging on silently skips the rows the cap dropped",
	},
	{
		Guard: "TestListFindings_DefaultPageFitsTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_findings.go",
		Old:  "\t\t\t\trows[i].Description, rows[i].Remediation, rows[i].Metadata = \"\", \"\", nil\n",
		New:  "\t\t\t\t_ = rows[i]\n",
		Why:  "list_findings rows carry every finding's description, remediation and metadata, so a default page overflows the response cap",
	},
	{
		Guard: "TestListDecisions_DefaultPageFitsTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_decisions.go",
		Old:  "const defaultDecisionsLimit = 25\n",
		New:  "const defaultDecisionsLimit = 100\n",
		Why:  "list_decisions with no arguments asks for the REST page size, which overflows the response cap",
	},
	{
		Guard: "TestListDecisions_DefaultPageIsLean", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_decisions.go",
		Old:  "\t\t\tif !details {\n",
		New:  "\t\t\tif !details && false {\n",
		Why:  "every default list_decisions row carries its raw audit details, the bulk of an oversized page",
	},
	{
		Guard: "TestGetAssetContext_ContainerImageFitsTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "\t\t\tout[\"reachable\"], out[\"reachable_risk_known\"], out[\"reachable_truncated\"] = shown, riskKnown, cut\n",
		New:  "\t\t\t_, _ = shown, cut\n\t\t\tout[\"reachable\"], out[\"reachable_risk_known\"], out[\"reachable_truncated\"] = assetctx.ReachableFrom(br, id), riskKnown, false\n",
		Why:  "a container image's context lists every package it reaches, so get_asset_context overflows the response cap",
	},
	{
		Guard: "TestGetAssetContext_KeysAreSnakeCase", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "\t\t\tout := map[string]any{\"asset\": h.assetDetail(ctx, a)}\n",
		New:  "\t\t\tout := map[string]any{\"asset\": a}\n",
		Why:  "get_asset_context serves the domain asset struct, so its keys are Go field names instead of the API's snake_case",
	},
	{
		Guard: "TestGetFindingContext_KeysAreSnakeCase", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "\t\t\treturn h.withSkillHints(ctx, fc), nil\n",
		New:  "\t\t\treturn fc, nil\n",
		Why:  "get_finding_context serves the domain FindingContext, so its keys are Go field names instead of the API's snake_case",
	},
	{
		Guard: "TestGetFindingContext_KeysAreSnakeCase", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_finding_context.go",
		Old:  "\t\tif c.EPSSKnown {\n",
		New:  "\t\tif true {\n",
		Why:  "an EPSS score that was never read is served as epss 0, which reads as a measured 0% exploitation probability",
	},
	{
		Guard: "TestGetFindingContext_KeysAreSnakeCase", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_finding_context.go",
		Old:  "\t\trepos := sc.RepoIDs[:min(len(sc.RepoIDs), maxContextLineage)]\n",
		New:  "\t\trepos := sc.RepoIDs\n",
		Why:  "a package depended on by thousands of repositories lists every one in get_finding_context, past the response cap",
	},
	{
		Guard: "TestListNotes_MissingFormNamesTheRequiredArguments", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_notes_read.go",
		Old:  "\t\t\tif q.Get(\"claims\") == \"\" && q.Get(\"relation\") == \"\" && (q.Get(\"subject_kind\") == \"\" || q.Get(\"subject_id\") == \"\") {\n",
		New:  "\t\t\tif false {\n",
		Why:  "list_notes with no arguments answers with the service's bare 'invalid subject kind', which names none of the arguments the call needs",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\tc.Humans.DistinctKnown, c.Humans.UnknownReason = humansMeasured(in)\n",
		New:  "\tc.Humans.DistinctKnown = true\n",
		Why:  "an estate with no identity source reports 0 people as a measurement, which reads as nobody having cloud access",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\t\tif c := ClassifyPrincipal(p); c == ClassHumanConsole || c == ClassProgrammatic {\n",
		New:  "\t\tif c := ClassifyPrincipal(p); c != ClassConsoleUnknown {\n",
		Why:  "the root principal, read from the account summary alone, counts as measuring people, so a denied GetLoginProfile reports 0 people as known",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\t\tif c := ClassifyPrincipal(p); c == ClassHumanConsole || c == ClassProgrammatic {\n",
		New:  "\t\tif c := ClassifyPrincipal(p); c != ClassRoot {\n",
		Why:  "an IAM user whose console access was never read counts as measuring people, so 0 people reads as known",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\tif path := humanFederationPath(in); path != \"\" {\n",
		New:  "\tif path := humanFederationPath(in); false && path != \"\" {\n",
		Why:  "people who sign in through SSO are invisible to the IAM-user count, so 0 people with cloud access reads as measured beside 40 SSO landing roles",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\tcase in.SSOPermissionSets > 0:\n",
		New:  "\tcase false:\n",
		Why:  "Identity Center permission sets with no landing role collected yet stop marking the people count unknown",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\tcase in.SSOGroups > 0:\n",
		New:  "\tcase false:\n",
		Why:  "Identity Center groups holding cloud access stop marking the people count unknown when no permission set or landing role was collected",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\tif !read[identityCenterDirectory] {\n",
		New:  "\tif len(in.DirectoryIdentities) == 0 {\n",
		Why:  "an Okta or Google directory makes the people count measured although nobody read the Identity Center users the SSO roles sign in",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\t\tif r.FederatedTrust == \"saml\" && !IsSSORole(r.Name) && !samlProvidersNamed(r, in.SAMLDirectories, read) {\n",
		New:  "\t\tif r.FederatedTrust == \"saml\" && !IsSSORole(r.Name) && len(in.DirectoryIdentities) == 0 {\n",
		Why:  "any collected directory names the people a different SAML provider signs in",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\t\tif !read[mapping[p]] {\n",
		New:  "\t\tif _ = p; !read[\"okta\"] {\n",
		Why:  "any collected Okta directory names the people every SAML provider signs in, a second tenant or an okta-legacy provider included",
	},
	{
		Guard: "TestService_AppliesTheSAMLMapping", Pkg: "./internal/app/identity",
		File: "internal/app/identity/service.go",
		Old:  "\tin.SAMLDirectories = s.samlDirectories\n",
		New:  "",
		Why:  "IDENTITY_SAML_DIRECTORIES is parsed and then ignored, so a mapped SAML provider's people never count as named",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\tproviders := r.SAMLProviders\n\tif len(providers) == 0 {\n",
		New:  "\tproviders := r.SAMLProviders\n\tif true {\n",
		Why:  "only federated_provider, the first SAML provider, is checked, so a mapped provider beside an unmapped one reads as named",
	},
	{
		Guard: "TestTrust_FederationAndServiceClassification", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/trust.go",
		Old:  "\t\t\t\t\teval.SAMLProviders = append(eval.SAMLProviders, f)\n",
		New:  "\t\t\t\t\tif len(eval.SAMLProviders) == 0 {\n\t\t\t\t\t\teval.SAMLProviders = append(eval.SAMLProviders, f)\n\t\t\t\t\t}\n",
		Why:  "a role trusting two SAML providers records only the first, so the census never sees the second door",
	},
	{
		Guard: "TestParseSAMLDirectories", Pkg: "./internal/app/identity",
		File: "internal/app/identity/saml_directories.go",
		Old:  "\t\tif prev, dup := out[arn]; dup && prev != dir {\n",
		New:  "\t\tif prev, dup := out[arn]; false && dup && prev != dir {\n",
		Why:  "a provider mapped to two directories silently takes the last one",
	},
	{
		Guard: "TestParseSAMLDirectories", Pkg: "./internal/app/identity",
		File: "internal/app/identity/saml_directories.go",
		Old:  "\t\tif !samlDirectoryProviders[dir] {\n",
		New:  "\t\tif false {\n",
		Why:  "a SAML provider mapped to a directory nothing collects is accepted, so a typo passes for a mapping",
	},
	{
		Guard: "TestBuildCensus_DistinctKnownOnlyWhenASourceWasRead", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\tif unnamed > 0 {\n",
		New:  "\tif unnamed < 0 {\n",
		Why:  "people signing in through an outside SAML IdP stop marking the people count unknown",
	},
	{
		Guard: "TestBuildCensus_RolesSplitByPurpose", Pkg: "./internal/app/identity",
		File: "internal/app/identity/census.go",
		Old:  "\t\tif r.FederatedTrust == \"saml\" && !IsSSORole(r.Name) {\n",
		New:  "\t\tif r.FederatedTrust == \"saml\" {\n",
		Why:  "every AWSReservedSSO_* role trusts SAML, so it is counted both as an SSO landing role and as a SAML federation role",
	},
	{
		Guard: "TestConnectorHealth", Pkg: "./internal/app/connector",
		File: "internal/app/connector/domain.go",
		Old:  "\tcase c.PartiallyStale(DefaultPartialStreakThreshold) || c.SyncError != \"\":\n",
		New:  "\tcase c.PartiallyStale(DefaultPartialStreakThreshold):\n",
		Why:  "a sync that finished partial on a missing permission reads as ok until three in a row, so the connectors page says ok while its own card says partial",
	},
	{
		Guard: "TestUnattributedProviderIsLabelledAndFilterable", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "\t\tif p == \"\" {\n\t\t\tp = ProviderUnattributed\n\t\t}\n",
		New:  "",
		Why:  "the image scanner's providerless packages reach the facet under an empty key, which the Assets page renders as a blank chip",
	},
	{
		Guard: "TestUnattributedProviderIsLabelledAndFilterable", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_provider.go",
		Old:  "\tcase ProviderUnattributed:\n\t\treturn \"provider = ''\", nil\n",
		New:  "",
		Why:  "?provider=unattributed matches no row, so the facet's own label lists nothing",
	},
	{
		Guard: "TestBudgetNote", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "const maxUnreadNamed = 100\n",
		New:  "const maxUnreadNamed = 5\n",
		Why:  "the note cuts the unread region list after five, so an operator cannot see which regions a partial sync missed",
	},
	{
		Guard: "TestBudgetNote", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\t\tnote += fmt.Sprintf(\", and %d more\", len(unread)-len(named))\n",
		New:  "\t\tnote += \", ...\"\n",
		Why:  "past the bound the note ends in an opaque ellipsis instead of saying how many scopes it did not name",
	},
	{
		Guard: "TestTrust_FederationAndServiceClassification", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/trust.go",
		Old:  "(eval.FederationKind == \"\" || (kind == \"saml\" && eval.FederationKind != \"saml\"))",
		New:  "eval.FederationKind == \"\"",
		Why:  "a role trusting OIDC in its first statement and SAML in a later one reads as machine federation, so the people it signs in drop out of the census",
	},
	{
		Guard: "TestClassifyRoleTrust_SSODemotionNeedsSAMLOnlyOnTheReservedPath", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_identity.go",
		Old:  "a.Metadata[\"federated_saml_only\"] == \"true\" && isIdentityCenterRolePath(a.ID) && resolved",
		New:  "a.Metadata[\"federated_trust\"] == \"saml\" && isIdentityCenterRolePath(a.ID) && resolved",
		Why:  "a role a GitHub pipeline can also assume through OIDC is demoted as SSO-gated because one statement trusts SAML",
	},
	{
		Guard: "TestClassifyRoleTrust_SSODemotionNeedsSAMLOnlyOnTheReservedPath", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_identity.go",
		Old:  "a.Metadata[\"federated_saml_only\"] == \"true\" && isIdentityCenterRolePath(a.ID) && resolved",
		New:  "a.Metadata[\"federated_saml_only\"] == \"true\" && resolved",
		Why:  "a customer-made role merely named AWSReservedSSO_* outside the reserved path is demoted as an Identity Center landing role",
	},
	{
		Guard: "TestTrust_FederationAndServiceClassification", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/trust.go",
		Old:  "\t\t\t\t} else {\n\t\t\t\t\totherEntry = true\n\t\t\t\t}\n",
		New:  "\t\t\t\t}\n",
		Why:  "an OIDC statement beside a SAML one leaves the trust SAML-only, so the pipeline path reads as people-gated",
	},
	{
		Guard: "TestTrust_FederationAndServiceClassification", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/trust.go",
		Old:  "\t\tif len(a.awsPrincipals()) > 0 || a.principalHasWildcard() {\n\t\t\totherEntry = true\n\t\t}\n",
		New:  "",
		Why:  "another account's principals beside a SAML statement leave the trust SAML-only",
	},
	{
		Guard: "TestConnectorHealth", Pkg: "./internal/app/connector",
		File: "internal/app/connector/domain.go",
		Old:  "\tcase !c.Enabled:\n\t\treturn HealthDisabled\n",
		New:  "",
		Why:  "a disabled connector whose last sync left a note reads partial, and Home counts it among the partial connectors",
	},
	{
		Guard: "TestChildHealthIsTheConnectorHealth", Pkg: "./internal/app/connector",
		File: "internal/app/connector/domain_org.go",
		Old:  "\t\tEnabled: h.Enabled, SyncStatus: h.SyncStatus, SyncError: h.SyncError,\n",
		New:  "\t\tEnabled: h.Enabled, SyncStatus: h.SyncStatus,\n",
		Why:  "an AWS Organizations member whose sync finished partial on a missing permission shows a green ok",
	},
	{
		Guard: "TestConnectorHealth", Pkg: "./internal/app/connector",
		File: "internal/app/connector/domain.go",
		Old:  "\t\tif c.PartialCause.Budget() {\n",
		New:  "\t\tif true {\n",
		Why:  "a connector partial for a permission gap or an unclassified cause shows amber in progress, hiding the gap",
	},
	{
		Guard: "TestRecordSyncNoted_KeepsTheCauseOnlyForAPartialSuccess", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service.go",
		Old:  "\tif runErr != nil || !partial {\n\t\tcause = \"\"\n\t}\n",
		New:  "",
		Why:  "a failed or complete sync keeps a budget cause, so a later partial note reads as in progress",
	},
	{
		Guard: "TestSyncPartialCause", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\t\tif now.Sub(lastFullRead(reads.at, s, created)) > connector.DefaultStaleAfter {\n",
		New:  "\t\tif false && now.Sub(lastFullRead(reads.at, s, created)) > connector.DefaultStaleAfter {\n",
		Why:  "a scope no sweep reaches any more (one repository too big for the budget) reads as in progress forever",
	},
	{
		Guard: "TestSyncPartialCause", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tif !onlyBudget || !res.BudgetOnly || len(res.ReadScopes) == 0 {\n",
		New:  "\tif !onlyBudget || !res.BudgetOnly {\n",
		Why:  "a sweep that read nothing in full reads as in progress, though the next one starts from the same place",
	},
	{
		Guard: "TestPartialNotes_BudgetOnly", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/partial_notes.go",
		Old:  "\tn.other = n.other || !n.budgetCut(ctx)\n",
		New:  "",
		Why:  "an AWS read denied while the sweep was live counts as the budget, so a permission gap shows amber in progress",
	},
	{
		Guard: "TestGHASCauses", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "\t\tout.gap(fmt.Sprintf(\"GitHub alert reads failed",
		New:  "\t\tout.budget(fmt.Sprintf(\"GitHub alert reads failed",
		Why:  "failed GitHub alert reads count as a rate limit, so the connector shows in progress over a real failure",
	},
	{
		Guard: "TestSBOMRollup_RetryDelayAfterAFailureIsAGap", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom_budget.go",
		Old:  "func (r sbomRollup) gap() bool { return r.failed > 0 || r.backoff > 0 }",
		New:  "func (r sbomRollup) gap() bool { return r.failed > 0 }",
		Why:  "a repository in its retry delay after a failed read reads as a budget, so the connector shows in progress for the whole delay and again on every failure",
	},
	{
		Guard: "TestCollectPackages_RetryDelaysAreRemembered", Pkg: "./internal/collect/github",
		File: "internal/collect/github/sbom.go",
		Old:  "\t\t\t\tcount(sbomBackoff, 1)\n",
		New:  "\t\t\t\tcount(sbomSkipped, 1)\n",
		Why:  "a repository in its retry delay after a failed read is counted as deferred by the read budget, a budget the connector shows as in progress",
	},
	{
		Guard: "TestSyncPartialCause", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tfor _, s := range res.UnreadScopes {\n\t\tif now.Sub(lastFullRead(reads.at, s, created))",
		New:  "\tfor _, s := range res.UnreadScopes {\n\t\tif slices.Contains(res.UnreachableScopes, s) {\n\t\t\tcontinue\n\t\t}\n\t\tif now.Sub(lastFullRead(reads.at, s, created))",
		Why:  "a region an egress rule always blocks is exempt from the age rule, so it reads as in progress forever",
	},
	{
		Guard: "TestUnreachableSince", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\t\tcase ok && now.Sub(last) > connector.DefaultStaleAfter:\n",
		New:  "\t\tcase false && ok && now.Sub(last) > connector.DefaultStaleAfter:\n",
		Why:  "a region unreachable past the window turns partial with no note saying since when",
	},
	{
		Guard: "TestKEVDistroDownrated", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_advisory.go",
		Old:  "\t\treturn \"source package \" + p\n",
		New:  "\t\treturn installedPackage(f)\n",
		Why:  "the reason says Debian rated the binary package, though the rating is for its source package",
	},
	{
		Guard: "TestHits_DistroRatingDecidesSeverity", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/hits.go",
		Old:  "\t\tmeta[finding.DistroRatedPackageKey] = h.pkg.Name\n",
		New:  "",
		Why:  "a package finding does not record which package the distribution rated, so the KEV reason cannot name it",
	},
	{
		Guard: "TestHostileQueriesStayBoundedRandom", Pkg: "./internal/app/graphstore",
		File:        "internal/app/graphstore/hostile_bounded_test.go",
		Old:         "\tlightControlGate = 12\n",
		New:         "\tlightControlGate = 1 << 30\n",
		Why:         "no run meets the light-read gate, so the check never applies and a hostile query holding light reads up passes unnoticed",
		MutatesTest: true,
	},
	{
		Guard: "TestUnreachableSince_UnknownReadTimes", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tif !reads.known {\n\t\tfor _, s := range res.UnreachableScopes {\n",
		New:  "\tif false {\n\t\tfor _, s := range res.UnreachableScopes {\n",
		Why:  "read times that could not be loaded read as never read, so the note says \"never read in full\", which nobody measured",
	},
	{
		Guard: "TestSyncPartialCause", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\tif !reads.known && len(res.UnreadScopes) > 0 {\n",
		New:  "\tif false && !reads.known && len(res.UnreadScopes) > 0 {\n",
		Why:  "a budget-limited sync whose read times could not be loaded reads as in progress though the age of what it left unread is unknown",
	},
	{
		Guard: "TestScopeReads_StoreFailuresFallBackToThePlainOrder", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_budget.go",
		Old:  "\t\treturn cfg, false\n",
		New:  "\t\treturn cfg, true\n",
		Why:  "a failed read of the scope read times reports them known, so every scope reads as never read",
	},
	{
		Guard: "TestRecordSyncNoted", Pkg: "./internal/app/connector",
		File: "internal/app/connector/service.go",
		Old:  "\t} else if partial && msg == \"\" {\n",
		New:  "\t} else if false {\n",
		Why:  "a partial sync whose collector gave no reason stores an empty note, so a partially stale connector explains nothing",
	},
	{
		Guard: "TestGet_AssemblesEverySection", Pkg: "./internal/app/overview",
		File: "internal/app/overview/service.go",
		Old:  "\t\tsec.countHealth(c.Health(now))\n",
		New:  "\t\t_ = now\n\t\tsec.countHealth(connector.HealthOK)\n",
		Why:  "get_estate_overview counts every sync_status ok as synced, so partial and stale connectors read as healthy while Home says they are not",
	},
	{
		Guard: "TestConnectorsSection_EveryHealthHasABucket", Pkg: "./internal/app/overview",
		File: "internal/app/overview/service.go",
		Old:  "\tcase connector.HealthError:\n\t\tsec.Errored++\n",
		New:  "",
		Why:  "an errored connector lands in no bucket, so the overview's buckets sum to less than enabled and the failing connector appears nowhere",
	},
	{
		Guard: "TestHealthsListsEveryHealth", Pkg: "./internal/app/connector",
		File: "internal/app/connector/domain.go",
		Old:  "HealthPending, HealthError, HealthDisabled}",
		New:  "HealthPending, HealthDisabled}",
		Why:  "a Health left out of Healths is a state every tally that iterates it drops without a word",
	},
	{
		Guard: "TestSlotsFullAtTheCapAreBusyNotThrottled", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\tif limit >= c.capFor(class) {\n",
		New:  "\t\t\tif false {\n",
		Why:  "a slot pool full at its configured cap reads as throttled, so Home raises a throttling banner at 119 MB of 4 GB with nothing deferred",
	},
	{
		Guard: "TestSlotsFullAtTheCapAreBusyNotThrottled", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\tif !c.lastBusy.IsZero() && now.Sub(c.lastBusy) <= RetryAfter {\n",
		New:  "\t\t\tif false {\n",
		Why:  "the next sample reports a worker with every slot busy and work waiting as idle-ready",
	},
	{
		Guard: "TestSlotsFullAtTheCapAreBusyNotThrottled", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\ts.Waiting = len(c.waiting)\n",
		New:  "",
		Why:  "work waiting in process for a slot is invisible: the status says deferred 0 and nothing shows it is waiting",
	},
	{
		Guard: "TestBusyClearsOnceNothingWaitsForASlot", Pkg: "./internal/worklimit",
		File: "internal/worklimit/controller.go",
		Old:  "\t\t\tc.lastBusy = now\n",
		New:  "\t\t\tc.lastBusy = now\n\t\t\tc.setLimited(\"busy\", busyReason, now)\n",
		Why:  "busy starts a limited period, so limited_since claims the worker was limiting work while it only queued",
	},
	{
		Guard: "TestGetFindingContext_KeepsEveryOldField", Pkg: "./internal/app/mcp",
		File: "internal/app/findingctx/handler.go",
		Old:  "\t\tFixTarget: f.FixTarget, Metadata: f.Metadata,\n",
		New:  "\t\tFixTarget: f.FixTarget,\n",
		Why:  "the finding's scanner metadata (a secret's validity, which feeds must_fix) silently drops out of get_finding_context",
	},
	{
		Guard: "TestToResponse_ExposureKnownness", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/handler.go",
		Old:  "\t\t\tEdgeTier:          edgeTier(fc.Exposure),\n",
		New:  "\t\t\tEdgeTier:          fc.Exposure.EdgeTier,\n",
		Why:  "a failed exposed_to_internet read is served with edge_tier none, which reads as a measured 'not exposed'",
	},
	{
		Guard: "TestToResponse_ExposureKnownness", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/handler.go",
		Old:  "\t\tif sc.ExposureKnown {\n\t\t\tout.RepositoryLineage.ExposureTier = sc.ExposureTier\n\t\t}\n",
		New:  "\t\tout.RepositoryLineage.ExposureTier = sc.ExposureTier\n",
		Why:  "an unread supply-chain lineage reports its workloads' exposure as none instead of unmeasured",
	},
	{
		Guard: "TestCapResult", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\tif f.hasNext && f.fields[i].key == f.s.pages {\n",
		New:  "\t\tif f.hasNext {\n",
		Why:  "shortening a list the cursor does not page drops next_cursor, so the agent cannot read the next page at all",
	},
	{
		Guard: "TestCapResult_AdviceMatchesTheTool", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_cap.go",
		Old:  "\tcase s.args[\"limit\"] && c.Field == s.pages, s.args[\"limit\"] && s.pages == \"\":\n",
		New:  "\tcase true:\n",
		Why:  "a truncated result tells the agent to pass a limit the tool does not take",
	},
	{
		Guard: "TestCapResult_AdviceMatchesTheTool", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_cap.go",
		Old:  "\tcase c.EntryOverCap:\n",
		New:  "\tcase false:\n",
		Why:  "a single entry over the cap is not named as such, so the agent keeps shrinking a limit that can never fit it",
	},
	{
		Guard: "TestGetAssetContext_ContainerImageFitsTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_locations.go",
		Old:  "asset.LocationsFilter{Limit: maxContextLocationImages, AccountIn: scopeAccounts(ctx)}",
		New:  "asset.LocationsFilter{AccountIn: scopeAccounts(ctx)}",
		Why:  "get_asset_context reads a package's locations at the API's default page, past what fits beside the rest of the context",
	},
	{
		Guard: "TestGetAssetContext_WorstCaseFitsWellUnderTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_locations.go",
		Old:  "\t\tresp.Images[i].Running = resp.Images[i].Running[:min(len(resp.Images[i].Running), maxContextRunningShown)]\n",
		New:  "\t\t_ = resp.Images[i]\n",
		Why:  "every image in get_asset_context lists all its running workloads, pushing a package's context toward the cap",
	},
	{
		Guard: "TestGetAssetContext_WorstCaseFitsWellUnderTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "\t\t\t\tout[\"reachable_rest\"] = reachableRestHint\n",
		New:  "\t\t\t\t_ = reachableRestHint\n",
		Why:  "a truncated reachable list does not say which tool reads the assets it left out",
	},
	{
		Guard: "TestGetAssetContext_AssetBlockIsTheRESTDetail", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_asset_context.go",
		Old:  "NewDetailResponse(a, risk, riskKnown, owner, tier)",
		New:  "NewDetailResponse(a, risk, riskKnown || true, owner, tier)",
		Why:  "a failed finding-risk read serves finding_count 0 as a measurement, which reads as an asset with no findings",
	},
	{
		Guard: "TestGetAssetContext_ScopedCallerGetsNoOwner", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_asset_context.go",
		Old:  "\t\tif _, scoped := estatescope.From(ctx); !scoped {\n",
		New:  "\t\tif _, scoped := estatescope.From(ctx); true || !scoped {\n",
		Why:  "an account-limited credential is shown the resolved owner, which names repositories outside its accounts",
	},
	{
		Guard: "TestGetFindingContext_WorstCaseFitsWellUnderTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_finding_context.go",
		Old:  "\t\tout.Notes, out.NotesTruncated = out.Notes[:maxContextNotes], true\n",
		New:  "\t\tout.NotesTruncated = true\n",
		Why:  "a finding with hundreds of notes lists every one, so its context is replaced by a bare truncation notice",
	},
	{
		Guard: "TestGetFindingContext_WorstCaseFitsWellUnderTheCap", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_finding_context.go",
		Old:  "\tboundBlastGraph(&out)\n",
		New:  "",
		Why:  "the finding page's full blast graph rides in get_finding_context and pushes a worst-case finding past the cap",
	},
	{
		Guard: "TestListFindings_InvalidParams", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_findings.go",
		Old:  "n < 1 || n > maxFindingsLimit {",
		New:  "n < 1 {",
		Why:  "list_findings accepts a limit past what fits under the response cap",
	},
	{
		Guard: "TestListFindings_PassesTheFilterTheRESTHandlerBuilds", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_findings.go",
		Old:  "\t\t\tif q.Get(\"limit\") == \"\" || q.Get(\"limit\") == \"0\" { // absent or 0 means the default\n",
		New:  "\t\t\tif q.Get(\"limit\") == \"\" {\n",
		Why:  "list_findings with limit 0, which has always meant the default page, is refused as invalid params",
	},
	{
		Guard: "TestListFindings_PassesTheFilterTheRESTHandlerBuilds", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_findings.go",
		Old:  "\t\t\tif q.Get(\"limit\") == \"\" || q.Get(\"limit\") == \"0\" { // absent or 0 means the default\n",
		New:  "\t\t\tif q.Get(\"limit\") == \"0\" {\n",
		Why:  "list_findings with no limit does not get the default page that fits under the cap",
	},
	{
		Guard: "TestListDecisions_DefaultPageIsLean", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_decisions.go",
		Old:  "\t\t\tif limit == 0 { // absent or 0 means the default\n",
		New:  "\t\t\tif args[\"limit\"] == nil {\n",
		Why:  "list_decisions with limit 0 asks for the REST page size, which overflows the response cap",
	},
	{
		Guard: "TestCapResult_ListNotesAdviceFollowsTheCall", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_notes_read.go",
		Old:  "func(args map[string]any) bool { return args[\"claims\"] == \"all\" }",
		New:  "func(args map[string]any) bool { return true }",
		Why:  "a truncated list_notes relation or subject call is told to page with limit and cursor, which that form refuses",
	},
	{
		Guard: "TestCapResult_EntryOverCapOnlyWhenOneEntryIs", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\tf.overCap[i] = f.sizeOf(probe, others) > maxResultBytes\n",
		New:  "\t\tf.overCap[i] = false\n",
		Why:  "a list whose one entry can never fit is not named as such, so the agent keeps shrinking a limit that cannot help",
	},
	{
		Guard: "TestCapResult_RandomShapes", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\t\tif next < 0 || f.kept[i] < f.kept[next] {\n",
		New:  "\t\t\tif next < 0 {\n",
		Why:  "the exact pass fills the first list it finds, so one list ends entries ahead of another the same size",
	},
	{
		Guard: "TestCapResult_SuggestionsAdviceShrinksTheRequest", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\t\t\tc.limit = max(1, min(u[n], units-1))\n",
		New:  "\t\t\t\tc.limit = n\n",
		Why:  "list_note_suggestions is told to page with a limit in suggestions, an account count that can overflow again and repeat the advice",
	},
	{
		Guard: "TestBoundBlastGraph", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_finding_context.go",
		Old:  "\t\tsort.SliceStable(rest, func(i, j int) bool { return rest[i].Score > rest[j].Score })\n",
		New:  "\t\tsort.SliceStable(rest, func(i, j int) bool { return false })\n",
		Why:  "the bounded blast graph keeps the first assets of the walk, not the highest-risk ones its description promises",
	},
	{
		Guard: "TestBoundBlastGraph", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_finding_context.go",
		Old:  "\t\tcase len(edges) == maxContextGraphEdges:\n",
		New:  "\t\tcase false:\n",
		Why:  "a dense blast graph lists every edge among its assets, past what fits beside the rest of the finding context",
	},
	{
		Guard: "TestBoundBlastGraph", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_finding_context.go",
		Old:  "\t\tcase !kept[e.SrcID] || !kept[e.DstID]:\n",
		New:  "\t\tcase !kept[e.SrcID] && !kept[e.DstID]:\n",
		Why:  "an edge to an asset this bound dropped is kept and not reported, so the graph names an asset it does not list",
	},
	{
		Guard: "TestGetFindingContext_KeepsEveryOldField", Pkg: "./internal/app/mcp",
		File: "internal/app/findingctx/handler.go",
		Old:  "SourceReason: fc.Provenance.SourceReason,",
		New:  "SourceReason: fc.Provenance.SourceConfidence,",
		Why:  "a field is filled from the wrong source, which a key-presence check cannot see",
	},
	{
		Guard: "TestGetFindingContext_KeepsEveryOldField", Pkg: "./internal/app/mcp",
		File: "internal/app/findingctx/handler.go",
		Old:  "DeployState: string(sc.State()),",
		New:  "DeployState: string(sc.ExposureTier),",
		Why:  "the deploy state is filled from the exposure tier, which an exemption for computed fields would hide",
	},
	{
		Guard: "TestCapResult_NonListBulkIsNamed", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\t\treturn f.size() <= maxResultBytes\n",
		New:  "\t\t\treturn true\n",
		Why:  "a result whose bulk is outside its lists is sent over the cap instead of a notice naming that bulk",
	},
	{
		Guard: "TestResultShape_Filters", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_cap.go",
		Old:  "\t\tif !nonNarrowing[k] && !s.set[k] {\n",
		New:  "\t\tif !s.set[k] {\n",
		Why:  "truncation advice offers sort, include_resolved or a paging argument as a way to narrow the result",
	},
	{
		Guard: "TestResultShape_Filters", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_cap.go",
		Old:  "\tcase bool:\n\t\treturn v\n",
		New:  "\tcase bool:\n\t\treturn true\n",
		Why:  "a filter passed as false counts as set, so the advice stops offering it",
	},
	{
		Guard: "TestCapResult_ListNotesAdviceFollowsTheCall", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_notes_read.go",
		Old:  "\t\tif relation != note.RelationNote && kind != note.SubjectFinding {\n",
		New:  "\t\tif true {\n",
		Why:  "list_notes advises claims=all for plain notes or a finding, a call that cannot return those rows",
	},
	{
		Guard: "TestCapResult_StoppedListIsRetriedWhenAnotherCompletes", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\tclear(blocked)\n",
		New:  "",
		Why:  "a list stopped once stays stopped after another list completes and frees its part of the notice, so it leaves out an entry that fits",
	},
	{
		Guard: "TestCapResult_RandomShapes", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\t\t\tp[k+1]++ // the separator\n",
		New:  "",
		Why:  "the counted size drifts from the encoded size, so the fill can send a result over the cap or stop short of it",
	},
	{
		Guard: "TestCapResult_FlagsAreCountedInTheEmptyState", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\t\treturn f.size() <= maxResultBytes\n",
		New:  "\t\t\treturn true\n",
		Why:  "a final state still over the cap (the empty state with its flags) is sent instead of the notice alone",
	},
	{
		Guard: "TestCapResult_FlagsDoNotDependOnOrder", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\tfor _, i := range f.lists {\n\t\tothers[i] = true\n\t}\n",
		New:  "",
		Why:  "each list is probed with only the lists before it flagged, so an empty list is told the others left no room when its own entry cannot fit",
	},
	{
		Guard: "TestCapResult_ArrayCursorIsNotRefilled", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\t\t\tf.hasNext, f.cursor = true, member+len(fl.raw)\n\t\t\tcontinue\n",
		New:  "\t\t\tf.hasNext, f.cursor = true, member+len(fl.raw)\n",
		Why:  "a next_cursor holding an array is counted twice and refilled like a list, so the counted size is off and the cursor is cut",
	},
	{
		Guard: "TestCapResult_AStateWithDataCanFitWhenEmptyDoesNot", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/result_fill.go",
		Old:  "\tf.flagEntriesOverCap()\n\tblocked := make([]bool, len(f.fields))\n",
		New:  "\tf.flagEntriesOverCap()\n\tif f.size() > maxResultBytes {\n\t\treturn false\n\t}\n\tblocked := make([]bool, len(f.fields))\n",
		Why:  "an empty state over the cap gives the notice alone, though keeping a small list's entries completes it, shortens the notice and fits",
	},
	{
		Guard: "TestLBInternetFacing_EveryTypeGenericText", Pkg: "./internal/checks",
		File: "internal/checks/hygiene.go",
		Old:  "\tTitle:       \"Load balancer is internet-facing\",\n",
		New:  "\tTitle:       \"Application Load Balancer is internet-facing\",\n",
		Why:  "an internet-facing NLB or Classic ELB is reported as an Application Load Balancer",
	},
	{
		Guard: "TestThreatFloor_CredentialExfiltrationFamiliesPage", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_threat_floor.go",
		Old:  "\t{\"ResourceCredentialExfiltration\", ThresholdPage},\n",
		New:  "",
		Why:  "a stolen ECS/Lambda/EKS credential used outside AWS floors only to actionable, so must-fix reads no active threat",
	},
	{
		Guard: "TestThreatFamilies_EveryRowEarnsItsFloor", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_threat_floor.go",
		Old:  "\t\tif fam.floor > floor && strings.Contains(id, fam.marker) {\n\t\t\tfloor = fam.floor\n\t\t}\n",
		New:  "\t\tif strings.Contains(id, fam.marker) {\n\t\t\treturn fam.floor\n\t\t}\n",
		Why:  "the first matching row wins, so a broad high marker listed first would shadow a page-level family it contains",
	},
	{
		Guard: "TestAssessMustFix_ThreatFindingIsNeverRoutine", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif class == MustFixRoutine && isThreatFinding(f) {\n",
		New:  "\tif false && class == MustFixRoutine && isThreatFinding(f) {\n",
		Why:  "a behavioral threat detection is shown as \"not urgent: no active threat\"",
	},
	{
		Guard: "TestHits_DistroRatingDecidesSeverity", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/distro_rating.go",
		Old:  "\t\tif a.Package.Ecosystem == p.Ecosystem && a.Package.Name == p.Name {\n",
		New:  "\t\tif a.Package.Ecosystem == p.Ecosystem {\n",
		Why:  "Debian's urgency for one source package (gcc-11 unimportant) is applied to another in the same record (gcc-12, not yet assigned)",
	},
	{
		Guard: "TestHits_DistroRatingMergeAndScope", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/hits.go",
		Old:  "\t\t\th.Severity = ratedSeverity(h.DistroRating, h.RecordSeverity)\n",
		New:  "\t\t\th.Severity = h.RecordSeverity\n",
		Why:  "a CVE Ubuntu rates negligible keeps NVD's high, and is elevated on exposure as if it were",
	},
	{
		Guard: "TestNormaliseRating", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/distro_rating.go",
		Old:  "\tr := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), \"*\")\n",
		New:  "\tr := strings.ToLower(strings.TrimSpace(raw))\n",
		Why:  "Debian's provisional \"low*\" reads as no rating, so NVD's severity stands",
	},
	{
		Guard: "TestRatedSeverity", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/distro_rating.go",
		Old:  "\tif negligibleRating(rating) && severityRank(record) < severityRank(finding.SeverityLow) {\n",
		New:  "\tif false {\n",
		Why:  "a negligible rating raises an informational record to low instead of capping it",
	},
	{
		Guard: "TestIsDisputed", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/distro_rating.go",
		Old:  "\trest, ok = strings.CutPrefix(strings.TrimSpace(rest), \"DISPUTED\")\n",
		New:  "\trest, ok = strings.CutPrefix(rest, \"DISPUTED\")\n",
		Why:  "the spaced \"** DISPUTED **\" spelling is missed, so the disputed CVE can be elevated",
	},
	{
		Guard: "TestAssessMustFix_DownratedAdvisoryNeverElevates", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif reason, ok := advisoryDownrated(f); ok {\n\t\treturn MustFixRoutine, reason\n\t}\n",
		New:  "",
		Why:  "a Debian-unimportant or DISPUTED CVE on an exposed package is must-fix elevated",
	},
	{
		Guard: "TestKEV_DistroDownratedHeldBelowPage", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\t\tfactor.Floor, factor.Ceiling = ThresholdHigh, ThresholdPage\n",
		New:  "",
		Why:  "a KEV CVE Debian rates unimportant for openssh-client (a server CVE on the client) pages",
	},
	{
		Guard: "TestAssessMustFix_KEVDistroDownratedStaysElevated", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif kevReason, ok := kevDistroDownrated(f); ok && (class == MustFix || class == MustFixElevated) {\n",
		New:  "\tif kevReason, ok := kevDistroDownrated(f); false && ok && (class == MustFix || class == MustFixElevated) {\n",
		Why:  "a KEV CVE its distribution rates unimportant for the package is must_fix on a reachable host",
	},
	{
		Guard: "TestAssessMustFix_KEVDistroDownratedStaysElevated", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_advisory.go",
		Old:  "\tif kev, ok := kevDistroDownrated(f); ok && class == MustFixElevated {\n",
		New:  "\tif kev, ok := kevDistroDownrated(f); false && ok && class == MustFixElevated {\n",
		Why:  "an elevated KEV package never says the distribution rates its CVE unimportant for it",
	},
	{
		Guard: "TestSupplyChainExposure_InternetExposedPath", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_supply_chain.go",
		Old:  "\t\tif reason, downrated := advisoryDownrated(f); downrated {\n",
		New:  "\t\tif reason, downrated := advisoryDownrated(f); false && downrated {\n",
		Why:  "exposure floors a CVE its own distribution calls unimportant to the pipeline band",
	},
	{
		Guard: "TestImageVulnFinding_CarriesAdvisoryRating", Pkg: "./internal/scanner/imagevuln",
		File: "internal/scanner/imagevuln/imagevuln.go",
		Old:  "\tmaps.Copy(metadata, v.AdvisoryMeta)\n",
		New:  "",
		Why:  "the image scanner writes the SBOM feed's finding id without the distribution rating, so must-fix elevates it",
	},
	{
		Guard: "TestSupplyChainFinding_CarriesAdvisoryRating", Pkg: "./internal/jobs",
		File: "internal/jobs/osv.go",
		Old:  "\tmeta := h.Metadata()\n",
		New:  "\tmeta := map[string]string{\"advisory\": h.Advisory()}\n",
		Why:  "the finding loses the distribution rating and NVD's severity, so must-fix cannot see an unimportant CVE",
	},
	{
		Guard: "TestCheckIDs", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/hits.go",
		Old:  "\tif isLanguageRegistry(p.Ecosystem) {\n",
		New:  "\tif false {\n",
		Why:  "a language port takes a different implementation's upstream CVE as its identity, and inherits its KEV and EPSS",
	},
	{
		Guard: "TestCheckIDs", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/hits.go",
		Old:  "\tif isLanguageRegistry(p.Ecosystem) {\n",
		New:  "\tif !strings.HasPrefix(p.Ecosystem, \"Debian\") {\n",
		Why:  "a distribution no list names (Photon, Azure Linux) loses its upstream CVE, and with it KEV and EPSS matching",
	},
	{
		Guard: "TestSupplyChainFinding_UpstreamIdentityByEcosystem", Pkg: "./internal/jobs",
		File: "internal/intel/osv/hits.go",
		Old:  "\t\treturn cveIDs(v.Aliases)\n",
		New:  "\t\treturn cveIDs(v.Aliases, v.Upstream)\n",
		Why:  "the Go port's finding is keyed on the C library's CVE, so KEV pages it",
	},
	{
		Guard: "TestCVE_PrefersAliasOverUpstream", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/osv.go",
		Old:  "\tif cves := v.identityCVEs(p); len(cves) > 0 {\n",
		New:  "\tif cves := cveIDs(v.Aliases, v.Upstream); len(cves) > 0 {\n",
		Why:  "a malicious language package's cve metadata takes an upstream CVE, so KEV matches another implementation's exploitation",
	},
	{
		Guard: "TestAssessMustFix_FleetCopyAgreesOnDownratedAdvisory", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_advisory.go",
		Old:  "\tif f.KnownExploited {\n\t\treturn \"\", false\n\t}\n",
		New:  "",
		Why:  "a known-exploited DISPUTED CVE pages on the KEV floor under a routine badge",
	},
	{
		Guard: "TestAssessMustFix_FleetCopyAgreesOnDownratedAdvisory", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif downReason, ok := advisoryDownrated(f); ok && (class == MustFix || class == MustFixElevated) {\n",
		New:  "\tif downReason, ok := advisoryDownrated(f); false && ok && (class == MustFix || class == MustFixElevated) {\n",
		Why:  "the vm_vuln fleet copy of a DISPUTED CVE is promoted while its package copy is routine",
	},
	{
		Guard: "TestHits_LanguageUpstreamIsRelatedContext", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/hits.go",
		Old:  "\tif len(h.RelatedCVEs) > 0 {\n\t\tmeta[finding.RelatedCVEsKey] = strings.Join(h.RelatedCVEs, \",\")\n\t}\n",
		New:  "",
		Why:  "a related upstream CVE dropped from identity is dropped from the finding entirely, so the context is lost",
	},
	{
		Guard: "TestCostCollectWorker_ConfigReadTimeoutIsRecorded", Pkg: "./internal/jobs",
		File: "internal/jobs/cost_collect.go",
		Old:  "if errors.Is(ctx.Err(), context.Canceled) {",
		New:  "if errors.Is(ctx.Err(), context.Canceled) || ctx.Err() != nil {",
		Why:  "a config read that ran out the connector's budget leaves the previous outcome on the Cost page as if it were current",
	},
	{
		Guard: "TestLiveRPC_RequiresTheSecret", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "\tif h.secret == \"\" || subtle.ConstantTimeCompare(",
		New:  "\tif false && h.secret == \"\" || subtle.ConstantTimeCompare(",
		Why:  "a worker run with GRAPH_RPC_INSECURE=true would serve live AWS reads to any in-cluster caller: an open proxy into every connected account",
	},
	{
		Guard: "TestLiveRPC_RefusesActionsOutsideTheAllowList", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "\taction, ok := liveRPCActions[req.Action]\n\tif !ok {\n",
		New:  "\taction, ok := liveRPCActions[req.Action]\n\tif !ok {\n\t\taction, ok = liveRPCActions[\"describe_instance\"]\n\t}\n\tif !ok {\n",
		Why:  "an action outside the allow-list reaches an AWS call instead of being refused before any credential is used",
	},
	{
		Guard: "TestLiveRPCActions_AreTheReadOnlyAllowList", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "awsOperations: []string{\"s3:GetBucketLocation\", \"s3:GetBucketPolicy\"},",
		New:  "awsOperations: []string{\"s3:GetBucketLocation\", \"s3:PutBucketPolicy\"},",
		Why:  "a state-changing AWS operation joins the live reads the worker performs for serve without a person's approval",
	},
	{
		Guard: "TestLiveRPC_ChecksTheConnector", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "\tif c.Type != connector.TypeAWS && c.Type != connector.TypeAWSOrg {\n",
		New:  "\tif false {\n",
		Why:  "a live AWS read runs with a non-AWS connector's config instead of being refused as an invalid argument",
	},
	{
		Guard: "TestLiveRPC_RefusesAnOversizeResult", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "len(body) > liveRPCMaxResultBytes {",
		New:  "len(body) > liveRPCMaxResultBytes*4 {",
		Why:  "a live read answers past the RPC result cap",
	},
	{
		Guard: "TestLiveRPC_RunsUnderACallTimeout", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "ctx, cancel := context.WithTimeout(r.Context(), LiveRPCCallTimeout)",
		New:  "ctx, cancel := context.WithCancel(r.Context())",
		Why:  "a hung AWS endpoint holds the worker route until the listener's write deadline cuts the answer off unclassified",
	},
	{
		Guard: "TestClassifyLiveAWSError", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_aws_errors.go",
		Old:  "\tcase errors.Is(err, errLiveCredentials), credentialsFailed(err):\n",
		New:  "\tcase errors.Is(err, errLiveCredentials):\n",
		Why:  "an AssumeRole the role's trust policy denies reads as permission_denied and sends the operator to the wrong policy",
	},
	{
		Guard: "TestLiveRPC_DeniedAssumeRoleIsACredentialError", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_aws_errors.go",
		Old:  "\tcase errors.Is(err, errLiveCredentials), credentialsFailed(err):\n",
		New:  "\tcase errors.Is(err, errLiveCredentials):\n",
		Why:  "the real SDK's denied AssumeRole comes back as permission_denied rather than credential_error",
	},
	{
		Guard: "TestLiveAWSRPCClient_ClassifiesTheWorkersAnswer", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_client.go",
		Old:  "if class, ok := liveErrorClassFor(p.Detail); ok {",
		New:  "if class, ok := liveErrorClassFor(p.Detail); ok || resp.StatusCode == http.StatusForbidden {",
		Why:  "a refused RPC secret reads on serve as an answer about the AWS resource",
	},
	{
		Guard: "TestLiveTools_CallThroughTheWorker", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/mcp.go",
		Old:  "\t\tcase errors.As(err, &liveErr):\n",
		New:  "\t\tcase errors.As(err, &liveErr) && false:\n",
		Why:  "an agent sees only \"tool execution failed\" and cannot tell a denied read from a missing resource",
	},
	{
		Guard: "TestServeLiveReadsGoThroughTheWorker", Pkg: "./cmd/graph",
		File: "cmd/graph/serve.go",
		Old:  "\t\tliveAWS = mcp.NewLiveAWSRPCClient(url, getenv(\"GRAPH_RPC_SECRET\"))\n",
		New:  "\t\tliveAWS = mcp.NewLiveAWSCaller(nil)\n",
		Why:  "serve assumes connector roles as its own identity, which no connector role trusts, so every live read is denied",
	},
	{
		Guard: "TestLiveAWSReader_IsExactlyTheReads", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "\tLookupCloudTrailEvents(ctx context.Context, connectorID, resourceID string, hours, limit int) ([]map[string]any, error)\n}\n\n// liveRPCAction",
		New:  "\tLookupCloudTrailEvents(ctx context.Context, connectorID, resourceID string, hours, limit int) ([]map[string]any, error)\n\tGetObject(ctx context.Context, connectorID, bucket, key string) ([]byte, error)\n}\n\n// liveRPCAction",
		Why:  "the worker route's surface widens past the five reads, so a later action can reach S3 object bytes (or a write) over the RPC",
	},
	{
		Guard: "TestLiveRPC_RefusesAnAccountScope", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "\tif _, scoped := estatescope.From(r.Context()); scoped {\n",
		New:  "\tif _, scoped := estatescope.From(r.Context()); scoped && false {\n",
		Why:  "an account-limited request reaching the worker is answered from the whole connector, widening the caller's read",
	},
	{
		Guard: "TestLiveRPC_ChecksTheConnector", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_handler.go",
		Old:  "\tif !c.Enabled {\n",
		New:  "\tif false {\n",
		Why:  "a disabled connector's credentials are still used for live reads",
	},
	{
		Guard: "TestLiveAWSRPCClient_FollowsNoRedirect", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_client.go",
		Old:  "\tclient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }\n",
		New:  "",
		Why:  "a redirect from the worker address carries the RPC secret header to another host",
	},
	{
		Guard: "TestLiveAWSRPCClient_ClassifiesTheWorkersAnswer", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_rpc_client.go",
		Old:  "\tif resp.StatusCode == http.StatusNotFound {\n",
		New:  "\tif false {\n",
		Why:  "a worker without the live route reads as an unreachable worker, hiding that it is waiting for migrations or older than serve",
	},
	{
		Guard: "TestLookupCloudTrailEvents_PagesAtFifty", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_aws.go",
		Old:  "pageSize := int32(min(limit-len(raw), cloudTrailPageMax))",
		New:  "pageSize := int32(limit - len(raw))",
		Why:  "a limit over 50 asks LookupEvents for more than it accepts, so every larger CloudTrail lookup fails",
	},
	{
		Guard: "TestBucketPolicyFields", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_aws.go",
		Old:  "\tcase err == nil, errors.As(err, &apiErr) && apiErr.ErrorCode() == \"NoSuchBucketPolicy\":\n",
		New:  "\tcase err == nil, errors.As(err, &apiErr):\n",
		Why:  "a bucket policy read that AWS denied reads as \"no policy\", so a shared bucket looks unshared",
	},
	{
		Guard: "TestLiveTools_ErrorTextIsFixed", Pkg: "./internal/app/chat",
		File: "internal/app/chat/service.go",
		Old:  "\treturn tool + \" error: the live read failed\"\n",
		New:  "\treturn tool + \" error: \" + err.Error()\n",
		Why:  "chat shows the model and the user a live read's raw error, which can carry the worker's in-cluster address",
	},
	{
		Guard: "TestLookupCloudTrailEvents_PagingIsBounded", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/live_aws.go",
		Old:  "tok == \"\" || seenToken[tok] {",
		New:  "tok == \"\" || seenToken[tok] && false {",
		Why:  "a CloudTrail lookup that keeps returning the same token pages empty results until the call timeout",
	},
	{
		Guard: "TestReconcileResolvedFindings_PartialResolvesNotApplicablePrincipals", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_lifecycle.go",
		Old:  "if partial && !isRegistryCheck(registry, f.CheckID) && !ciemNotApplicable(targetByID, f) {",
		New:  "if partial && !isRegistryCheck(registry, f.CheckID) {",
		Why:  "a privesc finding on a service-linked role the engine now skips stays open forever, because large accounts sweep partial and the CIEM backfill runs once",
	},
	{
		Guard: "TestForeignAccountTrustWithoutExternalID_InOrganization", Pkg: "./internal/checks",
		File: "internal/checks/aws_iam_external_id.go",
		Old:  "\t\t\tif read && management != \"\" && m[1] == management {\n",
		New:  "\t\t\tif false && read && management != \"\" && m[1] == management {\n",
		Why:  "a role trusting its own organization's management account (AWS's StackSets pattern) is reported as trusting a third party",
	},
	{
		Guard: "TestForeignAccountTrustWithoutExternalID_InOrganization", Pkg: "./internal/checks",
		File: "internal/checks/aws_iam_external_id.go",
		Old:  "if m == nil || m[1] == a.AccountID || serviceLinkedPrincipal.MatchString(p) {",
		New:  "if m == nil || m[1] == a.AccountID {",
		Why:  "a trusted service-linked role, whose credentials only its AWS service holds, is reported as a confused-deputy third party",
	},
	{
		Guard: "TestEntryClass_GoogleAudiencePinnedToServiceAccount", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/trust.go",
		Old:  "if key == googleSubjectKey && googleServiceAccountPinned(s.conditions()) {",
		New:  "if false && key == googleSubjectKey && googleServiceAccountPinned(s.conditions()) {",
		Why:  "Google federation pinned to one service account by accounts.google.com:aud is graded publicly assumable, a critical false positive",
	},
	{
		Guard: "TestEntryClass_GoogleAudiencePinnedToServiceAccount", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/trust.go",
		Old:  "if value == \"\" || strings.Trim(value, \"0123456789\") != \"\" {",
		New:  "if value == \"\" {",
		Why:  "an OAuth client id or wildcard audience, which any Google user or pattern satisfies, is read as pinning one identity",
	},
	{
		Guard: "TestAnalyze_AssumeChainEscalationVerdict", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "\tif patterns {\n\t\tfor _, role := range idx.roles {",
		New:  "\tif false && patterns {\n\t\tfor _, role := range idx.roles {",
		Why:  "sts:AssumeRole on * or a pattern never looks at the sweep's roles, so an assumable admin stays unknown",
	},
	{
		Guard: "TestAnalyze_AssumeChainEscalationVerdict", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "return evaluated && tier > pp.sourceTier && admitsFor(pp, target)",
		New:  "return evaluated && tier > pp.sourceTier",
		Why:  "an AssumeRole proves escalation into an admin role whose trust does not admit the holder, admits it only under a Condition, or names a session principal",
	},
	{
		Guard: "TestTrustAdmits", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "if len(path.conditions()) > 0 || !eval.PublicEntry && !named {",
		New:  "if !eval.PublicEntry && !named {",
		Why:  "a trust path gated by ExternalId, MFA, SourceArn or PrincipalOrgID is read as admitting the holder unconditionally",
	},
	{
		Guard: "TestTrustAdmits", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "\t\t\tif slices.ContainsFunc(path.awsPrincipals(), func(p string) bool { return !decidablePrincipal.MatchString(p) }) {\n",
		New:  "\t\t\tif false {\n",
		Why:  "a trust naming an assumed-role session or an unrecognised principal form is read as refusing the holder",
	},
	{
		Guard: "TestTrustAdmits", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "\t\tif len(st.NotPrincipal) > 0 {\n",
		New:  "\t\tif false {\n",
		Why:  "an Allow with NotPrincipal, which this does not decide, is read as admitting or refusing the holder outright",
	},
	{
		Guard: "TestResolveExternalTargets_UsesOtherConnectorsGrades", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "if isIAMAsset(a.Type) && Graded(a) {",
		New:  "if isIAMAsset(a.Type) {",
		Why:  "another connector's tier stamp is trusted although that connector never read the principal's permissions",
	},
	{
		Guard: "TestResolveExternalTargets_UsesOtherConnectorsGrades", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "\t\t\treturn admitsFor(pp, a)\n",
		New:  "\t\t\treturn true\n",
		Why:  "another account's admin role proves an escalation although its trust does not admit the holder",
	},
	{
		Guard: "TestAnalyzeIAM_CrossAccountAssumeChainUsesStoredGrades", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_ciem.go",
		Old:  "\t\t\tresult.ResolveExternalTargets(stored)\n",
		New:  "\t\t\t_ = stored\n",
		Why:  "every cross-account AssumeRole stays unknown although the target account's connector read and graded the role as admin",
	},
	{
		Guard: "TestAssessMustFix_EscalationVerdictDecidesPromotion", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "promotable := in.exploitable && (!in.escalationUnknown || exploited)",
		New:  "promotable := in.exploitable",
		Why:  "an escalation whose target privilege nobody read is promoted to must_fix as an active privilege-escalation path",
	},
	{
		Guard: "TestAssessMustFix_EscalationVerdictDecidesPromotion", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_principal.go",
		Old:  "\t\tif f.Metadata[finding.EscalationKey] == finding.EscalationUnknown {\n",
		New:  "\t\tif f.Metadata[finding.EscalationKey] != finding.EscalationProven {\n",
		Why:  "a privesc finding the old engine wrote without a verdict is demoted, before the CIEM backfill and forever on a connector that never sweeps again",
	},
	{
		Guard: "TestBoundedGraphEdges_PrivilegeEscalationFirst", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "ref := EdgeRef{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType}\n\t\tif isPrivilegeEdge(e.EdgeType) {",
		New:  "ref := EdgeRef{SrcID: e.SrcID, DstID: e.DstID, EdgeType: e.EdgeType}\n\t\tif e.EdgeType == \"can_assume\" || e.EdgeType == \"can_escalate\" {",
		Why:  "a hand-spelled edge type that is not the registry's (can_escalate_to) drops every CIEM escalation edge from the privilege-first ordering",
	},
	{
		Guard: "TestCIEMFindings_StampEscalationProof", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_fingerprint.go",
		Old:  "keys := []string{finding.SecretValidityKey, finding.GKEOpenEndpointKey, finding.EscalationKey}",
		New:  "keys := []string{finding.SecretValidityKey, finding.GKEOpenEndpointKey}",
		Why:  "a privesc finding whose escalation proof changed is read as unchanged and keeps its stale must-fix class",
	},
	{
		Guard: "TestAttackDirection_IdentityCapabilityIsForwardAndPoliciesAreNotReached", Pkg: "./internal/graphschema",
		File: "internal/graphschema/attack_direction.go",
		Old:  "case dir == DirBoth && !attackForwardDespiteBoth[edgeType]:",
		New:  "case dir == DirBoth:",
		Why:  "the blast walk follows can_assume backwards and counts every role that merely assumes the same target as reachable",
	},
	{
		Guard: "TestBuildBlastAdjacency_CanAssumeIsWalkedForwardOnly", Pkg: "./internal/app/graphstore",
		File: "internal/graphschema/attack_direction.go",
		Old:  "case dir == DirBoth && !attackForwardDespiteBoth[edgeType]:",
		New:  "case dir == DirBoth:",
		Why:  "the graph engine blast count walks can_assume backwards, inflating must-fix's blast radius with sibling assumers",
	},
	{
		Guard: "TestBlastRadius_AttackerWalkFollowsCanAssumeForwardAndSkipsPolicies", Pkg: "./internal/app/asset",
		File: "internal/graphschema/attack_direction.go",
		Old:  "case dir == DirBoth && !attackForwardDespiteBoth[edgeType]:",
		New:  "case dir == DirBoth:",
		Why:  "the ClickHouse attacker walk follows can_assume backwards and counts every sibling role that assumes the same target",
	},
	{
		Guard: "TestReconcile_ModeledPathIsNotConfirmed", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\t\tif enrich.ReachModeled(in.MustFixReason) {\n",
		New:  "\t\tif false && enrich.ReachModeled(in.MustFixReason) {\n",
		Why:  "a must-fix resting on a modeled internet path is stamped confirmed at high confidence, as if the path had been observed",
	},
	{
		Guard: "TestReconcile_BlankMustFixClassDoesNotConfirmReach", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\t\t} else {\n\t\t\tconfidence, status = ConfidenceMedium, StatusProposed\n\t\t}\n",
		New:  "\t\t}\n",
		Why:  "a finding with no must-fix class reads as critical, confirmed at high confidence, while its reach and exposure are unknown",
	},
	{
		Guard: "TestReconcile_BlankMustFixClassDoesNotConfirmReach", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\tif in.MustFixClass == \"\" {\n\t\t// Set before the floors append to it",
		New:  "\tif false {\n\t\t// Set before the floors append to it",
		Why:  "the claim of an unclassified finding says \"no must-fix signal\", as if reach had been weighed",
	},
	{
		Guard: "TestReconcile_BlankMustFixClassDoesNotConfirmReach", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\tif in.MustFixClass == \"\" {\n\t\tev = append(",
		New:  "\tif in.MustFixClass == \"\" {\n\t\tclaim = \"score-derived true severity; reach and exposure are unknown\"\n\t\tev = append(",
		Why:  "the unclassified wording overwrites the high-floor clause, so a finding raised to High no longer says why",
	},
	{
		Guard: "TestAnalyze_TierSourceNamesUnreadOrganizationPolicy", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privilege_tier.go",
		Old:  "\t\tcase evaluated && awsOrganizationCoverageUnread(a):\n\t\t\tout[a.ID] = TierVerdict{TierUnknown, TierSourceOrgPolicyUnread}\n",
		New:  "",
		Why:  "a principal whose permissions CIEM read and raised privesc candidates from is stamped no_permission_data because its SCP coverage was unread",
	},
	{
		Guard: "TestInvestigateResource_WireShapeIsSnakeCaseWithoutCredentials", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_investigate.go",
		Old:  "\t\t\th.toWire(ctx, out, a)\n",
		New:  "",
		Why:  "investigate_resource serves the domain asset, blast assets and edges with their Go field names and the asset's raw credential metadata",
	},
	{
		Guard: "TestAssetResponse_DropsCredentialMetadata", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "Metadata: WireMetadata(a.Metadata)",
		New:  "Metadata: a.Metadata",
		Why:  "every asset response serves the userdata_secrets and other credential keys a collector stamped on the row",
	},
	{
		Guard: "TestSecretSourcesAreKeptOffTheWire", Pkg: "./internal/collect",
		File: "internal/app/asset/domain.go",
		Old:  "MetaConfigSecrets, MetaDiskSecrets,\n}",
		New:  "MetaConfigSecrets,\n}",
		Why:  "a credential source the asset responses do not drop serves the secrets found on a VM disk on every asset read",
	},
	{
		Guard: "TestCompactInvestigation_SeedAssetDropsCredentialMetadata", Pkg: "./internal/app/chat",
		File: "internal/app/chat/tools_assetctx.go",
		Old:  "capStringMap(asset.WireMetadata(a.Metadata))",
		New:  "capStringMap(a.Metadata)",
		Why:  "the chat investigation hands the model the asset's credential metadata",
	},
	{
		Guard: "TestGraphQuery_ReturnsWhatRan", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_graph_query.go",
		Old:  "TranslationPath: pathSpec, Spec: &spec, Warnings: specPathWarnings(q, spec)}",
		New:  "TranslationPath: pathSpec}",
		Why:  "graph_query answers without the spec it ran, so a caller cannot see that a translated question dropped its filter",
	},
	{
		Guard: "TestFilterWarnings", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "if !f.terms.MatchString(q) || slices.ContainsFunc(f.evidence, func(e string) bool { return allTokens(tokens, e) }) {",
		New:  "if !f.terms.MatchString(q) || slices.Contains(f.evidence, \"\") && len(tokens) > 0 {",
		Why:  "a query that applies the question's filter is warned about as if it had dropped it",
	},
	{
		Guard: "TestUnappliedFilters_Admin", Pkg: "./internal/app/explore",
		File: "internal/app/explore/filter_check.go",
		Old:  "\"grants_admin\", \"GrantsAdmin\", \"admin_known is_admin\"}",
		New:  "\"grants_admin\", \"GrantsAdmin\", \"is_admin\"}",
		Why:  "an admin question answered by is_admin alone passes without a warning, though it reads every principal whose admin signal is unknown as not admin",
	},
	{
		Guard: "TestUnappliedFilters_Admin", Pkg: "./internal/app/explore",
		File: "internal/app/explore/filter_check.go",
		Old:  "\t\tif !tokens[e] {\n\t\t\treturn false\n",
		New:  "\t\tif tokens[e] {\n\t\t\treturn true\n",
		Why:  "an evidence group applies when any one of its identifiers appears, so is_admin without admin_known counts as the admin filter",
	},
	{
		Guard: "TestSpecWarnings_ATraversalIsNotAFilter", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_graph_query.go",
		Old:  "if len(w) == 0 && len(filterWarnings(question, \"\")) > 0 {",
		New:  "if false {",
		Why:  "a spec that traverses the exposure edge reads as filtered by exposure, though it returns every seed it matched",
	},
	{
		Guard: "TestGraphPrompt_PropertyQuestionsLeaveTheSpecPath", Pkg: "./internal/reason",
		File: "internal/reason/translate.go",
		Old:  "- ` + specCannotFilter + `\n",
		New:  "",
		Why:  "the spec translator seeds a property question by type, so 'which EC2 instances are exposed' answers 'which EC2 instances exist'",
	},
	{
		Guard: "TestListDriftEvents_DefaultsReturnedAndTruncated", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_ops.go",
		Old:  "\"returned\": len(events), \"count_at_least\": read.Truncated,",
		New:  "\"total\": len(events),",
		Why:  "list_drift_events calls the number of events it returned the total, so a list the limit cut reads as every change in the window",
	},
	{
		Guard: "TestResolveAssetState", Pkg: "./internal/app/diskscan",
		File: "internal/app/diskscan/asset_state.go",
		Old:  "\tcase !on:\n\t\treturn AssetNotEnabled, GapNotEnabled\n",
		New:  "",
		Why:  "a VM of a connector with disk scanning off reads as none with no reason, or as scanned from before it was turned off",
	},
	{
		Guard: "TestBuildAsset_ReasonForAnUnreadDisk", Pkg: "./internal/app/diskscan",
		File: "internal/app/diskscan/handler.go",
		Old:  "Reason: GapReason(state, gap), ",
		New:  "",
		Why:  "a VM whose disk was not read says not_enabled or none without saying why",
	},
	{
		Guard: "TestAssetState_ReadsTheConnectorsModeNow", Pkg: "./internal/app/diskscan",
		File: "internal/app/diskscan/asset_state.go",
		Old:  "on, removed = set.Mode.Enabled(), set.Missing",
		New:  "on, removed = true, set.Missing",
		Why:  "the VM's state ignores its connector's disk-scan mode, so a connector with it off reports its VMs as merely not scanned yet",
	},
	{
		Guard: "TestClassifyMustFix_MissingExploitabilityIsNotAVerdict", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "const NoExploitabilityEvidence = \"no exploitability evidence (no KEV, no privilege-escalation path)\"",
		New:  "const NoExploitabilityEvidence = \"no urgency evidence: not exploitable (no KEV, no privilege escalation path)\"",
		Why:  "a routine finding with no KEV and no privesc path is labelled not exploitable, a verdict on an unauthenticated public function that nothing measured",
	},
	{
		Guard: "TestToolsCall_SuppressFinding_Admin", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_suppress.go",
		Old:  "\t\t\treturn suppress.NewResponse(s, false), nil\n",
		New:  "\t\t\treturn s, nil\n",
		Why:  "suppress_finding serves the domain suppression with its Go field names and a zero-time last_reviewed_at",
	},
	{
		Guard: "TestParseListFilter_MustFixClass", Pkg: "./internal/app/finding",
		File: "internal/app/finding/list_filter.go",
		Old:  "\t\tf.MustFixClass = c\n",
		New:  "",
		Why:  "a validated must_fix_class is dropped, so a list of one urgency class returns every class",
	},
	{
		Guard: "TestListKeysQuery_FiltersOnTheMustFixClass", Pkg: "./internal/app/finding",
		File: "internal/app/finding/repo.go",
		Old:  "\tif f.MustFixClass != \"\" {\n\t\thavingConds = append(havingConds, \"must_fix_class = ?\")\n\t\thavingArgs = append(havingArgs, f.MustFixClass)\n\t}\n",
		New:  "",
		Why:  "the full list query ignores the urgency class, so a newest-first page of must-fix findings is a page of every finding",
	},
	{
		Guard: "TestRankedPagePlan", Pkg: "./internal/app/finding",
		File: "internal/app/finding/repo_ranked_page.go",
		Old:  "\tif f.MustFixClass != \"\" {\n\t\tconds = append(conds, \"must_fix_class = ?\")\n\t\targs = append(args, f.MustFixClass)\n\t}\n",
		New:  "",
		Why:  "the ranked score shortcut serves one urgency class's page from every class",
	},
	{
		Guard: "TestListFindings_EnumeratesTheMustFixSet", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_findings.go",
		Old:  "\"environment\", \"must_fix_class\", \"sort\"",
		New:  "\"environment\", \"sort\"",
		Why:  "list_findings cannot filter by urgency class, so the Must fix tab's set cannot be enumerated through MCP",
	},
	{
		Guard: "TestAlertCoverage_MissingPermissionIsUnknownPerRepo", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\tcase skipPermission:\n\t\treturn alertRead{state: alertsUnknown,",
		New:  "\tcase skipPermission:\n\t\treturn alertRead{state: alertsRead,",
		Why:  "a repository whose alerts the App may not read reports them read, so its few findings look like all there are",
	},
	{
		Guard: "TestReadFromSkip", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\tcase skipRateLimit:\n\t\treturn alertRead{state: alertsUnknown,",
		New:  "\tcase skipRateLimit:\n\t\treturn alertRead{state: alertsNotEnabled,",
		Why:  "a rate-limited alert read reads as the feature being off, a finished answer",
	},
	{
		Guard: "TestAlertCoverage_TransientAnswerKeepsTheStoredCoverage", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\t\t\tread = notRead\n",
		New:  "\t\t\tread = alertRead{state: alertsRead}\n",
		Why:  "a repository no alert read reached reports its alerts read",
	},
	{
		Guard: "TestCollect_RepoAssetsCarryAlertCoverage", Pkg: "./internal/collect/github",
		File: "internal/collect/github/github.go",
		Old:  "\t\tmaps.Copy(meta, alertCov.metadata(r, repoSettings[r.FullName], prior[r.FullName], now))\n",
		New:  "\t\t_ = alertCov\n",
		Why:  "the repo asset never says whether its alerts were read, so the API, MCP and UI cannot tell an unread repository from a clean one",
	},
	{
		Guard: "TestAlertCoverage_AnsweredListingIsRead", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "\t\t\tcov.setOrg(orgRepos[org], read.kind, readFromSkip(skip, read.kind))\n",
		New:  "",
		Why:  "an org listing that answered or failed is never recorded on its repositories",
	},
	{
		Guard: "TestAlertCoverage_PerRepoFallbackRecordsEachRepo", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas.go",
		Old:  "\t\t\t\t\tcov.set(r.FullName, kindSecretScanning, readFromSkip(s, kindSecretScanning))\n",
		New:  "",
		Why:  "the per-repo fallback never records what each repository's secret-scanning read answered",
	},
	{
		Guard: "TestBuildContextPack_PublicRepositoryIsNotInternetFacing", Pkg: "./internal/app/respond",
		File: "internal/app/enrich/sources_graph.go",
		Old:  "if f.Source != \"cspm\" || f.Type != \"exposure\" || isSourceDisclosure(f) {",
		New:  "if isSourceDisclosure(f) {\n\t\treturn true\n\t}\n\tif f.Source != \"cspm\" || f.Type != \"exposure\" {",
		Why:  "a public repository's visibility reads as public access, so an IaC finding in it shows internet_facing true and tops a worklist that promises to exclude internet-facing resources",
	},
	{
		Guard: "TestBuildContextPack_PublicRepositoryIsNotInternetFacing", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\t\t\tcase enrich.ConfirmsPublicRepository(p, f.ResourceID):\n\t\t\t\tpack.Exposure.PublicRepository = true\n",
		New:  "",
		Why:  "a public-repository peer finding is dropped, so the source disclosure is never shown",
	},
	{
		Guard: "TestPublicRepositoryIsNotInternetFacing", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/handler.go",
		Old:  "\t\t\tPublicRepository:   fc.Exposure.PublicRepository,\n",
		New:  "",
		Why:  "the finding context never says the repository is public",
	},
	{
		Guard: "TestNoChatToolServesCredentialMetadata", Pkg: "./internal/app/chat",
		File: "internal/app/chat/service.go",
		Old:  "out, _ := json.Marshal(newChatAsset(a))",
		New:  "out, _ := json.Marshal(a)",
		Why:  "the chat get_asset hands the model the domain asset with its Go field names and every credential metadata key",
	},
	{
		Guard: "TestNoChatToolServesCredentialMetadata", Pkg: "./internal/app/chat",
		File: "internal/app/chat/tools_assetctx.go",
		Old:  "json.Marshal(findingctx.ToResponse(fc))",
		New:  "json.Marshal(fc)",
		Why:  "the chat get_finding_context hands the model the domain finding context with its Go field names",
	},
	{
		Guard: "TestDiffFields_SkipsUnloggedMetadata", Pkg: "./internal/app/asset",
		File: "internal/app/asset/change.go",
		Old:  "if carriedUnknown(k, next) || !loggedMetadataKey(k) || ObservationOnlyChange(\"meta:\"+k, ov[0], ov[1]) {",
		New:  "if carriedUnknown(k, next) || ObservationOnlyChange(\"meta:\"+k, ov[0], ov[1]) {",
		Why:  "the 7-year change log records every credential key's old and new value, and each sweep's alert-read coverage",
	},
	{
		Guard: "TestUnloggedChangeFields_AreTheMetadataKeysOnly", Pkg: "./internal/app/asset",
		File: "internal/app/asset/change.go",
		Old:  "\t\tout[i] = \"meta:\" + k\n",
		New:  "\t\tout[i] = k\n",
		Why:  "the change-log read excludes field names no row carries, so credential rows an earlier version wrote are served on the asset's change history",
	},
	{
		Guard: "TestDiffFields_ObservationRestampIsNoChange", Pkg: "./internal/app/asset",
		File: "internal/app/asset/change.go",
		Old:  " || ObservationOnlyChange(\"meta:\"+k, ov[0], ov[1]) {",
		New:  " {",
		Why:  "every sweep that re-reads an organization logs an organization membership change whose only difference is observed_at",
	},
	{
		Guard: "TestChangeLog_DropsStoredObservationRestamps", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service.go",
		Old:  "return ObservationOnlyChange(c.Field, c.OldValue, c.NewValue)",
		New:  "return false",
		Why:  "the re-stamp rows an earlier version wrote stay on the asset's change history",
	},
	{
		Guard: "TestList_FindingFilters", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_list.go",
		Old:  "\tf.IDIn = intersectIDs(f.IDIn, ids)\n\tpage := Page{Items: []ListedAsset{}}\n",
		New:  "\t_ = ids\n\tpage := Page{Items: []ListedAsset{}}\n",
		Why:  "the min risk chip lists the whole inventory whatever the risk it asks for",
	},
	{
		Guard: "TestDSPMStoresHandler_PageHoldsWholePage", Pkg: "./internal/app/explore",
		File: "internal/app/explore/dspm.go",
		Old:  "{nodes: dspmStoreLimit + 1 + 64, edges: 5000}",
		New:  "{nodes: dspmStoreLimit, edges: dspmStoreLimit}",
		Why:  "the Data page's All classified tile opens a list six stores short, the DataClass nodes having taken their places",
	},
	{
		Guard: "TestGraphCalls_RefusedConnectionIs503", Pkg: "./internal/app/explore",
		File: "internal/app/explore/graph_rpc_repo.go",
		Old:  "\t\treturn transportError(ctx, path, err)\n",
		New:  "\t\treturn err\n",
		Why:  "a worker restarting on Helm refuses the connection, and every graph page answers 500 instead of naming it",
	},
	{
		Guard: "TestSecurityGroupPublicTier", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/data_signals.go",
		Old:  "\tif a.Provider != asset.ProviderAWS {\n\t\treturn publicTierUnknown\n\t}\n",
		New:  "",
		Why:  "an Azure NSG open to * on SSH reads as a measured not-open group",
	},
	{
		Guard: "TestSGWorldOpen_OnlyGradesAWSGroups", Pkg: "./internal/checks",
		File: "internal/checks/sg_world_open.go",
		Old:  "\tif a.Provider != asset.ProviderAWS {\n\t\treturn false\n\t}\n",
		New:  "",
		Why:  "an NSG whose 0.0.0.0/0 rule is a deny is graded open by the AWS rules",
	},
	{
		Guard: "TestListQuery_IDSetReadsArgMaxNotFinal", Pkg: "./internal/app/asset",
		File: "internal/app/asset/repo_list.go",
		Old:  "\tcase len(idWhere) > 0:\n",
		New:  "\tcase false:\n",
		Why:  "the min_risk id set lands on the filtered FINAL read, which full-scans the assets table",
	},
	{
		Guard: "TestParseCheckFilters", Pkg: "./internal/app/finding",
		File: "internal/app/finding/list_filter.go",
		Old:  "\tif f.Search != \"\" && utf8.RuneCountInString(f.Search) < minSearchLen {",
		New:  "\tif false && utf8.RuneCountInString(f.Search) < minSearchLen {",
		Why:  "a one-character findings search builds a candidate id set of the whole table",
	},
	{
		Guard: "TestFilterWarnings", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "var queryToken = regexp.MustCompile(`'[^']*'|\"[^\"]*\"|[A-Za-z_][A-Za-z0-9_]*`)",
		New:  "var queryToken = regexp.MustCompile(`[A-Za-z]+`)",
		Why:  "evidence matches parts of identifiers and literals, so exposed_secret reads as the exposed flag and 'internet_gateway' as the internet node",
	},
	{
		Guard: "TestFilterWarnings", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "\treturn nonFilterPhrases.ReplaceAllString(question, \" \")\n",
		New:  "\treturn question\n",
		Why:  "a question about exposed secrets or an internet gateway is warned about as if it filtered by exposure",
	},
	{
		Guard: "TestFilterEvidenceIsTheSchemasOwn", Pkg: "./internal/app/explore",
		File: "internal/app/explore/filter_check.go",
		Old:  "evidence: []string{\"encrypted\"}},",
		New:  "evidence: []string{\"encryption\"}},",
		Why:  "the encryption evidence names no property the graph has, so a query that filters on encrypted is warned about",
	},
	{
		Guard: "TestFilterWarnings", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "evidence: []string{\"encrypted\"}},",
		New:  "evidence: []string{\"encryption\"}},",
		Why:  "a query that filters on the encrypted property is warned about as if it dropped the filter",
	},
	{
		Guard: "TestUnappliedFilters_Admin", Pkg: "./internal/app/explore",
		File: "internal/app/explore/filter_check.go",
		Old:  "evidence: []string{\"grants_admin\", \"GrantsAdmin\", \"admin_known is_admin\"},",
		New:  "evidence: []string{\"grants_admin\", \"GrantsAdmin\", \"admin_known is_admin\", \"score\"},",
		Why:  "a risk-score filter reads as applying admin, so 'roles that can escalate to admin' answers every escalation without saying so",
	},
	{
		Guard: "TestNL_EveryFailureNamesItsReason", Pkg: "./internal/app/explore",
		File: "internal/app/explore/handler_nl.go",
		Old:  "\tcase errors.Is(err, ErrTranslateFailed):\n",
		New:  "\tcase false:\n",
		Why:  "an LLM provider error reaches the Ask AI box as a bare 'query failed' with no reason, as a misconfigured provider did",
	},
	{
		Guard: "TestPublicRepositoryIsNotExposure", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources_graph.go",
		Old:  "if f.Source != \"cspm\" || f.Type != \"exposure\" || isSourceDisclosure(f) {",
		New:  "if isSourceDisclosure(f) {\n\t\treturn true\n\t}\n\tif f.Source != \"cspm\" || f.Type != \"exposure\" {",
		Why:  "a public repository counts as exposure, exempting its findings from age decay and making a toxic combination with a privesc path",
	},
	{
		Guard: "TestExposureLine_PublicRepositoryIsItsOwnObservation", Pkg: "./internal/reason",
		File: "internal/reason/reason.go",
		Old:  "\tif !e.PublicRepository {\n\t\treturn \"\"\n\t}\n",
		New:  "\treturn \"\"\n",
		Why:  "the reasoner never sees that the repository is public",
	},
	{
		Guard: "TestRenderAdjudicationContext_PublicRepository", Pkg: "./internal/jobs",
		File: "internal/jobs/adjudicate.go",
		Old:  "\tif pack.Exposure.PublicRepository {\n\t\tb.WriteString(\"Public repository: true",
		New:  "\tif false && pack.Exposure.PublicRepository {\n\t\tb.WriteString(\"Public repository: true",
		Why:  "the adjudicator never sees that the repository is public",
	},
	{
		Guard: "TestFingerprintExtra_PublicRepositoryOnlyWhenSet", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\tif p.Exposure.PublicRepository {\n\t\t// Only when set",
		New:  "\tif true {\n\t\t// Only when set",
		Why:  "every finding's reasoning fingerprint moves, re-reasoning the whole corpus, or a public repository does not move its own",
	},
	{
		Guard: "TestAlertCoverage_BothPathsAgree", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\tcase skipNone, skipNotEnabled:\n\t\treturn alertRead{state: alertsRead}\n",
		New:  "\tcase skipNone:\n\t\treturn alertRead{state: alertsRead}\n\tcase skipNotEnabled:\n\t\treturn alertRead{state: alertsNotEnabled}\n",
		Why:  "the per-repo fallback calls a repository with the feature off not_enabled while the org listing calls the same repository read",
	},
	{
		Guard: "TestAlertCoverage_BothPathsAgree", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "if read.state == alertsRead && f.off {",
		New:  "if false && f.off {",
		Why:  "a repository whose secret scanning is disabled reads as read",
	},
	{
		Guard: "TestAlertCoverage_TransientAnswerKeepsTheStoredCoverage", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "if read.transient && prior[f.stateKey] != \"\" {",
		New:  "if false && prior[f.stateKey] != \"\" {",
		Why:  "a rate-limited sweep rewrites every repository's coverage to unknown, churning the asset and its graph load",
	},
	{
		Guard: "TestResolveAssetState", Pkg: "./internal/app/diskscan",
		File: "internal/app/diskscan/asset_state.go",
		Old:  "\tcase removed:\n\t\treturn AssetNotEnabled, GapConnectorRemoved\n",
		New:  "",
		Why:  "a VM whose connector was deleted reads as disk scanning being off for that connector",
	},
	{
		Guard: "TestAssetState_ReadsTheConnectorsModeNow", Pkg: "./internal/app/diskscan",
		File: "internal/app/diskscan/asset_state.go",
		Old:  "\t\tcase errors.Is(err, ErrNotFound):\n\t\t\tremoved = true\n",
		New:  "\t\tcase errors.Is(err, ErrNotFound) && false:\n\t\t\tremoved = true\n",
		Why:  "a deleted connector's VM fails its disk scan read instead of saying the connector no longer exists",
	},
	{
		Guard: "TestAlertCoverage_CarriedReadExpires", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\tcase now.Sub(day) > asset.CarriedFactHorizon:",
		New:  "\tcase false && now.Sub(day) > asset.CarriedFactHorizon:",
		Why:  "a repository a rate limit keeps from being re-read stays read forever",
	},
	{
		Guard: "TestAlertCoverage_CarriedReadExpires", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\tcase err != nil:\n\t\tout[stateKey], out[whyKey] = alertsUnknown,",
		New:  "\tcase false && err != nil:\n\t\tout[stateKey], out[whyKey] = alertsUnknown,",
		Why:  "a stored read with no recorded day is carried as read with nothing to expire it",
	},
	{
		Guard: "TestAlertCoverage_PanickedReadIsUnknown", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\tif _, ok := c.secr[r.FullName]; !ok {\n\t\tc.secr[r.FullName] = failed\n\t}\n",
		New:  "",
		Why:  "a per-repo read that panicked records nothing, so the stored read is carried",
	},
	{
		Guard: "TestAlertCoverage_TransientAnswerKeepsTheStoredCoverage", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\t\t\tout[f.atKey] = now.UTC().Format(alertReadDateLayout)\n",
		New:  "",
		Why:  "a read carries no day, so nothing can tell how old a carried read is",
	},
	{
		Guard: "TestFilterWarnings_QuestionStems", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "`(?i)\\b(internet\\w*|expos\\w*|public\\w*)`",
		New:  "`(?i)\\b(exposed|exposure)\\b`",
		Why:  "internet-accessible, reachable from internet, face the internet and exposures state the exposure filter but are not warned about",
	},
	{
		Guard: "TestFilterWarnings_QuestionStems", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "|\\bpublic[ _-]repo(s|sitory|sitories)?\\b`)",
		New:  "`)",
		Why:  "a question about public repositories is warned about as if it asked for internet exposure",
	},
	{
		Guard: "TestCypherFilterText_OnlyMatchAndWhereFilter", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "\t\tcase \"match\", \"optional match\", \"where\":",
		New:  "\t\tcase \"match\", \"optional match\", \"where\", \"return\", \"with\", \"order by\":",
		Why:  "a property the query only returns or sorts on counts as applying the filter",
	},
	{
		Guard: "TestCypherFilterText_OnlyMatchAndWhereFilter", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "\tmasked, literals := maskCypher(query)\n",
		New:  "\tmasked, literals := query, []string(nil)\n",
		Why:  "a string literal or a comment holding 'where n.exposed' opens a clause, so a query that filters nothing reads as applying the exposure filter",
	},
	{
		Guard: "TestCypherFilterText_OnlyMatchAndWhereFilter", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "if c := m[2:4]; depth[c[0]] == 0 {",
		New:  "if c := m[2:4]; depth[c[0]] >= 0 {",
		Why:  "an EXISTS { MATCH ... } subquery inside RETURN counts as a filter",
	},
	{
		Guard: "TestCypherFilterText_OnlyMatchAndWhereFilter", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "\t\tcase s[i] == '\\\\' && q != '`':\n\t\t\ti++\n",
		New:  "",
		Why:  "an escaped quote ends the literal early, and the rest of the string is read as query text",
	},
	{
		Guard: "TestCypherFilterText_OnlyMatchAndWhereFilter", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "\t\treturn literals[n]\n",
		New:  "\t\treturn literals[n][:0] + \"''\"\n",
		Why:  "the 'internet' node in a kept pattern is masked away, so a query that matches it is warned about",
	},
	{
		Guard: "TestAlertCoverage_CarriedReadExpires", Pkg: "./internal/collect/github",
		File: "internal/collect/github/ghas_coverage.go",
		Old:  "\tcase day.After(now):\n",
		New:  "\tcase false:\n",
		Why:  "a read_at day ahead of the clock never expires, so a skewed writer's read stays read forever",
	},
	{
		Guard: "TestUnmaskCypher_OutOfRangePlaceholder", Pkg: "./internal/app/explore",
		File: "internal/app/explore/filter_check.go",
		Old:  "if err != nil || n < 0 || n >= len(literals) {",
		New:  "if err != nil {",
		Why:  "a query carrying the placeholder delimiters itself indexes past the literal table and panics",
	},
	{
		Guard: "TestCypherFilterText_HostileInput", Pkg: "./internal/app/mcp",
		File: "internal/app/explore/filter_check.go",
		Old:  "(?:^|[^.\\w])(optional",
		New:  "\\b(optional",
		Why:  "a property named like a keyword (n.where) opens a clause, so a dropped exposure filter is not warned",
	},
	{
		Guard: "TestLiveTools_MissingParamsAndUnknownActionAreInvalidParams", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_cloud.go",
		Old:  "describe_bucket\", errInvalidParams, action)",
		New:  "describe_bucket\", errGraphQueryUnavailable, action)",
		Why:  "an unknown live_aws_describe action reads as a failed AWS read instead of the caller's invalid params",
	},
	{
		Guard: "TestGet_RiskIsTheFindingRollup", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "\t\tlog.FromContext(ctx).Warn().Err(err).Msg(\"asset risk lookup failed; listing with risk unmeasured\")\n\t\treturn map[string]AssetRisk{}, false\n",
		New:  "\t\tlog.FromContext(ctx).Warn().Err(err).Msg(\"asset risk lookup failed; listing with risk unmeasured\")\n\t\treturn map[string]AssetRisk{}, true\n",
		Why:  "a failed finding rollup is served as risk_known with max_score 0, so an asset with findings reads as carrying no risk",
	},
	{
		Guard: "TestSearchAssets_RowsCarryAccountAndNoFindingCount", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_assets.go",
		Old:  "\t\t\t\t\t\"graph_base_score\": a.RiskScore,\n",
		New:  "\t\t\t\t\t\"risk_score\":       a.RiskScore,\n",
		Why:  "search_assets serves the graph's severity floor as risk_score, which reads 0 for an asset whose worst finding is medium",
	},
	{
		Guard: "TestInvestigate_SummaryRiskIsTheWorstFindingScore", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/service.go",
		Old:  "\t\ta.Type, a.Name, riskPart, findingsPart, blastPart, eventsPart)\n",
		New:  "\t\ta.Type, a.Name, fmt.Sprintf(\"risk score %d/100%.0s\", a.RiskScore, riskPart), findingsPart, blastPart, eventsPart)\n",
		Why:  "the investigation summary prints the severity floor as \"risk score 0/100\" beside a scored medium finding",
	},
	{
		Guard: "TestLocations_RunningKnownFollowsWorkloadInventory", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_locations.go",
		Old:  "\treturn ClassifyDeploy(ev, inv) != DeployUnknown\n",
		New:  "\treturn ev.Running || !ev.Truncated\n",
		Why:  "an image in a registry reads as running on nothing while container runtimes have no workload inventory, contradicting the same package's deploy_state unknown",
	},
	{
		Guard: "TestLocations_RunningCoverageIsScopedToTheCallersAccounts", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_locations.go",
		Old:  "\tinv = inv.In(accountIn)\n",
		New:  "",
		Why:  "an account-limited caller is told of other accounts' unread runtimes, and its images read unknown because of clusters it can never be shown",
	},
	{
		Guard: "TestWorkloadInventoryIn", Pkg: "./internal/app/asset",
		File: "internal/app/asset/deploy_state.go",
		Old:  "\t\tif slices.Contains(accounts, u.AccountID) {",
		New:  "\t\tif u.AccountID == \"\" || slices.Contains(accounts, u.AccountID) {",
		Why:  "an accountless runtime, whose workloads an account-limited caller is never shown, is named to it and keeps its images unknown",
	},
	{
		Guard: "TestCloudEvidence", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_evidence.go",
		Old:  "\tconnector.TypeGoogleWorkspace: {\"google\"},\n",
		New:  "",
		Why:  "a synced Google Workspace connector cannot vouch for its human identities, so CIS GCP 1.3 (google-user-no-2sv) is never assessed",
	},
	{
		Guard: "TestContext_FactorsCarryTheirAsOfTime", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/handler.go",
		Old:  "\tout.FactorsAsOf = enrichedTime(fc.FactorsAsOf)\n",
		New:  "",
		Why:  "score factors frozen at enrichment are served beside the live narrative with no time, so their counts contradict it silently",
	},
	{
		Guard: "TestCompute_IaCEvidenceNeverFailsAControl", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service.go",
		Old:  "live, declared := setOf(open.Live), setOf(open.Declared)",
		New:  "live, declared := setOf(append(open.Live, open.Declared...)), setOf(open.Declared)",
		Why:  "sample Terraform in a fork fails CIS-GCP-4.1 in an estate with no GCP connector: a declaration read as a live control failure",
	},
	{
		Guard: "TestFramework_IaCEvidenceIsDeclaredNotFailing", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_requirements.go",
		Old:  "est := estate{failing: setOf(open.Live), declared: setOf(open.Declared)}",
		New:  "est := estate{failing: setOf(append(open.Live, open.Declared...)), declared: setOf(open.Declared)}",
		Why:  "framework requirements (NIST) fail on IaC declarations, and the declaration brings a cloud with no connector into scope",
	},
	{
		Guard: "TestRollup_IaCEvidenceIsDeclaredNotFailing", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_requirements.go",
		Old:  "\t\tif est.failing[id] {\n\t\t\treturn true\n",
		New:  "\t\tif est.failing[id] || est.declared[id] {\n\t\t\treturn true\n",
		Why:  "code that declares an Azure resource brings Azure benchmark controls into scope in an estate with no Azure connector",
	},
	{
		Guard: "TestCloudsAreOneDefinitionAcrossViews", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_evidence.go",
		Old:  "\t\tif collectedProviders[p] {\n",
		New:  "\t\tif true {\n",
		Why:  "unattributed packages (provider empty or unattributed) read as clouds with inventory no connector refreshes, so stale",
	},
	{
		Guard: "TestCloudsProvidersErrorIsAnError", Pkg: "./internal/app/compliance",
		File: "internal/app/compliance/service_evidence.go",
		Old:  "\tproviders, err := s.inventory.Providers(ctx)\n\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"clouds: %w\", err)\n\t}\n",
		New:  "\tproviders, _ := s.inventory.Providers(ctx)\n",
		Why:  "an unread provider list reads as no inventory: every cloud stale and every check unevaluated on a read that failed",
	},
	{
		Guard: "TestOpenCheckIDsSplitsDeclaredFromLive", Pkg: "./internal/app/finding",
		File: "internal/app/finding/repo.go",
		Old:  "SELECT DISTINCT check_id, source = '` + SourceIaC + `' AS declared FROM open_findings",
		New:  "SELECT DISTINCT check_id, 0 AS declared FROM open_findings",
		Why:  "every IaC finding reaches compliance as live evidence, so a declaration fails the control",
	},
	{
		Guard: "TestOpenCheckIDsSplitsDeclaredFromLive", Pkg: "./internal/app/finding",
		File: "internal/app/finding/repo_compliance.go",
		Old:  "\tFROM open_findings\n\tWHERE source != '` + SourceIaC + `' AND (resource_id = '' OR ",
		New:  "\tFROM open_findings\n\tWHERE (resource_id = '' OR ",
		Why:  "the auditor export counts the repository that declares a resource as a failing resource",
	},
	{
		Guard: "TestGetCompliance_FrameworkPagesEveryRequirement", Pkg: "./internal/app/mcp",
		File: "internal/app/compliance/handler_paging.go",
		Old:  "\t\tpage.NextCursor = key + \":\" + strconv.Itoa(end)\n",
		New:  "",
		Why:  "a paged framework gives no next_cursor, so the requirements after the first page are unreachable",
	},
	{
		Guard: "TestGetCompliance_FrameworkPagesEveryRequirement", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_compliance.go",
		Old:  "pagedWhen: func(args map[string]any) bool { id, _ := args[\"framework\"].(string); return id != \"\" },",
		New:  "pagedWhen: func(args map[string]any) bool { return false },",
		Why:  "the over-cap hint for a framework names no limit to page with, so the cut requirements read as unreachable",
	},
	{
		Guard: "TestGetCompliance_PagingParams", Pkg: "./internal/app/mcp",
		File: "internal/app/compliance/handler_paging.go",
		Old:  "if !ok || n > len(reqs) {",
		New:  "if !ok {",
		Why:  "a cursor past the end of the requirements is accepted instead of refused as invalid",
	},
	{
		Guard: "TestGetCompliance_CursorIsBoundToItsFramework", Pkg: "./internal/app/mcp",
		File: "internal/app/compliance/handler_paging.go",
		Old:  "if i < 0 || cursor[:i] != key {",
		New:  "if i < 0 {",
		Why:  "a next_cursor from one framework is read as an offset into another, silently skipping its first requirements",
	},
	{
		Guard: "TestSync_ReachNoneNeedsExposureEvidence", Pkg: "./internal/app/graphstore",
		File: "internal/app/asset/domain.go",
		Old:  "\tif r.ExposureUnswept {\n\t\treturn false\n\t}\n",
		New:  "",
		Why:  "with no recent exposure sweep the reach walk still calls every public-IP instance it did not reach unreachable, so its findings read contained while its exposure tier is unknown",
	},
	{
		Guard: "TestSync_ReachNoneNeedsExposureEvidence", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/reach.go",
		Old:  "\t} else if o.claimed[id] || o.uncorrelated[id] {\n\t\ts.InternetHops = ReachUnknown\n\t} else {\n",
		New:  "\t} else if o.uncorrelated[id] {\n\t\ts.InternetHops = ReachUnknown\n\t} else {\n",
		Why:  "an asset whose own metadata claims an exposure no edge draws is served as unreachable, beside an exposure tier that says unknown",
	},
	{
		Guard: "TestAllEdges_ExposureUnsweptAgreesWithExposureTier", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\tout.ExposureUnswept = err != nil || !SweepFresh(sweep, s.now())\n",
		New:  "\tout.ExposureUnswept = err != nil || sweep.CompletedAt.IsZero()\n",
		Why:  "the edge fetch vouches for exposure seeds no recent sweep stands behind, so the reach walk asserts unreachable where the exposure tier says unknown",
	},
	{
		Guard: "TestAllEdges_ExposureUnsweptAgreesWithExposureTier", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\treturn !sweep.CompletedAt.IsZero() && now.Sub(sweep.CompletedAt) <= graphschema.EdgeFreshnessWindow\n",
		New:  "\treturn !sweep.CompletedAt.IsZero()\n",
		Why:  "a sweep whose edges have aged out of every fresh read still counts as evidence that a missing exposure edge means none",
	},
	{
		Guard: "TestBlastRadius_StaleSweepIsUnmeasured", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\tif err := s.BlastCorrelated(ctx, seedID); err != nil {\n\t\treturn result, fmt.Errorf(\"BlastRadius: %w\", err)\n\t}\n",
		New:  "",
		Why:  "the ClickHouse blast walk runs with no current correlation sweep behind it, so a role whose edges aged out touches nothing and a new asset reads as measured 0",
	},
	{
		Guard: "TestBlastRadius_StaleSweepIsUnmeasured", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\treturn fmt.Errorf(\"BlastCorrelated: %w: %w\", &BlastStaleError{Why: StaleMarkerError}, err)\n",
		New:  "\t\treturn nil\n",
		Why:  "an unreadable correlation sweep marker vouches for the walk instead of reading stale",
	},
	{
		Guard: "TestBlastCorrelated_ReusesTheMarkerReadBriefly", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\tif !c.at.IsZero() && now.Sub(c.at) < sweepMarkerTTL {",
		New:  "\tif !c.at.IsZero() {",
		Why:  "one marker read is reused forever, so a sweep that has gone stale still vouches for every blast walk",
	},
	{
		Guard: "TestBlastCorrelated_FirstSeenReadsAtMostOnce", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\tif ok {\n\t\t\treturn first, nil\n\t\t}\n",
		New:  "\t\t_, _ = first, ok\n",
		Why:  "the sweep check reads the seed's first-seen time on every call, one to three point reads per enriched finding",
	},
	{
		Guard: "TestBlastCorrelated_FirstSeenReadsAtMostOnce", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\tctx = WithFirstSeen(ctx, seed)\n",
		New:  "",
		Why:  "the ClickHouse walk reads the first-seen time of a seed row it has just loaded",
	},
	{
		Guard: "TestBlastCorrelated_MissingRowIsNotFoundNotStale", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\tfirst, err := s.firstSeen(ctx, id)\n\tif err != nil {\n\t\treturn fmt.Errorf(\"BlastCorrelated: %w\", err)\n\t}\n",
		New:  "\tfirst, _ := s.firstSeen(ctx, id)\n",
		Why:  "a resource with no asset row reads as first seen after the newest sweep, so its finding re-enriches forever and a privilege-escalation path on it is elevated for a reason that is false",
	},
	{
		Guard: "TestBlastRadius_MissingAssetIsNotStale", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\t\t\taskEngine = false\n",
		New:  "",
		Why:  "a resource with no asset row fails the blast source as unmeasured instead of the ClickHouse answer it had before the sweep check",
	},
	{
		Guard: "TestEnrich_SweepCheckReadsFirstSeenAtMostOncePerFinding", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/service.go",
		Old:  "\t\tctx = asset.WithCurrentRow(ctx, seed)\n",
		New:  "",
		Why:  "every enriched finding pays a first-seen point read for a seed row prepare already fetched",
	},
	{
		Guard: "TestEnrich_AwaitingSweepNamesOnlyAnOutage", Pkg: "./internal/app/enrich",
		File: "internal/app/asset/blast_stale.go",
		Old:  "\treturn errors.As(err, &se) && se.Why != StaleNewAsset\n",
		New:  "\treturn errors.As(err, &se)\n",
		Why:  "a resource the next sweep will cover is backed off for hours as if correlation were down",
	},
	{
		Guard: "TestCacheStamp_SweepOutageBacksOff", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich.go",
		Old:  "\t\tretry = sweepOutageRetryAfter\n",
		New:  "",
		Why:  "a correlate outage re-enriches, and re-decides, the whole estate every 30 minutes for nothing it can measure",
	},
	{
		Guard: "TestDecide_StaleBlastIsAFreshnessChangeOnly", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "(cached.Fingerprint == fp || ctxFP != \"\" && cached.ContextFingerprint == ctxFP)",
		New:  "(cached.Fingerprint == fp)",
		Why:  "a correlate outage spends an LLM call per decided finding when it starts and again when it ends",
	},
	{
		Guard: "TestDecide_StaleBlastIsAFreshnessChangeOnly", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\tskipRecord := outage || reused &&",
		New:  "\tskipRecord := reused &&",
		Why:  "a conclusion that moved only because no sweep measured the blast radius is recorded and notified",
	},
	{
		Guard: "TestDecide_StaleBlastIsAFreshnessChangeOnly", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\t} else if s.repeatTracker != nil && !outage {",
		New:  "\t} else if s.repeatTracker != nil {",
		Why:  "a plan reused only because the blast walk went stale is counted as an escalation repeat",
	},
	{
		Guard: "TestDecide_StaleBlastIsAFreshnessChangeOnly", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\t\tsweep = append(sweep, \"blast:unknown\")\n",
		New:  "\t\textra = append(extra, \"blast:unknown\")\n",
		Why:  "the walk's own known-ness counts as finding context, so an outage re-reasons every decided finding",
	},
	{
		Guard: "TestDecide_OutageStillReasonsAChangedFinding", Pkg: "./internal/app/respond",
		File: "internal/app/reasoncache/fingerprint.go",
		Old:  "\tin.BlastAssetIDs, in.BlastTruncated, in.SweepExtra = nil, false, nil\n",
		New:  "\tin.BlastAssetIDs, in.BlastTruncated, in.SweepExtra = nil, false, nil\n\tin.ScoreBand, in.KnownExploited, in.CheckID = \"\", false, \"\"\n",
		Why:  "a finding that turns known-exploited or changes band during an outage keeps its old plan and is neither recorded nor notified",
	},
	{
		Guard: "TestContextFingerprint", Pkg: "./internal/app/reasoncache",
		File: "internal/app/reasoncache/fingerprint.go",
		Old:  "\tin.BlastAssetIDs, in.BlastTruncated, in.SweepExtra = nil, false, nil\n",
		New:  "\tin.BlastAssetIDs, in.BlastTruncated, in.SweepExtra = nil, false, nil\n\tin.Extra = nil\n",
		Why:  "the context fingerprint ignores exposure and the rest of Extra, so a plan is reused over changed context",
	},
	{
		Guard: "TestDecide_NewAssetStaleWalkIsNoOutage", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_stale.go",
		Old:  "\tif !br.SweepOutage {\n\t\treturn \"\"\n\t}\n",
		New:  "",
		Why:  "a resource the newest sweep has not reached keeps a plan reasoned before its first measured walk",
	},
	{
		Guard: "TestDecide_NewAssetStaleWalkIsNoOutage", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "(cached.Fingerprint == fp || ctxFP != \"\" && cached.ContextFingerprint == ctxFP)",
		New:  "(cached.Fingerprint == fp || cached.ContextFingerprint == ctxFP)",
		Why:  "an entry with no context fingerprint matches any walk that is not an outage, so its plan is replayed over a changed context",
	},
	{
		Guard: "TestDecide_OutageWithAnOldEntryReasons", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  " || cachedEntry.ContextFingerprint == \"\")",
		New:  ")",
		Why:  "an entry written before the context fingerprint never gains one, so every outage re-reasons it",
	},
	{
		Guard: "TestFingerprint_SweepExtraHashesWithExtra", Pkg: "./internal/app/reasoncache",
		File: "internal/app/reasoncache/fingerprint.go",
		Old:  "\textra := append(append([]string(nil), in.Extra...), in.SweepExtra...)\n",
		New:  "\textra := append([]string(nil), in.Extra...)\n",
		Why:  "the blast walk's parts drop out of the full fingerprint, so a changed walk reuses a plan and every stored fingerprint moves",
	},
	{
		Guard: "TestBuildContextPack_ExposureFromGraphEdge", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\tif why != \"\" {\n\t\treturn \"\", false, why\n\t}\n",
		New:  "\tif why == asset.ExposureUnknownReadFailed {\n\t\treturn \"\", false, why\n\t}\n",
		Why:  "a resource asset.ExposureTier calls unknown (aged-out edges, an unevaluated type, a claim, a new asset) is shown to the reasoner as answered",
	},
	{
		Guard: "TestExposureAssess_SaysWhy", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\t\tif FirstSeenAfterView(a, sweep.ViewVersion) {\n\t\t\treturn ExposureTierUnknown, ExposureUnknownNewAsset, nil\n\t\t}\n",
		New:  "",
		Why:  "a new asset reads as a re-collected one, so its first evaluation is left out of the decision's context",
	},
	{
		Guard: "TestExposureAssess_SaysWhy", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\t\treturn ExposureTierUnknown, ExposureUnknownClaimed, nil\n",
		New:  "\t\treturn ExposureTierUnknown, ExposureUnknownRewritten, nil\n",
		Why:  "an asset whose own metadata claims exposure reads as merely awaiting the next sweep",
	},
	{
		Guard: "TestDecide_OutageExposureUnknownIsAFreshnessChange", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\tif !edgeKnown && why == asset.ExposureUnknownNoSweep {\n",
		New:  "\tif false && why == asset.ExposureUnknownNoSweep {\n",
		Why:  "an edgeless resource's exposure going unknown in an outage counts as new context, so every decided finding re-reasons",
	},
	{
		Guard: "TestExposureAssess_SaysWhy", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\tif !SweepFresh(sweep, s.now()) {\n\t\treturn ExposureTierUnknown, ExposureUnknownNoSweep, nil\n",
		New:  "\tif !SweepFresh(sweep, s.now()) {\n\t\treturn ExposureTierUnknown, ExposureUnknownReadFailed, nil\n",
		Why:  "an exposure tier unknown only for want of a fresh sweep is not told apart from a failed read, so an outage re-reasons every decided finding",
	},
	{
		Guard: "TestDecide_ExposureUnknownReasonsAreContext", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\t} else if !edgeKnown && why == asset.ExposureUnknownRewritten {\n",
		New:  "\t} else if false && why == asset.ExposureUnknownRewritten {\n",
		Why:  "a known asset collected again since the sweep's view re-reasons its decision after every collection",
	},
	{
		Guard: "TestDecide_ExposureUnknownReasonsAreContext", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\t} else if !edgeKnown {\n\t\textra = append(extra, \"exp:edge:unknown\")\n",
		New:  "\t} else if !edgeKnown {\n\t\t_ = extra\n",
		Why:  "an exposure tier that turns unknown (an unevaluated type, a claim, a dead ephemeral asset, a new asset) keeps the plan reasoned while it read none",
	},
	{
		Guard: "TestDecide_OutageExposureEvidenceStillReasons", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\t\textra = append(extra, \"exp:edge:possible\")\n",
		New:  "\t\tsweep = append(sweep, \"exp:edge:possible\")\n",
		Why:  "a possible exposure edge drawn or gone during an outage keeps the old plan unrecorded",
	},
	{
		Guard: "TestDecide_OutageExposureEvidenceStillReasons", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\textra = []string{\n\t\tfmt.Sprintf(\"exp:internet=%t\", p.Exposure.InternetFacing),\n",
		New:  "\tsweep = []string{fmt.Sprintf(\"exp:internet=%t\", p.Exposure.InternetFacing)}\n\textra = []string{\n",
		Why:  "a confirmed exposure edge drawn during an outage keeps the old plan unrecorded",
	},
	{
		Guard: "TestDecide_StaleBlastIsAFreshnessChangeOnly", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\t\tbr.UnmeasuredReason, br.SweepOutage = asset.BlastUnmeasuredReason(err), asset.SweepOutage(err)\n\t\treturn br, false\n\t}\n\tif errors.Is(err, asset.ErrDeleted)",
		New:  "\t\tbr.UnmeasuredReason, br.SweepOutage = asset.BlastUnmeasuredReason(err), false\n\t\treturn br, false\n\t}\n\tif errors.Is(err, asset.ErrDeleted)",
		Why:  "the decision cannot tell a freshness gap from a changed reach, so an outage re-reasons every decided finding",
	},
	{
		Guard: "TestSweepCovers", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\tif !SweepFresh(sweep, now) {\n\t\treturn &BlastStaleError{Why: StaleNoSweep}\n",
		New:  "\tif sweep.CompletedAt.IsZero() {\n\t\treturn &BlastStaleError{Why: StaleNoSweep}\n",
		Why:  "a sweep whose edges have aged out of every fresh read still vouches for a blast walk",
	},
	{
		Guard: "TestSweepCovers", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "!first.Before(view.Add(-FirstSeenInsertMargin))",
		New:  "!first.Before(view)",
		Why:  "an asset first seen just before the sweep's view, whose row landed after it, reads as evaluated",
	},
	{
		Guard: "TestAllEdges_ExposureView", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\t\tout.ExposureView = sweep.ViewVersion\n",
		New:  "",
		Why:  "the engine load loses the sweep's view, so every node it does not reach reads unknown even after a fresh sweep",
	},
	{
		Guard: "TestAllEdges_ExposureView", Pkg: "./internal/app/asset",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "\t\tout.ExposureSweptAt = sweep.CompletedAt\n",
		New:  "",
		Why:  "the engine load loses when its sweep completed, so it cannot tell when its not-reached answers stop being measurements",
	},
	{
		Guard: "TestServedReach_NotReachedExpiresWithTheSweepBehindIt", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/reach.go",
		Old:  "\tif sig.InternetHops == ReachNone && !s.reachClaimed(time.Now()) {\n",
		New:  "\tif false && sig.InternetHops == ReachNone && !s.reachClaimed(time.Now()) {\n",
		Why:  "correlation stops after a build and the graph keeps serving that build's not-reached as measured unreachable, so must-fix reads it as contained",
	},
	{
		Guard: "TestServedReach_NotReachedExpiresWithTheSweepBehindIt", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_sync.go",
		Old:  "\ts.setLastHops(ov, reachComplete, adj.nodeIDs())\n\ts.reachUntil.Store(reachClaimUntil(edgeRes.ExposureSweptAt))\n",
		New:  "\ts.setLastHops(ov, reachComplete, adj.nodeIDs())\n\ts.reachUntil.Store(time.Now().Add(time.Hour).UnixNano())\n",
		Why:  "a build stamps its reach claim from the clock rather than its sweep, so a build behind an already-stale sweep serves not-reached as measured",
	},
	{
		Guard: "TestCorrelateWorker_FailedFullSweepRequestsEngineRebuild", Pkg: "./internal/jobs",
		File: "internal/jobs/correlate.go",
		Old:  "\t\tif refreshID == 0 {\n\t\t\tw.enqueueEngineRebuild(ctx)\n\t\t}\n\t\treturn fmt.Errorf(\"workFull: %w\", err)\n",
		New:  "\t\treturn fmt.Errorf(\"workFull: %w\", err)\n",
		Why:  "a failing correlation requests no graph sync, so the graph never re-reads the stale sweep marker and its reach stays frozen at the last good sweep",
	},
	{
		Guard: "TestBlastRadius_StaleSweepIs503", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "\tif reason := BlastStaleReason(err); reason != \"\" {",
		New:  "\tif reason := BlastStaleReason(err); reason == \"-\" {",
		Why:  "the REST blast walk answers a stale walk with a bare 500 that does not say why",
	},
	{
		Guard: "TestFirstSeenMarginCoversSyncTimeout", Pkg: "./internal/jobs",
		File: "internal/app/asset/exposure_tier.go",
		Old:  "const FirstSeenInsertMargin = 30*time.Minute + exposureClockSkew",
		New:  "const FirstSeenInsertMargin = 5*time.Minute + exposureClockSkew",
		Why:  "a row a long sync wrote after the sweep's view is read as one the sweep evaluated",
	},
	{
		Guard: "TestEngineBlastProvider_StaleSweepIsUnmeasured", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast.go",
		Old:  "\t\treturn asset.BlastRadius{SeedID: br.SeedID, Assets: br.Assets[:1], MaxDepth: br.MaxDepth}, fmt.Errorf(\"engine blast: %w\", err)\n",
		New:  "\t\t_ = fmt.Errorf\n\t\treturn br, nil\n",
		Why:  "the retained adjacency, loaded from the same aged-out edges, answers a walk no current sweep stands behind",
	},
	{
		Guard: "TestBlastRadius_StaleSweepIsUnmeasured", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\t\tcase err != nil:\n\t\t\treturn blastCount{}, err\n\t\t}\n\t}\n\tif askEngine {",
		New:  "\t\tcase err != nil:\n\t\t}\n\t}\n\tif askEngine {",
		Why:  "the engine blast count is trusted with no current correlation sweep behind it, so an aged-out role scores 0 reachable",
	},
	{
		Guard: "TestBlastRadius_StaleSweepIsUnmeasured", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\t\treturn Factor{}, false, fmt.Errorf(\"blast radius: %w: %w\", ErrSourceNotReady, err)\n",
		New:  "\t\treturn Factor{}, false, fmt.Errorf(\"blast radius: %w\", err)\n",
		Why:  "a stale blast walk is logged as a source fault rather than an expected not-ready state",
	},
	{
		Guard: "TestAssessMustFix_StaleBlastIsNeverRoutine", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif in.exploitable && (in.blastStale || in.blastFloor != \"\") {",
		New:  "\tif in.exploitable && (in.blastStale && in.reachable || in.blastFloor != \"\") {",
		Why:  "a privilege-escalation path whose blast no current sweep measured is routine on that unmeasured blast",
	},
	{
		Guard: "TestAssessMustFix_LowerBoundBlastIsNeverSmall", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif in.exploitable && (in.blastStale || in.blastFloor != \"\") {",
		New:  "\tif in.exploitable && in.blastStale {",
		Why:  "a role whose blast is only a floor of 1 reads as a small blast, and its privilege-escalation path as routine",
	},
	{
		Guard: "TestAssessMustFix_LowerBoundBlastIsNeverSmall", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_blast.go",
		Old:  "\t\tin.blast, in.blastFloor = n, floor\n",
		New:  "\t\tin.blast = n\n",
		Why:  "must-fix drops the count's lower bound, so a role with s3:* on a bucket reads as touching one secret",
	},
	{
		Guard: "TestBlastRadius_LowerBoundScoresWithoutDiscount", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\tif c.lowerBound != \"\" {\n\t\t// A floor scores",
		New:  "\tif false {\n\t\t// A floor scores",
		Why:  "a floor is scored as a full count and discounted as a same-account mesh, though what it misses may sit in any account",
	},
	{
		Guard: "TestBlastRadius_LowerBoundScoresWithoutDiscount", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/sources.go",
		Old:  "\tif m, ok := b.Counter.(BlastRadiusMeasurer); ok {",
		New:  "\tif m, ok := b.Counter.(BlastRadiusMeasurer); false && ok {",
		Why:  "the engine count's lower bound never reaches scoring or must-fix, so the engine path reads a floor as a full count",
	},
	{
		Guard: "TestBlastRadius_AWSIdentityIsALowerBound", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\tresult.LowerBound = BlastLowerBoundOf(result.Assets)\n",
		New:  "",
		Why:  "the ClickHouse walk of an AWS role reports what has an edge as all it reaches: blast radius 1, known",
	},
	{
		Guard: "TestBlastRadius_AWSIdentityIsALowerBound", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\t\tout.LowerBound = BlastLowerBound(typ)\n",
		New:  "\t\t\tout.LowerBound = \"\"\n",
		Why:  "the account summary of a walk through an executed-as role disagrees with the full walk about being a floor",
	},
	{
		Guard: "TestBlastRadius_AWSIdentityIsALowerBound", Pkg: "./internal/app/asset",
		File: "internal/app/asset/handler.go",
		Old:  "\t\tLowerBound: br.LowerBound != \"\", LowerBoundReason: br.LowerBound,\n",
		New:  "",
		Why:  "GET /api/assets/{id}/blast-radius serves a role's floor as a full list",
	},
	{
		Guard: "TestBlastRadiusMeasure_AWSIdentityIsALowerBound", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/blast_adjacency.go",
		Old:  "\t\tif why := asset.BlastLowerBound(a.meta[id].typ); why != \"\" {",
		New:  "\t\tif why := asset.BlastLowerBound(a.meta[id].typ); false && why != \"\" {",
		Why:  "the engine count of a role's walk reads as a full count while the ClickHouse walk calls it a floor",
	},
	{
		Guard: "TestEngineBlastProvider_AWSIdentityIsALowerBound", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast.go",
		Old:  "\tbr.LowerBound = asset.BlastLowerBoundOf(br.Assets)\n",
		New:  "",
		Why:  "the adjacency walk the decision and finding context read serves an AWS role's floor as a full count",
	},
	{
		Guard: "TestEngineBlastCounter", Pkg: "./cmd/graph",
		File: "cmd/graph/engine_blast_count.go",
		Old:  "\tn, lowerBound, err := c.graph.BlastRadiusMeasure(ctx, seedID, depth)\n",
		New:  "\tn, _, err := c.graph.BlastRadiusMeasure(ctx, seedID, depth)\n\tlowerBound := \"\"\n",
		Why:  "the engine's lower bound is dropped on its way to enrichment, so scoring and must-fix read a floor as a full count",
	},
	{
		Guard: "TestBlastLowerBoundReason", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  "\t\"iam_role\": awsIdentityUnmodelled,\n",
		New:  "",
		Why:  "an AWS role's blast radius, which models only its secret and assume edges, reads as a full measurement",
	},
	{
		Guard: "TestSummarizeBlast_LowerBoundIsCarried", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "\t\ts.LowerBound = graphschema.BlastFloorReason(br.Truncated, br.LowerBound)\n",
		New:  "\t\ts.LowerBound = graphschema.BlastFloorReason(br.Truncated, \"\")\n",
		Why:  "the finding context and the decide prompt show a role's floor as a small blast radius",
	},
	{
		Guard: "TestSummarizeBlast_LowerBoundIsCarried", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\t\tsweep = append(sweep, \"blast:lower_bound\")\n",
		New:  "\t\textra = append(extra, \"blast:lower_bound\")\n",
		Why:  "a blast-walk part counts as decision context, so a correlate outage that changes it re-reasons every role decision",
	},
	{
		Guard: "TestBlastLine", Pkg: "./internal/reason",
		File: "internal/reason/reason.go",
		Old:  "\tif bl.LowerBound != \"\" {\n\t\tline = fmt.Sprintf(",
		New:  "\tif false {\n\t\tline = fmt.Sprintf(",
		Why:  "the decide prompt states a role's floor as its blast radius, and the model reads it as touching little",
	},
	{
		Guard: "TestBlast_LowerBoundIsQualified", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/service.go",
		Old:  "\tif r.BlastRadiusKnown && live.Known && live.LowerBound != \"\" {",
		New:  "\tif false && r.BlastRadiusKnown && live.Known && live.LowerBound != \"\" {",
		Why:  "a decision's recorded radius for a role reads as a full count beside a live walk that calls it a floor",
	},
	{
		Guard: "TestSummarizeBlast_LowerBound", Pkg: "./internal/app/alertctx",
		File: "internal/app/alertctx/summary.go",
		Old:  "\t\tif ac.Blast.Truncated || ac.Blast.LowerBound != \"\" {",
		New:  "\t\tif ac.Blast.Truncated {",
		Why:  "get_alert_context's summary gives a role's floor as its blast radius",
	},
	{
		Guard: "TestToolsCall_GetAssetContext_LowerBoundSaysSo", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_asset_context.go",
		Old:  "\tassetctx.SetBlastLowerBound(out, br)\n",
		New:  "",
		Why:  "MCP get_asset_context reports a role's blast_radius 1 as known with nothing saying it is a floor",
	},
	{
		Guard: "TestInvestigate_LowerBoundBlastSaysSo", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/service.go",
		Old:  "\tSetBlastLowerBound(out, asset.BlastRadius{LowerBound: lowerBound})\n",
		New:  "",
		Why:  "investigate_resource reports a role's blast_radius_count as known with nothing saying it is a floor",
	},
	{
		Guard: "TestInvestigate_LowerBoundBlastSaysSo", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/service.go",
		Old:  "\t\tclause += \" (\" + lowerBound + \")\"\n",
		New:  "",
		Why:  "investigate_resource summarizes a role's floor without saying what it misses",
	},
	{
		Guard: "TestSync_ReachNoneNeedsExposureEvidence", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/reach.go",
		Old:  "\t} else if o.claimed[id] || o.uncorrelated[id] {\n",
		New:  "\t} else if o.claimed[id] {\n",
		Why:  "an asset first seen after the sweep's view, whose edges no sweep has drawn, reads as unreachable",
	},
	{
		Guard: "TestBlastRadiusFor_StaleSweepIsUnmeasuredWithReason", Pkg: "./internal/app/respond",
		File: "internal/app/respond/service.go",
		Old:  "\t\t// the radius unmeasured.\n\t\tbr.UnmeasuredReason, br.SweepOutage = asset.BlastUnmeasuredReason(err), asset.SweepOutage(err)\n",
		New:  "\t\t// the radius unmeasured.\n\t\tbr.UnmeasuredReason, br.SweepOutage = asset.BlastUnwalkableReason(err), asset.SweepOutage(err)\n",
		Why:  "the finding context and the decision say nothing about why a stale walk is unmeasured",
	},
	{
		Guard: "TestContext_StaleBlastSaysWhy", Pkg: "./internal/app/alertctx",
		File: "internal/app/alertctx/sections.go",
		Old:  "asset.BlastUnmeasuredReason(err)",
		New:  "asset.BlastUnwalkableReason(err)",
		Why:  "get_alert_context reports a stale blast walk as a failed lookup rather than saying no sweep stands behind it",
	},
	{
		Guard: "TestInvestigate_StaleBlastSaysWhy", Pkg: "./internal/app/assetctx",
		File: "internal/app/assetctx/service.go",
		Old:  "asset.BlastUnmeasuredReason(err)",
		New:  "asset.BlastUnwalkableReason(err)",
		Why:  "investigate reports a stale blast walk as a failed walk rather than saying no sweep stands behind it",
	},
	{
		Guard: "TestToolsCall_GetAssetContext_StaleBlastSaysWhy", Pkg: "./internal/app/mcp",
		File: "internal/app/mcp/tools_asset_context.go",
		Old:  "asset.BlastUnmeasuredReason(err)",
		New:  "asset.BlastUnwalkableReason(err)",
		Why:  "MCP get_asset_context reports a stale blast walk as a failed walk rather than saying no sweep stands behind it",
	},
	{
		Guard: "TestSupplyChain_KEVAndMaliciousNeverContained", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tcase f.KnownExploited:\n\t\treturn MustFixElevated, kevDeployUnknownDetail\n",
		New:  "",
		Why:  "a known-exploited package whose deployment no lineage resolved has a blank class and drops out of every must-fix view",
	},
	{
		Guard: "TestClassifyMustFix", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif in.activeThreat {\n\t\treturn MustFix, activeThreatReason(in)\n\t}\n",
		New:  "",
		Why:  "an observed active compromise on an identity with no reach and blast 0, such as GuardDuty credential exfiltration, can never be must_fix",
	},
	{
		Guard: "TestSupplyChainExposureCarriesTheVerdictsModeledReach", Pkg: "./internal/app/respond",
		File: "internal/app/respond/contextpack.go",
		Old:  "\t\t\t\tpack.SupplyChain.noteModeledReach()\n",
		New:  "",
		Why:  "a package elevated for a modeled internet path is shown in the same response with its workloads' exposure unknown",
	},
	{
		Guard: "TestSupplyChainExposureCarriesTheVerdictsModeledReach", Pkg: "./internal/app/respond",
		File: "internal/app/respond/exposure_flags.go",
		Old:  "\tcase e.ModeledReach():\n\t\tinternetFacing = \"reachable (modeled internet path, not an observed exposure)\"\n",
		New:  "",
		Why:  "the reasoner is told internet_facing unknown for a package whose verdict rests on a modeled internet path",
	},
	{
		Guard: "TestExposureLine_PublicRepositoryIsItsOwnObservation", Pkg: "./internal/reason",
		File: "internal/reason/reason.go",
		Old:  "internet_facing=%s, privesc_peer_finding=%s%s%s\\n\", facing, privescPeer, respond.PrivescPeerNote, publicRepositoryNote(e))",
		New:  "internet_facing=%s, privileged=%s%.0s%s\\n\", facing, privescPeer, respond.PrivescPeerNote, publicRepositoryNote(e))",
		Why:  "the decide prompt names the privesc peer flag privileged=false, which a rationale reads as the role being unprivileged",
	},
	{
		Guard: "TestUnobservedExposureWitnessInPrompt", Pkg: "./internal/jobs",
		File: "internal/jobs/adjudicate.go",
		Old:  "\t\tfmt.Fprintf(&b, \"Exposure: internet_facing=%s, privesc_peer_finding=%s%s\\n\", facing, privescPeer, respond.PrivescPeerNote)\n",
		New:  "\t\tfmt.Fprintf(&b, \"Exposure: internet_facing=%s, privileged=%s%.0s\\n\", facing, privescPeer, respond.PrivescPeerNote)\n",
		Why:  "the adjudicator prompt names the privesc peer flag privileged=false, which reads as the identity being unprivileged",
	},
	{
		Guard: "TestExposureJSONKeepsIncompleteEvidenceAndModeledReach", Pkg: "./internal/app/findingctx",
		File: "internal/app/findingctx/handler.go",
		Old:  "\tPrivescPeerFinding bool `json:\"privesc_peer_finding\"`\n",
		New:  "\tPrivescPeerFinding bool `json:\"privileged\"`\n",
		Why:  "the finding context serves exposure.privileged:false, which an agent reads as the identity being unprivileged",
	},
	{
		Guard: "TestAssessMustFix_ActiveThreatPresence", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\tif class == MustFix && in.activeThreat && !in.kev && resourceGone(seed, now) && !isCredentialExfiltration(f) {\n",
		New:  "\tif false {\n",
		Why:  "crypto mining on a host known to be gone pages as must_fix, with nothing left to stop on it",
	},
	{
		Guard: "TestAssessMustFix_ActiveThreatPresence", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\treturn strings.Contains(f.CheckID, \"CredentialExfiltration\")\n",
		New:  "\treturn false\n",
		Why:  "stolen credentials from a resource that is gone drop to elevated although they stay usable",
	},
	// ── staged correlation: identity policies never enter a complete context ──
	{
		Guard: "TestPolicyEvaluatingRulesPagePrincipals", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service_staged.go",
		Old:  "\t\tcontextTypes = []string{\"secretsmanager_secret\", \"ssm_parameter\", \"aws_scp_set\"}\n",
		New:  "\t\tcontextTypes = nil\n",
		Why:  "SecretAccess holds every principal as one context, which drops the identity policies it evaluates",
	},
	{
		Guard: "TestStagedIAMRulesCompleteAtProductionScale", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service_staged.go",
		Old:  "\t\treturn s.runStagedCanAssume(ctx, snapshot, runner)\n",
		New:  "\t\t_ = s.runStagedCanAssume\n",
		Why:  "can_assume reads every principal's identity policies as one context again and fails the sweep at ~3,500 roles",
	},
	{
		Guard: "TestContextProjectionDropsIdentityPoliciesOnly", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/staged_context.go",
		Old:  "\tcase \"iam_user\":\n\t\treturn true\n",
		New:  "\tcase \"iam_user\":\n\t\treturn false\n",
		Why:  "a complete context keeps every user's identity policy documents and outgrows its budget",
	},
	{
		Guard: "TestStagedIAMRulesCompleteAtProductionScale", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service_staged.go",
		Old:  "\tproject := !evaluatesIdentityPolicies(rule)\n\terr = snapshot.ReadProjected(",
		New:  "\tproject := false\n\terr = snapshot.ReadProjected(",
		Why:  "every page of a rule that never reads identity policies reads and decodes them again, the bulk of the correlate replay",
	},
	{
		Guard: "TestSplitFrameHeadOmitsOnlyIdentityPolicies", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/repo_staged_frame.go",
		Old:  "\t\tdelete(metadata, \"policies\")\n",
		New:  "",
		Why:  "a projected read decodes every principal's identity policies from its head, and a whole read finds them twice",
	},
	{
		Guard: "TestStagedCanAssumeGrantIndexIsBudgeted", Pkg: "./internal/app/correlate",
		File: "internal/app/correlate/service_staged_iam.go",
		Old:  "\t\tif used+bytes > s.staged.ContextBytes {\n",
		New:  "\t\tif false && used+bytes > s.staged.ContextBytes {\n",
		Why:  "the can_assume grant index grows without a bound",
	},
	{
		Guard: "TestSweepCheckStopsAtItsBudgetWithoutPassingUncheckedFindings", Pkg: "./internal/jobs",
		File: "internal/jobs/enrich_sweep_check.go",
		Old:  "\t\t\tif start+i > 0 && !now().Before(stop) {\n",
		New:  "\t\t\tif false && start+i > 0 && !now().Before(stop) {\n",
		Why:  "a drift-check page runs past the sweep job's deadline and fails whole, so the retry checks the same page forever",
	},
	{
		Guard: "TestReconcile_UnmeasuredEvidenceIsNotConfirmed", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\t\tif enrich.ReasonLeavesEvidenceUnmeasured(in.MustFixReason, walkable) {\n",
		New:  "\t\tif false && enrich.ReasonLeavesEvidenceUnmeasured(in.MustFixReason, walkable) {\n",
		Why:  "an elevated verdict whose blast radius was never measured reads CONFIRMED on the true-severity chip",
	},
	{
		Guard: "TestFrontendSourceLabelsCoverEveryDeclaredSource", Pkg: "./internal/app/coverage",
		File: "frontend/src/lib/labels.ts",
		Old:  "  vm_vuln: \"VM vulnerabilities\",\n",
		New:  "",
		Why:  "a source Go produces has no label, so list rows show the raw vm_vuln key and the source filter cannot select it",
	},
	{
		Guard: "TestBlastFloor_TruncatedWalkIsALowerBound", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "\treturn br.LowerBound != \"\" || br.Truncated\n",
		New:  "\treturn br.LowerBound != \"\"\n",
		Why:  "a decision on a walk cut at its node budget records a bare 499, and its card drops \"at least\"",
	},
	{
		Guard: "TestBlastFloor_TruncatedWalkIsALowerBound", Pkg: "./internal/app/respond",
		File: "internal/app/respond/blast_graph.go",
		Old:  "\t\ts.LowerBound = graphschema.BlastFloorReason(br.Truncated, br.LowerBound)\n",
		New:  "\t\ts.LowerBound = graphschema.BlastFloorReason(false, br.LowerBound)\n",
		Why:  "the risk story states a truncated walk's count as the whole reach",
	},
	{
		Guard: "TestBlastRadius_TruncatesAtNodeBudget", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "if counted && reached >= maxNodeBudget {",
		New:  "if counted && reached >= maxNodeBudget-1 {",
		Why:  "the ClickHouse walk counts its seed against the budget and reads 499 where the engine's capped count reads 500",
	},
	{
		Guard: "TestCurrentFactorText_RewritesStoredLegacyWording", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/factor_text.go",
		Old:  "\t\t\treturn strings.TrimSuffix(d, legacyUnmeasuredVerdict)\n",
		New:  "\t\t\treturn strings.TrimSuffix(d, \"\")\n",
		Why:  "a breakdown stored before the fix keeps saying \"blast radius is unmeasured\" twice in the Why-score row",
	},
	{
		Guard: "TestCurrentFactorText_RewritesStoredLegacyWording", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/factor_text.go",
		Old:  "\t\t\treturn signalFloorDetail(m[1], m[2])\n",
		New:  "\t\t\treturn d + m[1] + m[2]\n",
		Why:  "a stored signal floor keeps claiming no graph edges beside a page that shows a live blast walk",
	},
	{
		Guard: "TestRoutineReasonMatchesTheOneFindingReadsBackTo", Pkg: "./internal/app/enrich",
		File: "internal/app/finding/domain.go",
		Old:  "\tif reason == LegacyRoutineReason {\n\t\treturn RoutineReason\n",
		New:  "\tif reason == LegacyRoutineReason {\n\t\treturn reason\n",
		Why:  "a routine finding scored before the wording fix still reads \"not exploitable (no KEV, ...)\"",
	},
	{
		Guard: "TestOwnerPart_NamesTheResolvedOwner", Pkg: "./internal/reason",
		File: "internal/reason/reason.go",
		Old:  "\tcase r.Team != \"\" && r.Source != \"none\":\n",
		New:  "\tcase false && r.Team != \"\":\n",
		Why:  "the decide context says owner=unknown for a finding the page shows owned by a CODEOWNERS team",
	},
	{
		Guard: "TestBuildPrompt_IaCFindingIsDeclaredInCode", Pkg: "./internal/reason",
		File: "internal/reason/reason.go",
		Old:  "\tif f.Source == finding.SourceIaC {\n\t\tb.WriteString(declaredInCodeNote)\n",
		New:  "\tif f.Source == finding.SourceIaC && false {\n\t\tb.WriteString(declaredInCodeNote)\n",
		Why:  "an IaC declaration reaches the reasoner unframed, so its rationale calls a declared attribute confirmed exposure",
	},
	{
		Guard: "TestCypher_UnboundParametersAreRejections", Pkg: "./internal/app/graphstore",
		File: "internal/graphnative/exec.go",
		Old:  "\t\t\treturn nil, newError(ClassRejected, \"Parameter %s not found.\", name)\n",
		New:  "\t\t\treturn nil, newError(ClassRuntime, \"Parameter %s not found.\", name)\n",
		Why:  "an unbound parameter is an engine failure again, so the worker answers 500 for the caller's own query",
	},
	{
		Guard: "TestCypher_UnboundParametersAreRejections", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/service_query.go",
		Old:  "\tif msg := cypher.UnboundParameters(query); msg != \"\" {\n",
		New:  "\tif msg := cypher.UnboundParameters(query); false && msg != \"\" {\n",
		Why:  "a pasted named query reaches the engine and its refusal no longer names every missing parameter",
	},
	{
		Guard: "TestCypherHandler_UnboundParametersAre400", Pkg: "./internal/app/explore",
		File: "internal/app/explore/handler.go",
		Old:  "\tif msg := cypher.UnboundParameters(req.Query); msg != \"\" {\n",
		New:  "\tif msg := cypher.UnboundParameters(req.Query); false && msg != \"\" {\n",
		Why:  "POST /api/graph/cypher sends a query with $id to the worker instead of a 400 naming it",
	},
	{
		Guard: "TestReconcile_UnmeasuredEvidenceIsNotConfirmed", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\t\twalkable := graphschema.BlastUnwalkedSeedReason(in.ResourceType, in.ResourceID) == \"\"\n",
		New:  "\t\twalkable := graphschema.BlastUnwalkedSeedReason(in.ResourceType, in.ResourceID) == \"\" || true\n",
		Why:  "a package's blast, unmeasured by construction, withholds confirmation from a KEV must-fix package",
	},
	{
		Guard: "TestReconcile_PageFloorIsAlwaysCited", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\tif in.PageFloor {\n\t\tev = append(ev, Evidence{",
		New:  "\tif false && in.PageFloor {\n\t\tev = append(ev, Evidence{",
		Why:  "a page floor that left the severity unchanged is not cited, so nothing shows what confirms the verdict",
	},
	{
		Guard: "TestReconcile_OneNotConfirmedSuffix", Pkg: "./internal/app/belief",
		File: "internal/app/belief/reconcile.go",
		Old:  "\t\t\tclaim += \" — \" + strings.Join(why, \", and \") + \", so the verdict is not confirmed\"\n",
		New:  "\t\t\tfor _, w := range why {\n\t\t\t\tclaim += \" — \" + strings.TrimSpace(w) + \", so the verdict is not confirmed\"\n\t\t\t}\n",
		Why:  "a belief with a modeled path and an unmeasured blast says \"not confirmed\" twice",
	},
	{
		Guard: "TestReasonLeavesEvidenceUnmeasured", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_blast.go",
		Old:  "\tfor _, part := range strings.Split(reason, \" · \") {\n",
		New:  "\tif strings.Contains(reason, \"unknown\") {\n\t\treturn true\n\t}\n\tfor _, part := range strings.Split(reason, \" · \") {\n",
		Why:  "a word match catches the leaked public secret whose validity is unknown and downgrades its must-fix",
	},
	{
		Guard: "TestReasonLeavesEvidenceUnmeasured", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_blast.go",
		Old:  "\t\t\tif blastWalkable {\n\t\t\t\treturn true\n",
		New:  "\t\t\tif blastWalkable || true {\n\t\t\t\treturn true\n",
		Why:  "a sink's unmeasured-by-construction blast reads as an evidence gap",
	},
	{
		Guard: "TestBlastLowerBoundNoteFor", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  "\tif count >= BlastNodeBudget {\n\t\treturn BlastBudgetNote\n",
		New:  "\tif false && count >= BlastNodeBudget {\n\t\treturn BlastBudgetNote\n",
		Why:  "a decision cut at the 500-asset budget is described as an AWS identity's unmodelled grants",
	},
	{
		Guard: "TestBlastAdjacency_CappedWalkIsALowerBound", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/blast_adjacency.go",
		Old:  "\t\t\t\t\treturn blastRadiusCountCap, cappedLowerBound(a.lowerBound(seen)), nil\n",
		New:  "\t\t\t\t\treturn blastRadiusCountCap, a.lowerBound(seen), nil\n",
		Why:  "the engine's capped count of 500 reads as a whole measurement, so the factor and reason drop \"at least\"",
	},
	{
		Guard: "TestBlastRadius_SentinelsDoNotSpendTheBudget", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\treturn !graphschema.IsSentinelNodeType(ep.typ)\n",
		New:  "\treturn true || !graphschema.IsSentinelNodeType(ep.typ)\n",
		Why:  "sentinels spend the ClickHouse walk's budget, so a cut walk stores 500-k and is explained as an AWS identity gap",
	},
	{
		Guard: "TestBlastFloorReason", Pkg: "./internal/graphschema",
		File: "internal/graphschema/blast.go",
		Old:  "\tcase cut && identity != \"\":\n\t\treturn BlastBudgetNote + \"; \" + BlastIdentityAlsoNote\n",
		New:  "\tcase cut && identity != \"\":\n\t\treturn BlastBudgetNote\n",
		Why:  "a cut walk that also holds an AWS identity names only the budget, hiding the identity gap",
	},
	{
		Guard: "TestBlastRadiusText_LowerBound", Pkg: "./internal/app/govern",
		File: "internal/app/govern/email_notifier.go",
		Old:  "\t\twhy := r.BlastRadiusLowerBoundReason\n",
		New:  "\t\twhy := \"\"\n",
		Why:  "the approval email ignores the recorded reason and names only one gap of a walk that had both",
	},
	{
		Guard: "TestRefineBlastRadius_LowerBound", Pkg: "./internal/app/respond",
		File: "internal/app/respond/refine_handler.go",
		Old:  "\t\twhy, _ := details[\"blast_radius_lower_bound_reason\"].(string)\n",
		New:  "\t\twhy := \"\"\n",
		Why:  "the refine prompt ignores the recorded reason and names only one gap of a walk that had both",
	},
	{
		Guard: "TestValidate", Pkg: "./internal/cypherlint",
		File: "internal/cypherlint/lint.go",
		Old:  "\tif msg := cypher.UnboundParameters(q); msg != \"\" {\n",
		New:  "\tif msg := cypher.UnboundParameters(q); false && msg != \"\" {\n",
		Why:  "validate passes a query with $id that the run then refuses, so validate and run disagree",
	},
	{
		Guard: "TestBlastCountNativeSentinelsDoNotSpendTheBudget", Pkg: "./internal/app/graphstore",
		File: "internal/app/graphstore/repo_cypher.go",
		Old:  "\treported := func(id string) bool { return id != seedID && !isSentinelID(id) }\n",
		New:  "\treported := func(id string) bool { return id != seedID }\n",
		Why:  "the querier fallback spends its budget on the internet node, so 499 assets read as a capped 500",
	},
	{
		Guard: "TestBlastRadius_MislabelledSentinelDoesNotSpendTheBudget", Pkg: "./internal/app/asset",
		File: "internal/app/asset/service_blast.go",
		Old:  "\t\t\tif counted && reached >= maxNodeBudget && !resolved {\n",
		New:  "\t\t\tif false && counted && reached >= maxNodeBudget && !resolved {\n",
		Why:  "a cut walk counts a mislabelled sentinel against the budget that the split then drops, so it reports 499",
	},
	{
		Guard: "TestDecisionBlastText", Pkg: "./cmd/graph",
		File: "cmd/graph/alert_adapters.go",
		Old:  "\tcase d.BlastRadiusLowerBound && d.BlastRadiusLowerBoundReason != \"\":\n",
		New:  "\tcase false && d.BlastRadiusLowerBound && d.BlastRadiusLowerBoundReason != \"\":\n",
		Why:  "the decision alert says a floor is a lower bound but not why",
	},
	{
		Guard: "TestShippedUnder", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/shipped.go",
		Old:  "\treturn !enumerated || inside\n",
		New:  "\treturn !enumerated || inside || enumerated\n",
		Why:  "an unsourced binary is held against a namesake source that never shipped its version",
	},
	{
		Guard: "TestUbuntuKernelSource_Unmapped", Pkg: "./internal/distro",
		File: "internal/distro/ubuntu_kernel.go",
		Old:  "if v == nil || v[4] != Release(ecosystem) {",
		New:  "if v == nil {",
		Why:  "a kernel backported to another release is asked by a source of the wrong release",
	},
	{
		Guard: "TestUbuntuKernelSource_Ambiguous", Pkg: "./internal/distro",
		File: "internal/distro/ubuntu_kernel.go",
		Old:  "\t\t\treturn \"\", \"\", false // two sources build this flavour: ambiguous\n",
		New:  "\t\t\tcontinue\n",
		Why:  "a flavour two sources build is mapped to whichever the map yields first",
	},
	{
		Guard: "TestOSVWorker_UnsourcedBackportedKernelAskedByItsSource", Pkg: "./internal/jobs",
		File: "internal/distro/distro.go",
		Old:  "if src, srcVersion, ok := UbuntuKernelSource(ecosystem, name, version); ok {",
		New:  "if src, srcVersion, ok := UbuntuKernelSource(ecosystem, name, version); false && ok {",
		Why:  "an unsourced backported kernel is asked by the release kernel's source and every one of its real CVEs is dropped",
	},
	{
		Guard: "TestDistroEcosystems", Pkg: "./internal/scanner/pkginventory",
		File: "internal/scanner/pkginventory/packages.go",
		Old:  "\t\tif major, ok := debianCodenames[rel.codename]; ok {",
		New:  "\t\tif major, ok := debianCodenames[\"\"]; ok {",
		Why:  "a Debian testing image is matched against the union of every release",
	},
	{
		Guard: "TestForeignAccountTrustWithoutExternalID_EstateAccounts", Pkg: "./internal/checks",
		File: "internal/checks/aws_iam_external_id.go",
		Old:  "\t\t\tif ours[m[1]] {\n",
		New:  "\t\t\tif false && ours[m[1]] {\n",
		Why:  "a role trusting a member of an organization the estate operates is reported as a confused-deputy third party",
	},
	{
		Guard: "TestForeignAccountTrustWithoutExternalID_EstateAccounts", Pkg: "./internal/checks",
		File: "internal/checks/aws_iam_external_id.go",
		Old:  "\t\t\treturn finding.SeverityLow\n",
		New:  "\t\t\treturn finding.SeverityMedium\n",
		Why:  "an account Vulngraph only reads is graded like a third party's",
	},
	{
		Guard: "TestStampTrustedAccountOwnership", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_account_owners.go",
		Old:  "\t\tstoredOrg = org(got, now.Add(-orgListFreshness)) || storedOrg\n",
		New:  "\t\tstoredOrg = org(got, time.Time{}) || storedOrg\n",
		Why:  "an account that left the organization still counts as a member",
	},
	{
		Guard: "TestStampTrustedAccountOwnership", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_account_owners.go",
		Old:  "return connectors, members, membersRead || storedOrg && storedComplete, true",
		New:  "return connectors, members, membersRead || storedOrg && (storedComplete || true), true",
		Why:  "an organization read without its member list calls every member a third party with the list read",
	},
	{
		Guard: "TestStampTrustedAccountOwnership_FeedsTheCheck", Pkg: "./internal/jobs",
		File: "internal/jobs/sync_account_owners.go",
		Old:  "\t\t\tcase asset.TypeAWSOrganization:\n",
		New:  "\t\t\tcase \"aws_org\":\n",
		Why:  "the stamp reads organizations under a type the collector never writes, so no member is ever recognised",
	},
	{
		Guard: "TestRaisedByQuery", Pkg: "./internal/jobs",
		File: "internal/jobs/osv.go",
		Old:  "\treturn f.Metadata[\"fixed_package\"] == q.binary\n",
		New:  "\treturn true\n",
		Why:  "a legacy finding raised from the source name closes on the binary-name answer",
	},
	{
		Guard: "TestOSVWorker_ReconcileOfSourceKeyedPackagesWithoutSourceName", Pkg: "./internal/jobs",
		File: "internal/jobs/osv.go",
		Old:  "w.findings.Resolve(ctx, toWithdraw, finding.ReasonWithdrawn)",
		New:  "w.findings.Resolve(ctx, toWithdraw, finding.ReasonFixed)",
		Why:  "a withdrawn advisory match is counted as a remediation",
	},
	{
		Guard: "TestOSVWorker_EmptyAnswerForAnInferredSourceClosesNothing", Pkg: "./internal/jobs",
		File: "internal/jobs/osv.go",
		Old:  "\t\tif len(affected[p]) == 0 && inferredSourceOnly(p, purlFor[p], unsourced) {",
		New:  "\t\tif false && len(affected[p]) == 0 && inferredSourceOnly(p, purlFor[p], unsourced) {",
		Why:  "an inferred kernel source OSV does not know reads as clean and closes the kernel's findings",
	},
	{
		Guard: "TestAnalyze_AssumeChainEscalationVerdict", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_refute.go",
		Old:  "\t\tcase contained(pp.sourcePerms, perms):\n",
		New:  "\t\tcase contained(pp.sourcePerms, perms) || len(perms) >= 0:\n",
		Why:  "an assume chain into a role granting more than the holder is refuted",
	},
	{
		Guard: "TestContained", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_refute.go",
		Old:  "if d.Effect == EffectDeny && !slices.ContainsFunc(target,",
		New:  "if false && d.Effect == EffectDeny && !slices.ContainsFunc(target,",
		Why:  "a target that escapes the holder's own Deny is called contained",
	},
	{
		Guard: "TestGaps_IdentityAdminSameAccountIsMoot", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_refute.go",
		Old:  "\t\tif idx.identityAdmin[pp.source] {\n",
		New:  "\t\tif false && idx.identityAdmin[pp.source] {\n",
		Why:  "an identity admin's chain into its own account is reported as an escalation",
	},
	{
		Guard: "TestAssumeChain_RoleListingAndIdentityAdmin", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/privesc_proof.go",
		Old:  "a.AccountID != \"\" && a.Metadata[MetaAWSRoleListingComplete] == \"true\" {",
		New:  "a.AccountID != \"\" {",
		Why:  "a pattern grant is refuted against an account whose roles were never listed in full",
	},
	{
		Guard: "TestCollectRoles_StampsRoleListingComplete", Pkg: "./internal/collect/aws",
		File: "internal/collect/aws/iam_roles.go",
		Old:  "\t\t\t\tr.assets[i].Metadata[ciem.MetaAWSRoleListingComplete] = \"true\"\n",
		New:  "",
		Why:  "no role carries the listing signal, so no pattern grant can ever be refuted",
	},
	{
		Guard: "TestAWSCeilingAndConditionalGrantsDoNotProveAdminReach", Pkg: "./internal/app/ciem",
		File: "internal/app/ciem/service.go",
		Old:  "\t\t\tpaths = slices.DeleteFunc(slices.Clone(paths), func(p PrivescResult) bool { return assumeChainRules[p.Rule.ID] == \"\" })\n",
		New:  "\t\t\t_ = slices.Clone(paths)\n",
		Why:  "a principal whose identity already grants everything is reported as escalating inside its own account",
	},
	{
		Guard: "TestHits_DataNoticesAreInformational", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/notice.go",
		Old:  "\tif IsMalicious(v.ID) || len(cveIDs(v.Aliases, v.Upstream)) > 0 {",
		New:  "\tif IsMalicious(v.ID) {",
		Why:  "a notice naming a CVE is filed as an informational data notice",
	},
	{
		Guard: "TestHits_DataNoticesAreInformational", Pkg: "./internal/intel/osv",
		File: "internal/intel/osv/notice.go",
		Old:  "if !ok || n.details != nil && !n.details.MatchString(",
		New:  "if !ok || n.details != nil && n.details == nil && !n.details.MatchString(",
		Why:  "a CA distrust notice (TrustCor) is filed as an informational bundle refresh",
	},
	{
		Guard: "TestAssessMustFix_BlankClassAlwaysSaysWhy", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix.go",
		Old:  "\treturn \"\", unknownDeploymentDetail\n",
		New:  "\treturn \"\", \"\"\n",
		Why:  "a package whose deployment is unresolved renders unknown with no reason",
	},
	{
		Guard: "TestStatedReason", Pkg: "./internal/app/enrich",
		File: "internal/app/enrich/mustfix_unknown.go",
		Old:  "\t\treturn unknownNoEvidence\n",
		New:  "\t\treturn reason\n",
		Why:  "a blank must-fix class left without a reason reaches the page",
	},
}

// exempt names discovered guards that are deliberately NOT mutation-verified,
// each with the reason. An entry here is a decision, not a skip: it says why a
// mechanical mutation cannot express this guard's bug, or why the function the
// discovery rule flagged is not a structural guard at all.
//
// Keep it truthful. A harness claiming full coverage while actually testing
// half is the same class of lie as the guards it audits.
var exempt = map[string]string{
	"TestGoatCoverageMapsEveryScenario": "walks a scenario corpus checkout named by CNAPPGOAT_SCENARIOS_DIR and skips without it, not repository source; the mapping it guards is a declared coverage table, not a code path",
	"TestNativeRiskPropagationCosts":    "reads process/cgroup telemetry through a shared native performance helper, not repository source; exact native readback has behavioral tests",
	"TestNativeRiskRefreshCosts":        "reads process/cgroup telemetry through a shared native performance helper, not repository source; exact score refresh readback is behavioral",

	"TestBoundedCorrelationCosts":                                     "reads process/cgroup telemetry for a real-database performance fixture, not repository source",
	"TestLocalStackPackageSync":                                       "reads resource IDs and GitHub snapshots generated by the isolated AWS and SBOM fixtures to verify database and graph output",
	"TestEnvelopeTempUsageIncludesUnlinkedFilesWithoutDoubleCounting": "enumerates its own temporary files and process descriptors to verify disk accounting, not repository source",
	"TestGitHubVisibilityFixtureReplay":                               "reads measured collector fixture JSON to exercise correlation and native graph loading, not repository source; behavioral performance replay",
	"TestPipelineSoak":                                                "reads collected API fixture JSON to exercise real workers, queues and databases, not repository source; behavioral integration test",
	"TestConnectorSyncThroughput":                                     "reads measured API fixture JSON to exercise real storage, not repository source; behavioral database test",

	"TestScanDisk_RealMke2fsImage":                                       "reads a committed disk image to run the scanner over, not repository source; behavioral test",
	"TestDiskScanImageEndToEnd_ReadableDiskBecomesFleetFinding":          "reads a committed disk image to run the scanner and jobs over, not repository source; behavioral test",
	"TestDiskScanImageEndToEnd_Postgres_ReadableDiskBecomesFleetFinding": "reads a committed disk image to run the scanner and jobs over, not repository source; behavioral database test",
	// Asserts go.mod text. The only mutation that would make it fail is deleting
	// the ldapserver replace, which changes module resolution for the whole build
	// (go.sum carries no hash for the upstream GPL module), so the harness would
	// see a build failure, not the guard failing — a mutation can't isolate it.

	// The field this guard's mutation used to reintroduce (forget.Sweep.Partial)
	// was deleted entirely, so the regression is now structurally impossible
	// rather than merely checked — a stronger guarantee than the mutation gave.
	"TestEvaluateForget_DropsDeliveryMismatchNotConnectorPartial": "the field the mutation reintroduced (forget.Sweep.Partial) was deleted — the regression is now impossible to construct, not just checked",

	// cmd/coverage-gen behavioural tests. They read a file because the command
	// writes one; nothing about the repository's own source is derived from it.
	"TestRunOfflineWritesTheDerivableDocument":             "reads back the document coverage-gen just wrote — a behavioural test of offline mode, not a structural invariant over the tree",
	"TestRunFallsBackToOfflineWhenClickHouseIsUnreachable": "reads back the document coverage-gen just wrote — proves the degrade path, and its failure mode is a hard error rather than a silent wrong answer",

	// Not structural guards — the discovery rule flags them because they parse
	// or read files, which is what they are testing.
	"TestGoroutineGuardedForms":                    "unit test of the guard's own accept/reject predicate — it is what makes the ratchet meaningful, and it is already exhaustive",
	"TestStatementUsesFindsEveryForm":              "unit test of TestClickHouseAppGrantsMatchTheCode's statement scan, table-driven over each form it must find and each prose it must not",
	"TestSafego_RecoversPanicAndKeepsProcessAlive": "behavioural test of safego itself, not a repo-wide invariant",
	"TestSafego_RunsFn":                            "behavioural test of safego itself",
	"TestEmbeddedMigrationsAreWellFormed":          "walks the embedded migration FS; a mutation means committing a malformed migration, which the goose provider would reject at a layer below this guard",

	// This harness's own tests. Auditing the auditor with the auditor is a
	// circle; TestHarnessDetectsANonBitingGuard is the proof instead — it runs
	// the driver against a fixture module containing one real guard and one
	// deliberately toothless one and requires the two verdicts to differ.
	"TestGuardsBite":                    "the driver itself; proven by TestHarnessDetectsANonBitingGuard",
	"TestHarnessDetectsANonBitingGuard": "the harness's self-test — it IS the proof that the driver distinguishes a biting guard from a toothless one",
	"TestEveryMutationTargetsRealText":  "read-only catalogue check; its own failure mode (a rotted Old string) is what it reports, and it runs on every commit",

	// Found by the package-wide helper walk, but not structural guards: they
	// read a testdata fixture or a snapshot, or are this harness's own checks.
	"TestCollect_NodePostureOnClusterAsset":     "reads a testdata node-posture fixture; a behavioural test of the collector",
	"TestKubeletSettings_ConfigDirDropIns":      "reads a testdata kubeadm fixture; a behavioural test of kubelet setting resolution",
	"TestKubeletSettings_FlagsOverrideConfig":   "reads a testdata kubeadm fixture; a behavioural test of kubelet setting resolution",
	"TestHits_UbuntuNotice":                     "reads a recorded OSV advisory fixture; a behavioural test of Hits",
	"TestHTTPClientConstructions":               "parses inline source strings, not the tree; the table test of the detector TestNoHTTPClientConstructedOutsideSafenet runs, which carries the mutation",
	"TestCatalogueHasNoStaleEntries":            "read-only catalogue check of this harness; its failure mode (a stale row) is what it reports",
	"TestEveryDiscoveredGuardIsMutatedOrExempt": "the inventory check itself; it is what makes this catalogue demand a decision for every guard",
	"TestServerRouting_AllWritesRequireAdmin":   "integration-tagged (needs Postgres), and the harness runs untagged; the router parse it shares is mutated through TestAdminGatedRoutes_ParsesTheRouter",

	// Structural, but the bug cannot be reintroduced by a text substitution.
	"TestOptimizeAgainstRealTableShapes":       "asserts policy against realistic TableStats fixtures; the mutation is a change of belief about table shapes, not of source text",
	"TestEveryTableEventuallyGoesFirst":        "the bug is a rotate() that does not rotate; every single-token mutation of rotate either fails to compile or is caught by TestRotate first, so this guard cannot be isolated",
	"TestLiveAssetIDsAppliesEphemeralLiveness": "asserts one query embeds the shared const; the mutation (inlining a copy of the arithmetic) is a multi-line rewrite of a const this harness would have to reproduce verbatim to restore — covered in spirit by the TestEphemeralLivenessArithmetic row",
}

// extraGuards are structural guards the mechanical discovery rule cannot see,
// because they iterate a production registry rather than reading source. The
// list is ADDITIVE ONLY: it can make the inventory check demand more, never
// less, so a wrong entry here is a false alarm rather than a silent gap.
//
// It is hand-maintained, and that is this harness's known weak spot: a new
// registry-iterating guard is invisible to the inventory check until someone
// adds it. Mechanical discovery covers a guard whose marker call (see
// structuralMarkers) is reachable from it through same-package test helpers;
// a guard that reads source only through another package's function
// (keyscan.Scan) is invisible to it too and belongs here.
var extraGuards = []string{
	"TestEveryStagedRuleHasProducerStopBoundary",
	"TestInventoryReconcilesShippedWorkloads",
	"TestQueryCostBudgetsRejectEachRegression",
	"TestRegistryConsistency",
	"TestReachAndInheritTypesAreCritical",
	// Iterates graphschema.EdgeTypes to check the BFS adjacency index against the
	// declared risk direction of every edge type, so mechanical discovery cannot
	// see it.
	"TestBuildAdjIndexHonoursRegistryDirections",
	"TestRegistryDerivationsMatchLegacy",
	// The label-promotion class guard and the guard on its input. Both iterate
	// registries (producerEdges, graphschema.EdgeTypes) rather than parsing
	// source, so mechanical discovery cannot see them.
	"TestProducerEdgeLabelsMatchRelTables",
	"TestProducerEdgesCoverEveryLoadedEdgeType",
	"TestEachPodOnlyConsumesQueuesItCanWork",
	"TestEveryKindIsConsumedBySomePod",
	"TestEveryJobRoutesToARegisteredQueue",
	"TestEveryQueueDeclaresItsConcurrency",
	"TestHeavyScanLanesAreSerial",
	"TestHygieneCeilingChecksAreRegistered",
	// Iterates hand-written row tables of real checks, not a production
	// registry, but its rows call production predicates no source scan reaches.
	"TestChecksNeverFireOnAbsentData",
	"TestNoCheckFiresOnEmptyMetadata",
	// Iterates the periodic job registry (buildPeriodicJobs).
	"TestEveryPeriodicIsASingleton",
	"TestUnresolvedComparandsHaveTableProbes",
	"TestEphemeralTypesMatchTheLivenessCondition",
	"TestEphemeralLivenessArithmetic",
	"TestOptimizableTablesAreKnownReplacingMergeTrees",
	"TestLogicVersionDrivesTheFingerprintPrefix",
	"TestLineageStagesReferenceTheRegistries",
	"TestScoringSeedsAreRegisteredNonReachTypes",
	// The load-digest gate's skip index (amended): iterates
	// bfsScoreLabels/nodeCSVCols rather than parsing source, so mechanical
	// discovery cannot see it.
	"TestRiskScoreColIdxMatchesLoader",
	// Iterates rpmDBPaths: every path is both classified for the layer walker
	// and read by InventoryPackages.
	"TestEveryRPMDBPathIsRead",
	// Read the checks package's source through keyscan.Scan, or iterate the
	// check registry, so mechanical discovery cannot see them.
	"TestEvaluabilityHooksAreAnalysable",
	"TestRequiredKeysGeneratedIsCurrent",
	"TestReducedEvidenceAgreesWithTheFullAsset",
	// Iterates connector.Healths, a production registry.
	"TestConnectorsSection_EveryHealthHasABucket",
}
