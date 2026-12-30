package reason

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/llm"
)

type fakeDoer struct {
	reply     string
	err       error
	gotUser   string
	gotSchema map[string]any

	// replies, when non-empty, queues successive doJSON replies — one popped
	// per call — for tests asserting retry behavior (Sample's ungrounded-
	// evidence retry, adjudicate_test.go). Once exhausted, doJSON falls back
	// to the plain reply/err fields above, so existing single-reply tests are
	// unaffected. calls counts every doJSON invocation.
	replies []string
	calls   int
}

func (f *fakeDoer) do(_ context.Context, _, user string) (string, error) {
	f.gotUser = user
	return f.reply, f.err
}

func (f *fakeDoer) doJSON(_ context.Context, _, user string, schema map[string]any) (string, error) {
	f.gotUser, f.gotSchema = user, schema
	f.calls++
	if len(f.replies) > 0 {
		reply := f.replies[0]
		f.replies = f.replies[1:]
		return reply, f.err
	}
	return f.reply, f.err
}

// The decide job cancels on this sentinel, so it must survive Reason's wrapping.
func TestReason_NilClientReturnsErrNotConfigured(t *testing.T) {
	_, err := New(nil, "").Reason(context.Background(), respond.ContextPack{})
	require.ErrorIs(t, err, ErrNotConfigured)
}

func TestBuildPrompt_IncludesFindingAndGraphContext(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{
			Title: "Public bucket", Severity: finding.SeverityHigh, Type: "exposure",
			ResourceID: "arn:s3", ResourceType: "s3_bucket", CheckID: "aws-s3-public",
			Score: 82, ScoreBand: "page",
		},
		Blast:    respond.BlastSummary{Count: 12, Known: true, ByType: map[string]int{"ec2_instance": 5}, CanAssume: []string{"u -> r"}},
		Peers:    []respond.PeerSummary{{Type: "ciem_privesc", CheckID: "aws-privesc-1", ScoreBand: "high"}},
		Exposure: respond.ExposureFlags{InternetFacing: true, PrivescPeer: true},
	})
	// finding fields
	require.Contains(t, p, "Public bucket")
	require.Contains(t, p, "arn:s3")
	require.Contains(t, p, "aws-s3-public")
	require.Contains(t, p, "82 (page)")
	// graph context — the whole point
	require.Contains(t, p, "internet_facing=true")
	require.Contains(t, p, "privesc_peer_finding=true")
	require.Contains(t, p, "12 reachable")
	require.Contains(t, p, "ec2_instance:5")
	require.Contains(t, p, "u -> r")
	require.Contains(t, p, "ciem_privesc")
}

func TestBuildPrompt_NothingBurger(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding:      finding.Finding{Title: "low-risk", ResourceID: "arn:x"},
		Blast:        respond.BlastSummary{Count: 0, Known: true},
		Exposure:     respond.ExposureFlags{PeersKnown: true, EdgeKnown: true},
		Impact:       respond.ImpactAssessment{DependentsKnown: true},
		FactorsKnown: true,
	})
	require.Contains(t, p, "internet_facing=false")
	require.Contains(t, p, "Blast radius: 0 reachable asset(s)")
	require.Contains(t, p, "No other findings on this resource")
	require.NotContains(t, p, "unknown")
	require.NotContains(t, p, "Provenance:", "no provenance known => no provenance line")
}

// A failed lookup must never render as a measured empty: the system prompt
// treats "empty blast radius, not internet-facing, no peers" as observe, so a
// zero rendered from a failed read would steer the model to observe on
// evidence nobody gathered.
func TestBuildPrompt_UnknownSignalsRenderAsUnknown(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{Title: "x", ResourceID: "arn:x"},
		// Blast.Known, Exposure.PeersKnown, FactorsKnown, Impact.DependentsKnown all false.
	})
	require.Contains(t, p, "Blast radius: unknown (lookup failed")
	require.NotContains(t, p, "0 reachable asset(s)")
	require.Contains(t, p, "Exposure: unknown (exposure-edge or peer-findings evidence unavailable")
	require.NotContains(t, p, "internet_facing=false")
	require.Contains(t, p, "Other findings on this resource: unknown (peer inventory incomplete)")
	require.NotContains(t, p, "No other findings on this resource")
	require.Contains(t, p, "Score breakdown: unknown (lookup failed")
	require.Contains(t, p, "dependents=unknown")
	require.NotContains(t, p, "dependents=0")

	require.Contains(t, systemPrompt, "UNKNOWN IS NOT CLEAN")
	require.Contains(t, systemPrompt, "MEASURED empty blast radius")
}

// The CVE context bullet sits in the context list, and the unknown rule is its
// own paragraph after the list rather than a list item.
func TestSystemPrompt_ContextListAndUnknownRule(t *testing.T) {
	require.Contains(t, systemPrompt,
		"\n- For CVE findings: EPSS exploitation probability, KEV status, fix version, and OSV advisory\n- For workload assets:")
	require.Contains(t, systemPrompt, "\n\nUNKNOWN IS NOT CLEAN: ")
	require.NotContains(t, systemPrompt, "- UNKNOWN IS NOT CLEAN")
	list := systemPrompt[:strings.Index(systemPrompt, "Reason over the WHOLE context")]
	require.NotContains(t, list, "UNKNOWN IS NOT CLEAN", "the rule must follow the context list")
}

// A positive exposure flag is still shown when the peer read is marked
// unknown — only an unmeasured false is withheld.
func TestBuildPrompt_ExposureTrueShownEvenIfPeersUnknown(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding:  finding.Finding{Title: "x"},
		Exposure: respond.ExposureFlags{InternetFacing: true},
	})
	require.Contains(t, p, "internet_facing=true")
}

func TestBuildPrompt_IncludesProvenance(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{Title: "open sg", ResourceID: "i-1"},
		Provenance: respond.Provenance{
			Connector: "aws", AccountID: "1234", Region: "eu-west-1",
			Owner: "payments-team", Environment: "prod", AgeBucket: "established",
		},
	})
	require.Contains(t, p, "Provenance: shipped_by=aws (acct 1234, eu-west-1)")
	// env/owner are free-form cloud tags, fenced (fence()'s markers land right
	// after the "env=" / "owner=" prefix, which is why these aren't a plain
	// Contains(t, p, "env=prod") anymore — see TestProvenanceLine below).
	require.Contains(t, p, "env=<<<UNTRUSTED>>>prod<<<END UNTRUSTED>>>")
	require.Contains(t, p, "owner=<<<UNTRUSTED>>>payments-team<<<END UNTRUSTED>>>")
	require.Contains(t, p, "age=established")
}

func TestProvenanceLine(t *testing.T) {
	require.Empty(t, provenanceLine(respond.Provenance{}), "nothing known => empty")
	// Some provenance but no owner => orphaned signal.
	got := provenanceLine(respond.Provenance{Connector: "gcp", AgeBucket: "stale"})
	require.Contains(t, got, "shipped_by=gcp")
	require.Contains(t, got, "owner=unknown")
	require.Contains(t, got, "age=stale")

	// Supply-chain source with its confidence.
	src := provenanceLine(respond.Provenance{
		Connector: "kubernetes", SourceRepo: "example/payments-api", SourceConfidence: "high",
	})
	require.Contains(t, src, "deployed_from=<<<UNTRUSTED>>>example/payments-api<<<END UNTRUSTED>>> (high confidence)")
}

// A finding routed to an environment its resource's classifier did not see
// states the routed one, where it came from and the classified one beside
// it, so the rationale never calls a prod finding's environment unknown.
func TestProvenanceLine_RoutedEnvironment(t *testing.T) {
	got := provenanceLine(respond.Provenance{Connector: "aws", Environment: "unknown", RoutedEnvironment: "prod"})
	require.Contains(t, got, "env=<<<UNTRUSTED>>>prod<<<END UNTRUSTED>>> (the finding's environment, routed from the hosts and workloads that run the resource;"+
		" the resource's own tags and name classify it as <<<UNTRUSTED>>>unknown<<<END UNTRUSTED>>>)")
	require.NotContains(t, got, "env=<<<UNTRUSTED>>>unknown")

	plain := provenanceLine(respond.Provenance{Connector: "aws", Environment: "staging"})
	require.Contains(t, plain, "env=<<<UNTRUSTED>>>staging<<<END UNTRUSTED>>>, ", "without a routed one the line is as before")
}

// Anything below high reaches the reasoner as a hint with its reason, and a
// tie between repos as unknown — never as a bare repo name.
func TestProvenanceLine_DeployedFromByConfidence(t *testing.T) {
	const repo = "deployed_from=<<<UNTRUSTED>>>org/api<<<END UNTRUSTED>>>"
	tests := []struct {
		name string
		p    respond.Provenance
		want string
	}{
		{"high", respond.Provenance{SourceRepo: "org/api", SourceConfidence: "high", SourceCandidates: 1}, repo + " (high confidence)"},
		{"medium", respond.Provenance{SourceRepo: "org/api", SourceConfidence: "medium", SourceCandidates: 1},
			repo + " (medium confidence — unverified, treat as a hint)"},
		{"low with a reason", respond.Provenance{SourceRepo: "org/api", SourceConfidence: "low", SourceReason: "name-only match", SourceCandidates: 1},
			repo + " (low confidence: name-only match — unverified, treat as a hint)"},
		{"absent", respond.Provenance{SourceRepo: "org/api", SourceCandidates: 1},
			repo + " (confidence not stated — unverified, treat as a hint)"},
		{"tie", respond.Provenance{SourceConfidence: "low", SourceReason: "name shared by 3 repos", SourceCandidates: 3},
			"deployed_from=unknown (3 repos match equally: name shared by 3 repos — do not assume any one of them deploys it)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := provenanceLine(tt.p)
			require.True(t, strings.HasSuffix(got, tt.want), "got %q", got)
		})
	}
}

func TestParsePlan(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		want    respond.ActionClass
		wantErr bool
	}{
		{"plain json", `{"action_class":"remediate","summary":"patch the package","rationale":"KEV listed and reachable from the internet"}`, respond.ClassRemediate, false},
		{"fenced json", "```json\n{\"action_class\":\"observe\",\"summary\":\"no action needed\",\"rationale\":\"no exposure and a low blast radius\"}\n```", respond.ClassObserve, false},
		{"prose around json", `Here is the plan: {"action_class":"isolate","summary":"cut it off from the network","rationale":"internet-facing with a privesc path"} done`, respond.ClassIsolate, false},
		// A trailing sentence after the JSON object that itself contains a brace
		// pair must not corrupt the parse: json.Decoder reads exactly one JSON
		// value and ignores everything after it, so trailing prose (braces and
		// all) is inert.
		{"trailing prose containing its own braces", `{"action_class":"isolate","summary":"cut it off from the network","rationale":"internet-facing with a privesc path"} Why this matters: {the identity} is compromised.`, respond.ClassIsolate, false},
		{"unknown class", `{"action_class":"nuke","summary":"remove the rule","rationale":"open to the world on port 22"}`, "", true},
		{"empty summary", `{"action_class":"observe","summary":"","rationale":"no exposure and a low blast radius"}`, "", true},
		{"empty rationale", `{"action_class":"observe","summary":"no action needed","rationale":""}`, "", true},
		{"placeholder summary", `{"action_class":"observe","summary":"x","rationale":"no exposure and a low blast radius"}`, "", true},
		{"placeholder rationale", `{"action_class":"observe","summary":"no action needed","rationale":"x"}`, "", true},
		{"schema field name echoed back", `{"action_class":"observe","summary":"summary","rationale":"rationale"}`, "", true},
		{"punctuation is not a plan", `{"action_class":"observe","summary":"........","rationale":"----------------"}`, "", true},
		{"whitespace only summary", `{"action_class":"observe","summary":"   ","rationale":"no exposure and a low blast radius"}`, "", true},
		{"short but real summary passes", `{"action_class":"observe","summary":"No action","rationale":"no exposure and a low blast radius"}`, respond.ClassObserve, false},
		{"not json", `I cannot help with that`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsePlan(tt.text)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, p.ActionClass)
		})
	}
}

func TestReason_HappyPath(t *testing.T) {
	doer := &fakeDoer{reply: `{"action_class":"modify","summary":"tighten the security group","rationale":"port 22 is open to the world"}`}
	r := &Reasoner{doer: doer}
	p, err := r.Reason(context.Background(), respond.ContextPack{Finding: finding.Finding{Title: "open sg"}})
	require.NoError(t, err)
	require.Equal(t, respond.ClassModify, p.ActionClass)
	require.Equal(t, "port 22 is open to the world", p.Rationale)
	require.Contains(t, doer.gotUser, "open sg", "the built prompt reaches the model")
}

func TestReason_DoerError(t *testing.T) {
	r := &Reasoner{doer: &fakeDoer{err: errors.New("rate limited")}}
	_, err := r.Reason(context.Background(), respond.ContextPack{})
	require.ErrorContains(t, err, "rate limited")
}

// Reason must request doJSON with planOutputSchema, not the schema-less do —
// the whole point of adding doJSON was that Reason/Sample get a server-side
// output-format guarantee that GraphTranslator/CypherTranslator (still on
// do) do not need.
func TestReason_UsesPlanOutputSchema(t *testing.T) {
	doer := &fakeDoer{reply: `{"action_class":"observe","summary":"no action needed","rationale":"no meaningful exposure"}`}
	r := &Reasoner{doer: doer}
	_, err := r.Reason(context.Background(), respond.ContextPack{})
	require.NoError(t, err)
	require.Equal(t, planOutputSchema, doer.gotSchema)
}

// Mirrors TestSample_RetriesOnceAfterUngroundedEvidenceThenSucceeds
// (adjudicate_test.go) for Reason's symmetric errEmptyPlanField retry.
func TestReason_RetriesOnceAfterEmptyPlanFieldThenSucceeds(t *testing.T) {
	doer := &fakeDoer{replies: []string{
		`{"action_class":"observe","summary":"","rationale":"no exposure and a low blast radius"}`,
		`{"action_class":"observe","summary":"no action needed","rationale":"no exposure and a low blast radius"}`,
	}}
	r := &Reasoner{doer: doer}

	p, err := r.Reason(context.Background(), respond.ContextPack{})
	require.NoError(t, err)
	require.Equal(t, respond.ClassObserve, p.ActionClass)
	require.Equal(t, "no action needed", p.Summary)
	require.Equal(t, 2, doer.calls, "one empty-field reply must cost exactly one retry, not more")
}

// Mirrors TestSample_TwoConsecutiveUngroundedRepliesFailsOnce
// (adjudicate_test.go): the retry itself must not retry again.
func TestReason_TwoConsecutiveEmptyPlanFieldRepliesFailsOnce(t *testing.T) {
	doer := &fakeDoer{replies: []string{
		`{"action_class":"observe","summary":"","rationale":"no exposure and a low blast radius"}`,
		`{"action_class":"observe","summary":"","rationale":"no exposure and a low blast radius"}`,
	}}
	r := &Reasoner{doer: doer}

	_, err := r.Reason(context.Background(), respond.ContextPack{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "empty summary")
	require.Equal(t, 2, doer.calls, "the retry itself must not retry again — one failure, counted once")
}

// Sample must request doJSON with verdictOutputSchema — same reasoning as
// TestReason_UsesPlanOutputSchema, for the adjudicator's own schema.
func TestSample_UsesVerdictOutputSchema(t *testing.T) {
	doer := &fakeDoer{reply: `{"severity":"low","evidence":[{"clause":"c","source":"s","fact":"f"}]}`}
	r := &Reasoner{doer: doer}
	_, err := r.Sample(context.Background(), adjIn())
	require.NoError(t, err)
	require.Equal(t, verdictOutputSchema, doer.gotSchema)
}

// fakeLLM records the last request and returns a canned response.
type fakeLLM struct {
	got  llm.Request
	resp *llm.Response
	err  error
}

func (f *fakeLLM) Complete(_ context.Context, req llm.Request) (*llm.Response, error) {
	f.got = req
	if f.resp == nil {
		return &llm.Response{StopReason: llm.StopEnd}, f.err
	}
	return f.resp, f.err
}

func (f *fakeLLM) Stream(ctx context.Context, req llm.Request, _ func(string)) (*llm.Response, error) {
	return f.Complete(ctx, req)
}

func (f *fakeLLM) Provider() llm.Provider { return "fake" }

// Schema-constrained callers (Reason/Sample) must request reasoning with the
// larger budget and a cacheable system prompt.
func TestLLMDoer_SchemaRequestsReasoningAndCachesSystem(t *testing.T) {
	f := &fakeLLM{resp: &llm.Response{StopReason: llm.StopEnd, Text: "{}"}}
	d := &llmDoer{client: f, model: "pinned"}
	_, err := d.doJSON(context.Background(), "sys", "usr", planOutputSchema)
	require.NoError(t, err)
	require.Equal(t, "pinned", f.got.Model)
	require.Equal(t, planOutputSchema, f.got.JSONSchema)
	require.NotNil(t, f.got.Reasoning)
	require.EqualValues(t, reasoningMaxTokens, f.got.Reasoning.MaxTokens)
	require.EqualValues(t, maxTokens, f.got.MaxTokens)
	require.True(t, f.got.System[0].Cache)
}

// The schema-less do() path (GraphTranslator/CypherTranslator) must be
// completely unaffected: no reasoning and no schema. Turning reasoning on for
// every call would be an unannounced latency/cost change to an interactive
// feature.
func TestLLMDoer_NilSchemaRequestsNoReasoning(t *testing.T) {
	f := &fakeLLM{}
	d := &llmDoer{client: f}
	_, err := d.do(context.Background(), "sys", "usr")
	require.NoError(t, err)
	require.Nil(t, f.got.Reasoning)
	require.Nil(t, f.got.JSONSchema)
	require.Empty(t, f.got.Model, "empty model defers to the provider default")
}

func TestLLMDoer_NilClientIsNotConfiguredError(t *testing.T) {
	_, err := (&llmDoer{}).do(context.Background(), "s", "u")
	require.ErrorIs(t, err, ErrNotConfigured)
}

// A truncated response must surface as a plain, distinguishable error rather
// than falling through to a confusing "invalid JSON" parse failure.
func TestExtractReplyText_MaxTokensTruncationIsDistinguishable(t *testing.T) {
	_, err := extractReplyText(&llm.Response{StopReason: llm.StopMaxTokens, MaxTokens: reasoningMaxTokens})
	require.ErrorContains(t, err, "truncated")
	require.ErrorContains(t, err, "max_tokens")
	require.ErrorContains(t, err, "8192", "names whichever budget this request actually used, not a hardcoded one")
}

func TestExtractReplyText_RefusalIsDistinguishable(t *testing.T) {
	_, err := extractReplyText(&llm.Response{
		StopReason: llm.StopRefusal,
		Refusal:    llm.Refusal{Category: "cyber", Explanation: "policy"},
	})
	require.ErrorContains(t, err, "refused")
	require.ErrorContains(t, err, "cyber")
}

func TestValidClass(t *testing.T) {
	require.True(t, validClass(respond.ClassDestroy))
	require.False(t, validClass(respond.ActionClass("bogus")))
}

func TestBuildPrompt_ScoreFactors(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{Title: "vuln", Score: 78, ScoreBand: "page"},
		Factors: []enrich.Factor{
			{Source: "base_severity", Points: 30, Detail: "high"},
			{Source: "blast_radius", Points: 16},
			{Source: "kev", Points: 30, Floor: 81},
		},
	})
	require.Contains(t, p, "Score breakdown")
	require.Contains(t, p, "base_severity: +30")
	require.Contains(t, p, "kev: +30")
	require.Contains(t, p, "(floor 81)")
	// Detail carries remote-controlled values from takeover-probe sources, so
	// it's fenced — "— high" is no longer contiguous, the fence markers sit
	// between the dash and the value.
	require.Contains(t, p, "— <<<UNTRUSTED>>>high<<<END UNTRUSTED>>>")
}

func TestBuildPrompt_CVEContext(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{
			Title: "log4shell", CheckID: "CVE-2021-44228",
			KnownExploited: true, Remediation: "log4j 2.17.1",
		},
		CVE: &respond.CVEContext{
			CVEID: "CVE-2021-44228", EPSS: 0.714, EPSSBand: "critical",
			KEV: true, FixedVersion: "log4j 2.17.1",
			Advisory: "Remote code execution via JNDI lookup in log messages.",
		},
	})
	require.Contains(t, p, "CVE context (<<<UNTRUSTED>>>CVE-2021-44228<<<END UNTRUSTED>>>)")
	require.Contains(t, p, "71.4%")
	require.Contains(t, p, "critical")
	require.Contains(t, p, "KEV: yes")
	require.Contains(t, p, "Fix available: <<<UNTRUSTED>>>log4j 2.17.1<<<END UNTRUSTED>>>")
	require.Contains(t, p, "Remote code execution")
}

func TestBuildPrompt_CVEContext_NonCVE_Absent(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{Title: "cspm finding", CheckID: "aws-s3-public"},
	})
	require.NotContains(t, p, "CVE context")
	require.NotContains(t, p, "EPSS")
}

func TestBuildPrompt_IdentityChain(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{Title: "workload vuln", ResourceID: "pod/x"},
		Identity: &respond.IdentityLinks{
			ExecutesAsID:     "arn:aws:iam::123:role/prod-app-role",
			AttachedRoleIDs:  []string{"arn:aws:iam::123:role/read-only"},
			FederatedRepoIDs: []string{"github.com/org/deploy-actions"},
		},
	})
	require.Contains(t, p, "Identity chain")
	require.Contains(t, p, "arn:aws:iam::123:role/prod-app-role")
	require.Contains(t, p, "arn:aws:iam::123:role/read-only")
	require.Contains(t, p, "github.com/org/deploy-actions")
	require.Contains(t, p, "OIDC access")
}

func TestBuildPrompt_SupplyChainPath(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{Title: "lodash vuln", Source: "supply_chain"},
		SupplyChain: &respond.SupplyChainPath{
			RepoIDs: []string{"github.com/org/payments-service"}, RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete,
			Workloads: []respond.WorkloadSummary{
				{ID: "prod/payments-api", Type: "k8s_deployment"},
			},
		},
	})
	require.Contains(t, p, "Repository deployment lineage")
	require.Contains(t, p, "github.com/org/payments-service")
	require.Contains(t, p, "1 distinct workload")
	require.Contains(t, p, "k8s_deployment:1")
}

func TestBuildPrompt_PeersSortedWithScoreAndTitle(t *testing.T) {
	p := buildPrompt(respond.ContextPack{
		Finding: finding.Finding{Title: "s3 open"},
		Peers: []respond.PeerSummary{
			{Type: "ciem_privesc", CheckID: "privesc-1", ScoreBand: "page", Score: 88, Title: "Admin role assumable"},
		},
	})
	// Peer titles are untrusted scan data, so they're fenced, not quoted.
	require.Contains(t, p, "<<<UNTRUSTED>>>Admin role assumable<<<END UNTRUSTED>>>")
	require.Contains(t, p, "score=88/page")
}

// canaryIsFenced reports whether EVERY occurrence of canary in output sits
// inside a <<<UNTRUSTED>>> ... <<<END UNTRUSTED>>> pair: the nearest open
// marker before it and a close marker after it, with no close marker in
// between (which would mean that occurrence is past a fence that already
// closed). A field written twice, once fenced and once plain, fails.
func canaryIsFenced(output, canary string) bool {
	found := false
	for start := 0; ; {
		rel := strings.Index(output[start:], canary)
		if rel < 0 {
			return found
		}
		idx := start + rel
		openIdx := strings.LastIndex(output[:idx], fenceOpen)
		closeIdx := strings.Index(output[idx:], fenceClose)
		if openIdx < 0 || closeIdx < 0 || strings.Contains(output[openIdx:idx], fenceClose) {
			return false
		}
		found = true
		start = idx + len(canary)
	}
}

func TestCanaryIsFenced_EveryOccurrence(t *testing.T) {
	require.True(t, canaryIsFenced(fence("c")+" "+fence("c"), "c"))
	require.False(t, canaryIsFenced(fence("c")+" c", "c"), "a second plain occurrence must fail")
	require.False(t, canaryIsFenced("nothing here", "c"))
}

// TestBuildPrompt_EveryStringFieldIsFenced is the guard buildPrompt's own doc
// comment promises: every attacker-influenceable field group gets a unique
// canary seeded through it, and every canary must land inside a fence pair.
// The canaries are a hand-written list: a new field is covered only once it
// gets its own canary here.
func TestBuildPrompt_EveryStringFieldIsFenced(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{
			Title:        "canary-title",
			Description:  "canary-description",
			ResourceID:   "canary-resource-id",
			ResourceType: "canary-resource-type",
			CheckID:      "canary-check-id",
			Score:        50, ScoreBand: "monitor",
			MustFixClass: "elevated", MustFixReason: "canary-must-fix-reason",
		},
		Provenance: respond.Provenance{
			Owner: "canary-owner", Environment: "canary-env", SourceRepo: "canary-source-repo",
		},
		Blast: respond.BlastSummary{
			Count:     1,
			CanAssume: []string{"canary-can-assume"},
			TopReachable: []respond.AssetRef{
				{ID: "x", Name: "canary-asset-name", Type: "ec2_instance", Score: 10},
			},
		},
		// The fix-location hint repeats the source repo (fixLocationOf), so the
		// source-repo canary appears twice and both must be fenced.
		Impact: respond.ImpactAssessment{
			FixLocation: respond.FixLocation{
				Kind: respond.FixSourceRepo, Repo: "canary-source-repo",
				Hint: "Change the configuration in canary-source-repo and redeploy",
			},
		},
		Factors: []enrich.Factor{
			{Source: "dns_takeover", Points: 10, Detail: "canary-factor-detail"},
		},
		CVE: &respond.CVEContext{
			CVEID: "canary-cve-id", FixedVersion: "canary-fixed-version", Advisory: "canary-advisory",
		},
		Identity: &respond.IdentityLinks{
			ExecutesAsID:     "canary-executes-as",
			AttachedRoleIDs:  []string{"canary-attached-role"},
			FederatedRepoIDs: []string{"canary-federated-repo"},
		},
		SupplyChain: &respond.SupplyChainPath{
			RepoIDs: []string{"canary-supplychain-repo"},
		},
		Peers: []respond.PeerSummary{
			{Type: "cspm", CheckID: "canary-peer-check-id", Title: "canary-peer-title"},
		},
	}
	p := buildPrompt(pack)

	canaries := []string{
		"canary-title", "canary-description", "canary-resource-id",
		"canary-owner", "canary-env", "canary-can-assume", "canary-asset-name",
		"canary-factor-detail", "canary-advisory", "canary-executes-as",
		"canary-attached-role", "canary-federated-repo",
		"canary-supplychain-repo", "canary-peer-title",
		"canary-resource-type", "canary-check-id", "canary-source-repo",
		"canary-cve-id", "canary-fixed-version", "canary-peer-check-id",
		"canary-must-fix-reason",
	}
	for _, c := range canaries {
		require.Contains(t, p, c, "canary must appear in the prompt at all")
		require.True(t, canaryIsFenced(p, c), "canary %q must sit inside a fence pair", c)
	}
}

func TestBuildPromptRepositoryLookupStates(t *testing.T) {
	pack := respond.ContextPack{Finding: finding.Finding{Source: "supply_chain", ResourceType: "package"}}
	require.Contains(t, buildPrompt(pack), "Repository deployment lineage is unavailable")
	pack.SupplyChain = &respond.SupplyChainPath{RepoIDs: []string{"org/app"}, RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageUnavailable}
	prompt := buildPrompt(pack)
	require.Contains(t, prompt, "Workload deployment evidence is unavailable")
	require.NotContains(t, prompt, "unused")
	pack.SupplyChain.WorkloadRead = respond.LineageComplete
	require.Contains(t, buildPrompt(pack), "No workload deployment link was found for the repositories checked")
	pack.SupplyChain.Workloads = []respond.WorkloadSummary{{ID: "prod", Type: "k8s_deployment"}}
	pack.SupplyChain.WorkloadRead = respond.LineageTruncated
	prompt = buildPrompt(pack)
	require.Contains(t, prompt, "1 distinct workload")
	require.Contains(t, prompt, "Runtime package presence needs separate evidence")
	require.Contains(t, prompt, "workload lookup was truncated")
	require.NotContains(t, prompt, "package is deployed")
}

// internet_facing=false is a measured claim and the system prompt lets the
// model observe on it, so it may render only when both the exposure edges and
// the peer findings were read. A possible-tier edge is "possible", never false.
func TestBuildPrompt_ExposureRendering(t *testing.T) {
	tests := []struct {
		name  string
		flags respond.ExposureFlags
		want  string
		not   string
	}{
		{"confirmed edge", respond.ExposureFlags{InternetFacing: true, PeersKnown: true, EdgeKnown: true, EdgeTier: "confirmed"}, "internet_facing=true", "internet_facing=false"},
		{"possible edge", respond.ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: "possible"}, "internet_facing=possible", "internet_facing=false"},
		{"measured none", respond.ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: "none"}, "internet_facing=false", "internet_facing=unknown"},
		{"edge read failed", respond.ExposureFlags{PeersKnown: true}, "Exposure: unknown (exposure-edge or peer-findings", "internet_facing=false"},
		{"peers unread", respond.ExposureFlags{EdgeKnown: true}, "Exposure: unknown (exposure-edge or peer-findings", "internet_facing=false"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := buildPrompt(respond.ContextPack{Finding: finding.Finding{Title: "x", ResourceID: "arn:x"}, Exposure: tt.flags})
			require.Contains(t, p, tt.want)
			require.NotContains(t, p, tt.not)
		})
	}
}

func TestSystemPrompt_ExposureSourceIsTruthful(t *testing.T) {
	require.NotContains(t, systemPrompt, "derived from graph topology")
	require.Contains(t, systemPrompt, "exposed_to_internet graph edges")
	require.Contains(t, systemPrompt, `"unknown" means the evidence was not read`)
}

// A placeholder summary ("x") satisfies the output schema but carries no plan.
// It takes the same single retry an empty one does.
func TestReason_PlaceholderSummaryRetriesOnceThenSucceeds(t *testing.T) {
	doer := &fakeDoer{replies: []string{
		`{"action_class":"observe","summary":"x","rationale":"no exposure and a low blast radius"}`,
		`{"action_class":"observe","summary":"no action needed","rationale":"no exposure and a low blast radius"}`,
	}}
	r := &Reasoner{doer: doer}

	p, err := r.Reason(context.Background(), respond.ContextPack{})
	require.NoError(t, err)
	require.Equal(t, "no action needed", p.Summary)
	require.Equal(t, 2, doer.calls, "one placeholder reply must cost exactly one retry")
}

// Two placeholder replies fail the decision: no plan is recorded, so the
// finding stays undecided instead of carrying an action class with no reasoning.
func TestReason_TwoPlaceholderRepliesFailTheDecision(t *testing.T) {
	doer := &fakeDoer{replies: []string{
		`{"action_class":"observe","summary":"x","rationale":"x"}`,
		`{"action_class":"observe","summary":"x","rationale":"x"}`,
	}}
	r := &Reasoner{doer: doer}

	plan, err := r.Reason(context.Background(), respond.ContextPack{})
	require.ErrorIs(t, err, errEmptyPlanField)
	require.ErrorIs(t, err, ErrUnusablePlan)
	require.ErrorContains(t, err, "placeholder summary")
	require.Equal(t, respond.Plan{}, plan)
	require.Equal(t, 2, doer.calls, "the retry itself must not retry again")
}

// A leaked chat-template control token ends the model's turn. The text before
// it is kept when it is still a plan, and the token never reaches the record.
func TestParsePlan_ControlTokens(t *testing.T) {
	tests := []struct {
		name, text, summary, rationale string
		wantErr                        bool
	}{
		{"token after the summary and its JSON closer",
			`{"action_class":"observe","summary":"restrict the bucket policy\"}<|end|>","rationale":"public read on a bucket with no data"}`,
			"restrict the bucket policy", "public read on a bucket with no data", false},
		{"eot_id in the rationale",
			`{"action_class":"observe","summary":"no action needed","rationale":"no exposure and a low blast radius<|eot_id|>"}`,
			"no action needed", "no exposure and a low blast radius", false},
		{"im_end with trailing junk",
			`{"action_class":"observe","summary":"no action needed <|im_end|> <|im_start|>assistant","rationale":"no exposure and a low blast radius"}`,
			"no action needed", "no exposure and a low blast radius", false},
		{"full-width bar form",
			`{"action_class":"observe","summary":"no action needed<｜end▁of▁sentence｜>","rationale":"no exposure and a low blast radius"}`,
			"no action needed", "no exposure and a low blast radius", false},
		{"HTML line break and JSON closer copied into the fields",
			`{"action_class":"observe","summary":"upgrade it on the 3 workloads.”}<br>","rationale":"no exposure and a low blast radius<br>"}`,
			"upgrade it on the 3 workloads.", "no exposure and a low blast radius", false},
		{"nothing substantive before the token",
			`{"action_class":"observe","summary":"x<|end|>","rationale":"no exposure and a low blast radius"}`,
			"", "", true},
		{"the token is the whole field",
			`{"action_class":"observe","summary":"no action needed","rationale":"<|endoftext|>"}`,
			"", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsePlan(tt.text)
			if tt.wantErr {
				require.ErrorIs(t, err, errEmptyPlanField, "a rejected control-token plan takes the empty-field retry")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.summary, p.Summary)
			require.Equal(t, tt.rationale, p.Rationale)
		})
	}
}

// Only a model that declined twice is an unusable plan: a transport failure or
// malformed JSON stays a plain, retryable error.
func TestReason_OnlyTwiceRejectedPlanIsUnusable(t *testing.T) {
	transport := &Reasoner{doer: &fakeDoer{err: errors.New("rate limited")}}
	_, err := transport.Reason(context.Background(), respond.ContextPack{})
	require.NotErrorIs(t, err, ErrUnusablePlan)

	malformed := &Reasoner{doer: &fakeDoer{reply: `not json`}}
	_, err = malformed.Reason(context.Background(), respond.ContextPack{})
	require.NotErrorIs(t, err, ErrUnusablePlan)

	oneBad := &Reasoner{doer: &fakeDoer{replies: []string{
		`{"action_class":"observe","summary":"x","rationale":"x"}`,
		`not json`,
	}}}
	_, err = oneBad.Reason(context.Background(), respond.ContextPack{})
	require.NotErrorIs(t, err, ErrUnusablePlan)
}

func TestBuildPromptSupplyChainImageHasNoPackageLineage(t *testing.T) {
	pack := respond.ContextPack{Finding: finding.Finding{Source: "supply_chain", ResourceType: "container_image"}}
	require.NotContains(t, buildPrompt(pack), "Repository deployment lineage")
}
