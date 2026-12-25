package correlate

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// StagedViewLimits are explicit resource ceilings. Input/output
// bytes are serialized bytes, not a claim that decoded Go heap equals that size.
type StagedViewLimits struct {
	AggregationSpillBytes int64
	Rows                  int // Optional test ceiling; zero means byte budgets govern.
	IndexBytes            int64
	DiskBytes             int64
	ContextBytes          int64
	PageBytes             int64
	PageRows              int
	OutputRows            int // Optional test ceiling; zero means byte budgets govern.
	OutputBytes           int64
}

func DefaultStagedViewLimits() StagedViewLimits {
	return StagedViewLimits{AggregationSpillBytes: 128 << 20, IndexBytes: 512 << 20, DiskBytes: 1 << 30, ContextBytes: 16 << 20,
		// Match the edge writer's 2,000-row maximum to avoid a tiny second
		// insert for every 2,048-row page.
		PageBytes: 2 << 20, PageRows: 2000, OutputBytes: 768 << 20}
}

// StagedViewStats includes all source and replay work, including failed runs.
type StagedViewStats struct {
	PublicationStarted      bool  `json:"publication_started"`
	PublishedEdgeRows       int   `json:"published_edge_rows"`
	PublishedAnnotationRows int   `json:"published_annotation_rows"`
	PublicationComplete     bool  `json:"publication_complete"`
	SourceComplete          bool  `json:"source_complete"`
	IndexChargeBytes        int64 `json:"index_charge_bytes"`
	SourceQueries           int   `json:"source_queries"`
	SourceRows              int   `json:"source_rows"`
	SourceChargeBytes       int64 `json:"source_charge_bytes"`
	SpoolBytes              int64 `json:"spool_bytes"`
	ReplayPasses            int   `json:"replay_passes"`
	ReplayRows              int64 `json:"replay_rows"`
	ReplayBytes             int64 `json:"replay_bytes"`
	// ReplayPolicyBytes is the part of ReplayBytes that is principals'
	// identity policies, read only by the rules that evaluate them.
	ReplayPolicyBytes int64 `json:"replay_policy_bytes"`
	ReplayChargeBytes int64 `json:"replay_charge_bytes"`
	SpoolReadCalls    int64 `json:"spool_read_calls"`
	SpoolReadBytes    int64 `json:"spool_read_bytes"`
	OutputRows        int   `json:"output_rows"`
	OutputBytes       int64 `json:"output_bytes"`
}

type StagedViewObserver interface {
	ObserveStagedView(StagedViewStats)
}

type stagedBudgetObserver interface {
	ObserveCorrelateBuffer(buffer string, used, limit int64)
}

type stagedView interface {
	CheckContext([]string, *string, int, int64, bool) error
	Count(types []string) int
	Accounts(types []string) []string
	Read(context.Context, []string, *string, int, int64, func([]asset.Asset) error) error
	ReadProjected(context.Context, []string, *string, int, int64, bool, func([]asset.Asset) error) error
	StageEdges([]asset.Edge) error
	StageAnnotations([]asset.Annotation) error
	Publish(context.Context, func([]asset.Edge) error, func([]asset.Annotation) error) (int, error)
	Stats() StagedViewStats
	Close() error
}

type stagedViewLoader interface {
	StageView(context.Context, []string, StagedViewLimits) (stagedView, error)
	// StageRows adds live rows of the given types to a snapshot StageView
	// returned: every row when ids is nil, otherwise only those IDs.
	StageRows(ctx context.Context, snapshot stagedView, types, ids []string) error
	// StageReferencing adds the live rows of the given types that name one of
	// ref.ids the way ref.kind reads them. It may add a row that does not.
	StageReferencing(ctx context.Context, snapshot stagedView, types []string, ref stagedReference) error
}

// WithStagedViews uses a complete disk-backed source and bounded rule replay.
func (s *Service) WithStagedViews(limits StagedViewLimits) *Service {
	s.staged = &limits
	return s
}

func (s *Service) correlateStaged(ctx context.Context, rules []Rule, version time.Time, changed []asset.Asset) (int, error) {
	loader, ok := s.repo.(stagedViewLoader)
	if !ok {
		return 0, fmt.Errorf("staged correlate: repository has no snapshot support")
	}
	types := correlationTypes
	var scope partialScope
	if changed != nil {
		scope = partialScopeFor(rules, typesOf(changed))
		types = scope.full
	}
	var withdrawn *withdrawals
	if changed == nil {
		withdrawn = beginWithdrawals()
	}
	snapshot, err := loader.StageView(ctx, types, *s.staged)
	if err == nil && changed != nil {
		err = stagePartialRows(ctx, loader, snapshot, scope, changed, *s.staged)
	}
	if snapshot == nil {
		return 0, fmt.Errorf("staged correlate: %w", err)
	}
	defer func() {
		stats := snapshot.Stats()
		log.FromContext(ctx).Info().Interface("cost", stats).Msg("correlate staged snapshot finished")
		if s.viewObserver != nil {
			s.viewObserver.ObserveCorrelateView(stats.SourceRows, s.staged.Rows)
		}
		if observer, ok := s.viewObserver.(stagedBudgetObserver); ok {
			observer.ObserveCorrelateBuffer("index", stats.IndexChargeBytes, s.staged.IndexBytes)
			observer.ObserveCorrelateBuffer("spool", stats.SpoolBytes+stats.OutputBytes, s.staged.DiskBytes)
			observer.ObserveCorrelateBuffer("output", stats.OutputBytes, s.staged.OutputBytes)
		}
		if observer, ok := s.viewObserver.(StagedViewObserver); ok {
			observer.ObserveStagedView(stats)
		}
		if closeErr := snapshot.Close(); closeErr != nil {
			log.FromContext(ctx).Error().Err(closeErr).Msg("close correlate snapshot")
		}
	}()
	if err != nil {
		return 0, fmt.Errorf("staged correlate: %w", err)
	}
	// Re-read changed IDs from this complete snapshot. The seed read chooses
	// affected rules; its earlier observation must not overwrite this snapshot.
	changedSet := make(map[string]bool, len(changed))
	changedTypes := typesOf(changed)
	changedAccounts := make(map[string]bool)
	for _, a := range changed {
		changedSet[a.ID] = true
		if a.Type == "aws_scp_set" && a.AccountID != "" {
			changedAccounts[a.AccountID] = true
		}
	}
	runner := stagedRunner{
		graph: func(input []asset.Asset) Graph {
			for _, a := range input {
				if changedSet[a.ID] && a.Type == "aws_scp_set" && a.AccountID != "" {
					changedAccounts[a.AccountID] = true
				}
			}
			graph := NewGraph(input)
			if changed != nil {
				graph.changedIDs, graph.changedTypes, graph.changedSCPAccounts = changedSet, changedTypes, changedAccounts
			}
			return graph
		},
		emit: func(rule Rule, graph Graph) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			withdrawn.observe(ctx, s.assets, rule, graph)
			streamer, ok := rule.(edgeStreamer)
			if !ok {
				return fmt.Errorf("rule has no bounded edge stream")
			}
			for edge := range streamer.Edges(graph) {
				if err := ctx.Err(); err != nil {
					return err
				}
				withdrawn.emitted(edge)
				if err := snapshot.StageEdges([]asset.Edge{edge}); err != nil {
					return err
				}
			}
			if changed == nil {
				if _, ok := rule.(AssetAnnotator); ok {
					annotator, ok := rule.(annotationStreamer)
					if !ok {
						return fmt.Errorf("rule has no bounded annotation stream")
					}
					for annotation := range annotator.Annotations(graph) {
						if err := ctx.Err(); err != nil {
							return err
						}
						if err := snapshot.StageAnnotations([]asset.Annotation{annotation}); err != nil {
							return err
						}
					}
				}
				if reporter, ok := rule.(DemotionReporter); ok {
					logDemotions(log.FromContext(ctx), rule.Name(), reporter.Demotions(graph))
				}
			}
			return nil
		},
	}
	var narrow stagedNarrowing
	if changed != nil {
		narrow.firewallAccounts = make(map[string]bool)
		for _, account := range changedFirewallAccounts(changed) {
			narrow.firewallAccounts[account] = true
		}
		if scope.dnsByValue {
			narrow.dnsTargets = changedSet
		}
	}
	// Pending live verification is a result of the entire successful pass. Keep
	// stateful rules private until output publication succeeds, including when a
	// later rule or annotation hits its budget. Correlation jobs remain serialized.
	pending := make(map[*CIAccess]*CIAccess)
	for _, rule := range rules {
		if original, ok := rule.(*CIAccess); ok {
			staged := &CIAccess{}
			pending[original] = staged
			rule = staged
		}
		if err := s.runStagedRule(ctx, snapshot, rule, narrow, runner); err != nil {
			return 0, fmt.Errorf("staged rule %s: %w", rule.Name(), err)
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	count, err := snapshot.Publish(ctx, func(edges []asset.Edge) error {
		if changed != nil {
			var err error
			if edges, err = s.withStoredProvenance(ctx, edges); err != nil {
				return err
			}
		}
		return s.assets.IngestEdges(ctx, edges)
	},
		func(annotations []asset.Annotation) error {
			return s.assets.WriteAnnotations(ctx, version, annotations)
		})
	if err != nil {
		return 0, err
	}
	if err := withdrawn.retract(ctx, s.assets); err != nil {
		if s.requireWithdrawals {
			return 0, err
		}
	} else if changed == nil {
		s.recordFullSweep(ctx, version)
	}
	for original, staged := range pending {
		original.mu.Lock()
		original.pending = staged.pending
		original.mu.Unlock()
	}
	return count, nil
}

// stagedRuleInput splits the types a rule reads. A rule with context sees
// every context row together with one page of the remaining types at a time,
// so a page row's edges may depend on that row and the context only. A nil
// context means the rule needs all of its types at once.
func stagedRuleInput(rule Rule) (types, contextTypes []string, anchor string) {
	types = rule.InterestedIn()
	switch rule.(type) {
	case ExecutesAs:
		// This index is metadata-driven for every type in the captured view.
		// InterestedIn controls partial activation, not the full-sweep index.
		types = correlationTypes
		// The ServiceAccount and its cluster are context too: the trust check
		// behind an annotation-derived edge reads them with the role, and a
		// verdict must not depend on which rows share a page.
		contextTypes = []string{"iam_role", "gcp_service_account", "azure_service_principal", "azure_managed_identity",
			"k8s_service_account", "eks_cluster", "k8s_cluster"}
	case EC2InstanceProfile:
		contextTypes = []string{"iam_role"}
	case InternetReachability:
		contextTypes = []string{"security_group", "gcp_firewall", "gcp_effective_firewalls", "azure_public_ip"}
	case SharedSecurityGroup:
		types = correlationTypes
		contextTypes = []string{"security_group"}
	case DataClassification:
		contextTypes = []string{}
	case IAMEffectivePermissions:
		contextTypes = []string{"aws_scp_set"}
	case SecretAccess:
		// A principal's edges depend on it, the secrets and its account's
		// SCPs alone, so its identity policies never enter a context.
		contextTypes = []string{"secretsmanager_secret", "ssm_parameter", "aws_scp_set"}
	case K8sServiceTargets:
		contextTypes = []string{"k8s_service"}
	case K8sPodServiceAccount:
		contextTypes = []string{"k8s_service_account"}
	case DeploysTo:
		contextTypes = []string{"github_repo"}
	case ImageOwnership:
		// Confidence counts the repos declaring an image, never the live
		// images, so each image is graded against the declarations alone.
		contextTypes = []string{"declared_image_build", "declared_image_commit", "declared_image_source", "github_repo"}
	case TFOwnership:
		anchor = "declared_tf_resource"
		contextTypes = []string{anchor}
	case DNSPointsTo:
		anchor = "dns_record"
	case GCPFirewallApplies, GCPFirewallReachability:
		anchor = "gcp_firewall"
	}
	return types, contextTypes, anchor
}

// stagedRefKind is how a rule finds the context rows one page row depends on.
type stagedRefKind int

const (
	// refFull: the rule matches by something other than the context row's ID,
	// so every row of the page types may read a changed context row.
	refFull stagedRefKind = iota
	// refValue: a metadata key of the page row holds one context ID, compared whole.
	refValue
	// refList: a metadata key holds context IDs the way splitValues reads them.
	refList
	// refPodServiceAccount: the context ID is the one serviceAccountIDFor
	// derives from a pod.
	refPodServiceAccount
	// refDeclaredTarget: the context row names the page row's ID instead, in
	// target_arn or else target_id.
	refDeclaredTarget
	// refAccount: the page row reads the context rows of its own non-empty
	// account, so the IDs to look for are accounts.
	refAccount
	// refDNSValue: the IDs to look for are dnsTargetKeys of the row.
	refDNSValue
)

// stagedContextRef says which page rows read one context type of a rule.
type stagedContextRef struct {
	pages []string // nil is every page type of the rule
	kind  stagedRefKind
	keys  []string
}

// stagedReference is one reference with the context IDs to look for.
type stagedReference struct {
	kind stagedRefKind
	keys []string
	ids  []string
}

// stagedContextRefs states, per context type of a rule, every way a page row
// reads a row of that type. A page type no entry lists does not read the
// context type at all. A context type that is absent has no exact statement
// and counts as refFull for every page type.
func stagedContextRefs(rule Rule) map[string][]stagedContextRef {
	switch rule.(type) {
	case EC2InstanceProfile:
		return map[string][]stagedContextRef{"iam_role": {{kind: refValue, keys: []string{"iam_role_arn"}}}}
	case ExecutesAs:
		byExecRole := []stagedContextRef{{kind: refValue, keys: []string{"exec_role"}}}
		return map[string][]stagedContextRef{"iam_role": byExecRole, "gcp_service_account": byExecRole,
			"azure_service_principal": byExecRole, "azure_managed_identity": byExecRole}
	case SharedSecurityGroup:
		return map[string][]stagedContextRef{"security_group": {{kind: refList, keys: []string{"security_groups", "nsg_ids"}}}}
	case InternetReachability:
		return map[string][]stagedContextRef{
			// An Azure VM names its NSGs inside the nic_nsgs JSON and matches
			// them case-insensitively, which no exact condition here mirrors.
			// A load balancer's listeners are graded against its groups (lb_exposure.go).
			"security_group": {{pages: []string{"ec2_instance", "ecs_service", "load_balancer"}, kind: refList, keys: []string{"security_groups"}}, {pages: []string{"azure_vm"}}},
			// A firewall governs instances of its own project only.
			"gcp_effective_firewalls": {{pages: []string{"gce_instance"}, kind: refAccount}},
			"gcp_firewall":            {{pages: []string{"gce_instance"}, kind: refAccount}},
			// A public IP is its own entry point; no page row reads it.
			"azure_public_ip": {},
		}
	case K8sPodServiceAccount:
		return map[string][]stagedContextRef{"k8s_service_account": {{pages: []string{"k8s_pod"}, kind: refPodServiceAccount}}}
	case TFOwnership:
		return map[string][]stagedContextRef{"declared_tf_resource": {{kind: refDeclaredTarget}}}
	}
	return nil
}

// stagedNarrowing limits the rules that group their input to the groups a
// partial snapshot holds completely. The zero value is a full sweep.
type stagedNarrowing struct {
	// firewallAccounts are the projects the firewall rules run for; nil is
	// every project.
	firewallAccounts map[string]bool
	// dnsTargets are the changed IDs whose values DNS resolution runs for; nil
	// is every value.
	dnsTargets map[string]bool
}

// stagedRunner builds a rule's Graph from replayed rows and stages what the
// rule yields from it.
type stagedRunner struct {
	graph func([]asset.Asset) Graph
	emit  func(Rule, Graph) error
}

func (r stagedRunner) run(rule Rule, input []asset.Asset) error {
	return r.emit(rule, r.graph(input))
}

func (s *Service) runStagedRule(ctx context.Context, snapshot stagedView, rule Rule, narrow stagedNarrowing, runner stagedRunner) error {
	run := runner.run
	types, contextTypes, anchor := stagedRuleInput(rule)
	// Absence is usable only after StageView has successfully consumed the whole
	// source. Still call the rule once: stateful empty-sweep resets are required.
	if anchor != "" && snapshot.Count([]string{anchor}) == 0 {
		return run(rule, nil)
	}
	switch rule.(type) {
	case DNSPointsTo:
		return s.runStagedDNS(ctx, snapshot, narrow.dnsTargets)
	case IAMCanAssume:
		return s.runStagedCanAssume(ctx, snapshot, runner)
	case SecurityGroupAllows:
		return s.runStagedSGAllows(ctx, snapshot, rule, runner)
	case LoadBalancerRouting:
		return s.runStagedLBRouting(ctx, snapshot, rule, runner)
	case GCPFirewallApplies, GCPFirewallReachability:
		for _, account := range snapshot.Accounts([]string{"gcp_firewall"}) {
			if narrow.firewallAccounts != nil && !narrow.firewallAccounts[account] {
				continue
			}
			input, err := s.readStagedContext(ctx, snapshot, rule, types, &account)
			if err != nil {
				return err
			}
			if err := run(rule, input); err != nil {
				return err
			}
		}
		return nil
	}
	if contextTypes == nil {
		input, err := s.readStagedContext(ctx, snapshot, rule, types, nil)
		if err != nil {
			return err
		}
		return run(rule, input)
	}
	contextRows, err := s.readStagedContext(ctx, snapshot, rule, contextTypes, nil)
	if err != nil {
		return err
	}
	var pageTypes []string
	for _, kind := range types {
		if !slices.Contains(contextTypes, kind) {
			pageTypes = append(pageTypes, kind)
		}
	}
	called := false
	// A page row of a rule that never reads identity policies is read
	// without them, as its context is: decoding them changes no edge, and
	// charging them sized pages for documents nothing reads.
	project := !evaluatesIdentityPolicies(rule)
	err = snapshot.ReadProjected(ctx, pageTypes, nil, s.staged.PageRows, s.staged.PageBytes, project, func(page []asset.Asset) error {
		called = true
		input := make([]asset.Asset, 0, len(contextRows)+len(page))
		input = append(input, contextRows...)
		input = append(input, page...)
		return run(rule, input)
	})
	if err != nil {
		return err
	}
	if !called {
		return run(rule, contextRows)
	}
	return nil
}

// readStagedContext reads the complete context of rule. Unless the rule
// evaluates identity policies, the context holds none (staged_context.go); a
// rule that does is refused by the budget rather than handed principals
// without their policies.
func (s *Service) readStagedContext(ctx context.Context, snapshot stagedView, rule Rule, types []string, account *string) ([]asset.Asset, error) {
	project := !evaluatesIdentityPolicies(rule)
	// Complete-context memory is constrained by bytes. The old whole-estate
	// count breaker does not apply to this already bounded immutable snapshot.
	maxRows := snapshot.Count(types) + 1
	if err := snapshot.CheckContext(types, account, maxRows, s.staged.ContextBytes, project); err != nil {
		return nil, err
	}
	var input []asset.Asset
	err := snapshot.ReadProjected(ctx, types, account, maxRows, s.staged.ContextBytes, project, func(page []asset.Asset) error {
		// A context is indivisible. More than one page is a budget failure, never
		// a truncated context presented to a rule as complete.
		if input != nil {
			return fmt.Errorf("complete rule context: %w", ErrStagedBudget)
		}
		input = page
		return nil
	})
	return input, err
}
