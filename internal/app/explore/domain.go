// Package explore is the graph-query engine behind the Explore UI: a safe,
// bounded query contract (GraphQuerySpec) compiled into ClickHouse traversals
// over the asset graph, plus click-to-expand. Translate turns NL into a
// GraphQuerySpec for client review without running it. NL (POST /api/graph/nl)
// has the configured LLM provider write Cypher, checks it with
// graphquery.IsReadOnly, runs it within the hard node/edge caps, and returns
// the generated Cypher alongside the result.
package explore

import (
	"errors"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// Direction is the edge direction a traversal step follows.
type Direction string

const (
	DirectionOut  Direction = "out"
	DirectionIn   Direction = "in"
	DirectionBoth Direction = "both"
)

// NodeMatch selects seed assets. Empty fields are wildcards; IDs (when set)
// take precedence over Types/Provider.
type NodeMatch struct {
	IDs      []string `json:"ids,omitempty"`
	Types    []string `json:"types,omitempty"`
	Provider string   `json:"provider,omitempty"`
}

// Traverse is one ordered hop expansion from the current frontier.
type Traverse struct {
	EdgeTypes []string  `json:"edge_types,omitempty"` // empty = any edge type
	Direction Direction `json:"direction,omitempty"`  // default "out"
	MaxHops   int       `json:"max_hops,omitempty"`   // default 1, clamped
}

// GraphQuerySpec is the safe, structured query contract. Produced by the UI
// builder, a DSL, or AI translation; compiled into parameterized ClickHouse.
type GraphQuerySpec struct {
	Seed     NodeMatch  `json:"seed"`
	Traverse []Traverse `json:"traverse,omitempty"`
	MaxNodes int        `json:"max_nodes,omitempty"`
	MaxEdges int        `json:"max_edges,omitempty"`
}

// Node.Encryption states.
const (
	EncryptionUnencrypted = "unencrypted"
	EncryptionEncrypted   = "encrypted"
	EncryptionUnknown     = "unknown"
)

// Node is a result node (an asset surfaced by the query). AccountID is the
// cloud ownership boundary (AWS account / GCP project / Azure subscription) —
// surfaced so the UI can cluster nodes by account ("products" grouping). The
// signal fields (Exposed…PrivescCount) are the per-asset security context
// projected onto the graph node so callers can filter/badge without a join.
type Node struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	Region    string `json:"region,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	// PublicIP and Domain are filled from the inventory after the query ran
	// (Service.WithAddresses); the graph engine does not carry them.
	PublicIP string `json:"public_ip,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Score    int    `json:"score,omitempty"`
	// ScoreKnown is true when Score is the graph engine's propagated risk read
	// from the node's own score column. False (absent) is unknown: a label
	// with no score column, a Package (its score is a finding score), or a
	// node from a read that does not carry the graph score.
	ScoreKnown  bool `json:"score_known,omitempty"`
	Exposed     bool `json:"exposed,omitempty"`
	HasKEV      bool `json:"has_kev,omitempty"`
	Exploitable bool `json:"exploitable,omitempty"`
	ToxicCombo  bool `json:"toxic_combo,omitempty"`
	MaxScore    int  `json:"max_score,omitempty"`
	// MaxScoreKnown is true when MaxScore is the node's worst finding score:
	// the node's label carries the signal rollup and its risk is held by its
	// own findings. False (absent) is unknown, never a clean 0: a label with
	// no max_score column, or a container image, whose vulnerabilities are
	// keyed to the packages it ships and are not rolled into the graph.
	MaxScoreKnown bool `json:"max_score_known,omitempty"`
	PrivescCount  int  `json:"privesc_count,omitempty"`
	// Encryption is the Asset-only encryption-at-rest state: EncryptionUnencrypted,
	// EncryptionEncrypted, or EncryptionUnknown (never observed — every asset type
	// but S3 buckets, RDS instances and RDS/DocumentDB/Neptune clusters, and any of
	// those whose describe did not report it). Empty on labels that
	// carry no such column. A string rather than a bool so an unobserved store can
	// never serialise as encrypted. See graphstore.assetEncrypted.
	Encryption string `json:"encryption,omitempty"`
	// Public reports config-level public accessibility, true exactly when
	// PublicTier is 1 or 2 (a public S3 or GCS bucket, a public resource policy,
	// publicly_accessible RDS, CloudSQL public IP) — distinct from Exposed (a
	// graph ExposedToInternet path). See graphstore.assetPublic.
	Public bool `json:"public,omitempty"`
	// PublicTier grades public exposure: 0 not public, 1 possible (S3
	// public-access-block missing/unlocked but no public policy/ACL observed, or a
	// publicly_accessible DB), 2 confirmed (a public policy, ACL or IAM binding),
	// 3 unknown (the exposure reads failed). See graphstore.assetPublicTier.
	PublicTier int `json:"public_tier,omitempty"`
	// TrustEntry classifies WHO can assume an IAM role (inbound assumability,
	// from its trust policy): "public" (wildcard), "mixed", "federated" (IdP-only:
	// Okta/Identity Center/OIDC), "cross_account", "same_account", "service".
	// Empty for non-role nodes. See collect/aws trustEntryClass.
	TrustEntry string `json:"trust_entry,omitempty"`
	// RunningUnknown marks a container image a supply-chain query returned
	// because an exposed workload links it only by a runs_image edge its latest
	// sweep did not re-read: whether the workload runs it is unknown.
	RunningUnknown bool `json:"running_unknown,omitempty"`
	// InternetHops is graph reach distance, independent of the Exposed flag.
	// A zero-value node (including inventory fallbacks) carries unknown reach.
	InternetHops ReachDistance `json:"internet_hops"`
}

const (
	ReachUnknown = -2 // no measurement
	ReachNone    = -1 // measured, no path within the graph's reach depth
)

// ReachDistance keeps a missing observation distinct from a measured zero-hop
// path. Older workers omit zero and some readers have no graph signal at all.
type ReachDistance struct {
	hops     int
	measured bool
}

func NewReachDistance(hops int64) ReachDistance {
	if hops < ReachNone || hops > graphschema.MaxReachDepth {
		return ReachDistance{}
	}
	return ReachDistance{hops: int(hops), measured: true}
}

func (d ReachDistance) Value() int {
	if !d.measured {
		return ReachUnknown
	}
	return d.hops
}

func (d ReachDistance) MarshalJSON() ([]byte, error) {
	return strconv.AppendInt(nil, int64(d.Value()), 10), nil
}

func (d *ReachDistance) UnmarshalJSON(b []byte) error {
	// Missing old fields start unknown. NULL, other types and out-of-domain
	// numbers also carry no usable measurement; retain the rest of the node.
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		*d = ReachDistance{}
		return nil
	}
	*d = NewReachDistance(n)
	return nil
}

// Edge is a result edge between two nodes.
type Edge struct {
	SrcID    string `json:"src_id"`
	DstID    string `json:"dst_id"`
	EdgeType string `json:"edge_type"`
	// Confidence is the rel's own `confidence` property when it has one — "high"
	// (asserted: an operator tag, or the resource type itself), "medium" (guessed
	// from a resource name), "low" (a default floor). Empty for rel tables that do
	// not carry it.
	//
	// It exists so a DSPM ContainsData classification is distinguishable at the
	// point of display. The correlator computed this for every classification and
	// the graph then dropped it, so an operator-confirmed `data-classification:
	// pii` tag and a bucket whose name merely contained "pii" looked identical in
	// the UI.
	Confidence string `json:"confidence,omitempty"`
}

// Result is a compiled query's output. Nodes/Edges carry graph-shaped results;
// Columns/Rows carry scalar/tabular results (aggregates like count/sum, or any
// RETURN of properties rather than whole nodes) so "how many …?" questions
// aren't silently dropped. A query populates one shape or the other.
type Result struct {
	Nodes     []Node           `json:"nodes"`
	Edges     []Edge           `json:"edges"`
	Truncated bool             `json:"truncated"` // hit the node/edge budget
	Columns   []string         `json:"columns"`   // scalar/tabular column order
	Rows      []map[string]any `json:"rows"`      // one entry per scalar result row
	// ResultRows is how many rows the Cypher query returned before nodes and
	// edges were deduplicated, so a caller can tell a LIMIT was reached. nil
	// when the producer did not count them (a traversal, an older worker):
	// unknown, not zero.
	ResultRows *int `json:"result_rows,omitempty"`
}

// NonNil guarantees the slices marshal as JSON arrays, never null. The OpenAPI
// contract (and the frontend) treat them as required arrays; a nil Go slice
// would serialize to null and crash array access on the client.
func (r Result) NonNil() Result {
	if r.Nodes == nil {
		r.Nodes = []Node{}
	}
	if r.Edges == nil {
		r.Edges = []Edge{}
	}
	if r.Columns == nil {
		r.Columns = []string{}
	}
	if r.Rows == nil {
		r.Rows = []map[string]any{}
	}
	return r
}

// GraphHealth is the graph engine's build state as the engine's owner reports
// it, read without running a query. Ready means a build completed and loaded at
// least one node. A zero LastBuiltAt means the graph was never built, never that
// it was built just now.
//
// WaitingForMigrations is set while the worker holds before its start-up
// because the database schema is behind the binary: it has built no graph, and
// Ready, NodeCount and LastBuiltAt then say nothing about one.
type GraphHealth struct {
	WorkerCapacity       *worklimit.Status
	WaitingForMigrations *MigrationWait `json:",omitempty"` // omitted when nil so the graph regression goldens, which serialize this struct, stay unchanged
	Ready                bool
	NodeCount            int64
	LastBuiltAt          time.Time
	// RefreshInterval is the cadence LastBuiltAt advances at on a current graph
	// (one correlate sweep). Zero when the owner does not report it: whether
	// the build is behind is then unknown.
	RefreshInterval time.Duration `json:",omitempty"` // omitted when zero so the regression goldens stay unchanged
}

// MigrationWait is a worker held at start-up until the migrate job has run.
// Pending names each migration set still behind the binary, as the worker
// reports it; Since is when the worker first found it behind.
type MigrationWait struct {
	Pending []string
	Since   time.Time
}

// WaitingForMigrationsMessage is the reason a graph call answers 503 while the
// worker waits for migrations. It is fixed text, so every transport can name it
// without echoing worker internals.
const WaitingForMigrationsMessage = "graph unavailable: worker is waiting for database migrations; run the migrate job"

// ErrWaitingForMigrations is a graph call refused because the worker has not
// started: the database schema is behind the binary.
var ErrWaitingForMigrations = errors.New("explore: " + WaitingForMigrationsMessage)

var (
	ErrInvalidSpec = errors.New("explore: invalid query spec")
	ErrNoSeed      = errors.New("explore: query must match at least one seed node")
	// ErrTooManySteps is a spec with more than maxTraverseSteps traverse steps.
	ErrTooManySteps = errors.New("explore: too many traverse steps")
	// ErrInvalidQuery matches every *QueryRejection: Cypher the engine (or the
	// read-only guard) refused to run. The caller's mistake, not a failure.
	ErrInvalidQuery = errors.New("explore: invalid graph query")
	// ErrQueryTimeout is a Cypher query that ran out of time in the engine.
	ErrQueryTimeout = errors.New("explore: graph query timed out")
	// ErrQueryResourceLimit matches every *QueryResourceLimit.
	ErrQueryResourceLimit = errors.New("explore: graph query exceeded a resource limit")
)

var (
	// ErrTranslateFailed is an NL question the configured LLM provider could
	// not turn into Cypher: the provider refused, errored or timed out.
	ErrTranslateFailed = errors.New("explore: the LLM provider could not translate the question")
	// ErrGeneratedNotReadOnly is LLM output the read-only guard refused. It
	// never reached the engine.
	ErrGeneratedNotReadOnly = errors.New("explore: generated query is not a permitted read-only query")
)

// CypherTranslation is what NL→Cypher translation produced. Interpretation
// and NotApplied are the model's own account of the query, shown beside it so
// a person can see what was asked for and what the graph could not express;
// they are never evidence about the result. Interpretation is empty when the
// model did not give one.
type CypherTranslation struct {
	Cypher         string
	Interpretation string
	NotApplied     []UnappliedTerm
	// UnappliedFilters and ConfirmedOnlyExposure are the service's own check,
	// not the model's: each filter the question states that the query's
	// MATCH/WHERE does not apply, and an exposure question the query keeps to
	// the confirmed tier (see UnappliedFilters, ConfirmedOnlyExposure).
	UnappliedFilters      []UnappliedFilter
	ConfirmedOnlyExposure bool
	// AdminUnconfirmed is set on an admin question about AWS roles and users
	// (AsksIAMAdmin): the principals the answer cannot count as admin because
	// only their unread SCPs keep the verdict unknown. nil otherwise.
	AdminUnconfirmed *AdminUnconfirmed
}

// UnappliedTerm is a part of the question the generated query does not apply,
// with the reason the graph cannot express it.
type UnappliedTerm struct {
	Term   string
	Reason string
}

// CypherQueryTimeout is the engine's time limit for one caller Cypher query.
// Declared here so the transports can name it in a timeout message.
const CypherQueryTimeout = 10 * time.Second

// QueryRejection is a Cypher query the graph engine refused: a parse, binder
// or catalog error, or the read-only guard. Reason is the engine's message —
// it can quote the query, which is the caller's own input, so it is safe to
// return to that caller.
type QueryRejection struct{ Reason string }

func (e *QueryRejection) Error() string { return "explore: invalid graph query: " + e.Reason }

// Is makes errors.Is(err, ErrInvalidQuery) match any rejection.
func (e *QueryRejection) Is(target error) bool { return target == ErrInvalidQuery }

// QueryResourceLimit is a Cypher query the engine stopped for outgrowing a
// bound it keeps: its memory pool or result cap, or the value nesting
// depth. The query was valid; its shape asks for more than the engine
// gives one query. Reason is the engine's message, safe to return.
type QueryResourceLimit struct{ Reason string }

func (e *QueryResourceLimit) Error() string {
	return "explore: graph query exceeded a resource limit: " + e.Reason
}

// Is makes errors.Is(err, ErrQueryResourceLimit) match any resource limit.
func (e *QueryResourceLimit) Is(target error) bool { return target == ErrQueryResourceLimit }

// ErrEngineUnavailable matches every *EngineUnavailable.
var ErrEngineUnavailable = errors.New("explore: graph engine unavailable")

// ErrUnknownDSPMLens is a Data page lens with no store filter.
var ErrUnknownDSPMLens = errors.New("explore: unknown DSPM lens")

// EngineUnavailable is a graph call the engine could not take: the worker is
// starting, restarting or unreachable. Nothing is known about the query or the
// graph, so a transport answers 503 with Reason, never an empty result.
type EngineUnavailable struct{ Reason string }

func (e *EngineUnavailable) Error() string {
	return "explore: graph engine unavailable: " + e.Reason
}

// Is makes errors.Is(err, ErrEngineUnavailable) match any unavailable engine.
func (e *EngineUnavailable) Is(target error) bool { return target == ErrEngineUnavailable }
