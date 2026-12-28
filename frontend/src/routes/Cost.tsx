import { useMemo, useState } from "react";
import { Link } from "@tanstack/react-router";
import { useQueries } from "@tanstack/react-query";
import { DollarSign, Server, Database, Cylinder, Box, TrendingUp, ShieldAlert, Zap } from "lucide-react";
import {
  costAnomaliesQuery,
  useConnectors,
  useCostAtRisk,
  useCostOpportunities,
  useCostStatus,
  useCostSummary,
} from "../lib/queries";
import { type CostAnomaly, type CostAtRiskItem, type CostStatusResponse } from "../lib/api";
import { PageHeader } from "../components/ui";
import { AssetDetailPanel } from "../components/AssetDetailPanel";
import { CostSecurityPanel } from "../components/CostSecurityPanel";
import { SCORE_THRESHOLDS } from "../lib/format";
import {
  AccountBreakdown,
  CostHeadline,
  DailySpendChart,
  KindBadge,
  ServiceBreakdown,
  savingsValue,
} from "../components/cost/CostSpend";
import { SavingsExplorer } from "../components/cost/SavingsExplorer";

// Everything here is server-computed, and MCP get_cost_summary returns the
// same four bodies: billed spend (/api/cost/summary, ACTUAL, from Cost
// Explorer), idle-resource savings (/api/cost/opportunities, ESTIMATED, list
// prices; MCP pages its items), the state of billing collection (/api/cost/status) with each
// collected connector's spend anomalies (/api/cost/anomalies), and billed
// resources carrying serious findings (/api/findings/cost-at-risk, a COUNT at
// the server's default floor, the high band). Missing data is "unknown" or
// "not priced", never $0.

// Chips are a sample of the population, never the population: the header count
// comes from by_provider, this only bounds how many we draw.
const CHIPS_PER_PROVIDER = 12;

// outcomeCopy turns a collection outcome into a sentence an operator can act on.
// Every branch names a cause; none of them says "no anomalies".
function outcomeCopy(outcome: string, requiredPermission: string): string {
  switch (outcome) {
    case "ok":
      return "collecting normally";
    case "empty":
      return "AWS Cost Explorer answered with no cost entries for the last 30 days";
    case "permission_denied":
      return `AWS denied the Cost Explorer call — the connector role is missing ${requiredPermission}, or Cost Explorer is not enabled for the account`;
    case "config_error":
      return "the connector config could not build an AWS session, so no billing call was made";
    case "credential_error":
      return "the connector's AWS credentials could not be obtained, so Cost Explorer was never called (check that the connector role trusts the worker identity, see the worker log)";
    case "api_error":
      return "the Cost Explorer call failed (see the worker log for the AWS error)";
    case "store_error":
      return "billing data was fetched but could not be written to Postgres";
    case "not_attempted":
      return "not attempted in the last run: its time budget ran out first (it goes first in the next run)";
    case "":
      return "no collection attempt recorded yet";
    default:
      return outcome;
  }
}

const COST_DOCS_URL = "https://github.com/vulngraph/vulngraph/blob/main/docs/iam/cost-explorer-permission.md";

// sharedOutcome is the one failure outcome every failing connector shares,
// "mixed" when they differ, or null when no failure is recorded. The headline
// names the cause the attempts actually show, never a guessed one.
function sharedOutcome(outcomes: string[]): string | null {
  if (outcomes.length === 0) return null;
  return outcomes.every((o) => o === outcomes[0]) ? outcomes[0] : "mixed";
}

function CollectionHeadline({ outcome, requiredPermission }: { outcome: string | null; requiredPermission: string }) {
  const docs = (
    <a href={COST_DOCS_URL} target="_blank" rel="noreferrer" style={{ color: "var(--graph-teal)" }}>
      Cost Explorer setup guide
    </a>
  );
  const p = { fontSize: 12, color: "var(--graph-text-2)", margin: "0 0 10px" } as const;
  switch (outcome) {
    case null:
      return null;
    case "permission_denied":
      return (
        <p style={p}>
          AWS denied the Cost Explorer call: the connector role needs{" "}
          <code style={{ fontFamily: "var(--font-mono)" }}>{requiredPermission}</code>, or Cost Explorer is not enabled
          for the account (in an AWS Organization, the payer must also turn on linked-account access). See the {docs}.
        </p>
      );
    case "credential_error":
      return (
        <p style={p}>
          Cost Explorer was never called: the connector&apos;s AWS credentials could not be obtained. The connector
          role&apos;s trust policy must allow the Vulngraph worker identity to assume it, as it does for the sync. See
          the {docs}.
        </p>
      );
    case "mixed":
      return <p style={p}>Collection is failing for more than one reason; each connector&apos;s cause is listed below.</p>;
    default:
      return <p style={p}>Every failing connector reports the same cause: {outcomeCopy(outcome, requiredPermission)}.</p>;
  }
}

type CollectRow = CostStatusResponse["connectors"][number];

function FailureList({
  rows,
  names,
  requiredPermission,
}: {
  rows: CollectRow[];
  names: Map<string, string>;
  requiredPermission: string;
}) {
  if (rows.length === 0) return null;
  return (
    <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
      {rows.slice(0, 10).map((c) => (
        <div key={c.connector_id} style={{ fontSize: 11, color: "var(--graph-text-3)" }}>
          <span style={{ fontFamily: "var(--font-mono)", color: "var(--graph-text-2)" }}>
            {names.get(c.connector_id) ?? c.account_id ?? c.connector_id}
          </span>
          {" — "}
          {outcomeCopy(c.outcome, requiredPermission)}
        </div>
      ))}
      {rows.length > 10 && (
        <div style={{ fontSize: 11, color: "var(--graph-text-3)" }}>+{rows.length - 10} more failing connector(s)</div>
      )}
    </div>
  );
}

const warningBox = {
  background: "rgba(249,115,22,0.06)",
  border: "1px solid rgba(249,115,22,0.25)",
  borderRadius: 12,
  padding: "16px 18px",
  marginBottom: 28,
} as const;

function WarningTitle({ children }: { children: string }) {
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8, color: "var(--graph-orange)" }}>
      <ShieldAlert style={{ width: 14, height: 14 }} />
      <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: "0.06em", textTransform: "uppercase" }}>{children}</span>
    </div>
  );
}

function formatUsd(n: number): string {
  return n % 1 === 0 ? `$${n.toFixed(0)}` : `$${n.toFixed(2)}`;
}

function formatCount(n: number): string {
  return n.toLocaleString("en-US");
}

// ── Component ─────────────────────────────────────────────────────────────────

export function Cost() {
  // Single-asset rows/chips open the shared asset slide-over (house convention)
  // rather than navigating away from the cost view.
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);

  const spendQ = useCostSummary();
  const savingsQ = useCostOpportunities();
  const statusQ = useCostStatus();
  const atRiskQ = useCostAtRisk();
  const connectorsQ = useConnectors();

  // Connector names label the anomaly and failure rows; the spend coverage
  // (which connectors count, which are not priced) comes from the server.
  const awsConnectors = useMemo(
    () => (connectorsQ.data ?? []).filter((c) => c.type === "aws"),
    [connectorsQ.data],
  );
  const connectorName = useMemo(() => {
    const m = new Map<string, string>();
    for (const c of awsConnectors) m.set(c.id, c.name);
    return m;
  }, [awsConnectors]);

  const spend = spendQ.data;
  const status = statusQ.data;
  const requiredPermission = status?.required_iam_permission ?? "ce:GetCostAndUsage";

  // Anomalies for EVERY AWS connector that has stored billing data — showing
  // only the first AWS connector would make an anomaly in any other account
  // invisible by construction.
  const collectedConnectorIDs = useMemo(() => {
    const stored = new Map((status?.connectors ?? []).map((c) => [c.connector_id, c.snapshots_stored]));
    return awsConnectors.map((c) => c.id).filter((id) => (stored.get(id) ?? 0) > 0);
  }, [awsConnectors, status]);
  const anomalyQueries = useQueries({ queries: collectedConnectorIDs.map((id) => costAnomaliesQuery(id)) });
  const liveAnomalies: CostAnomaly[] = anomalyQueries.flatMap((q) => q.data?.items ?? []);
  const anomaliesLoading = anomalyQueries.some((q) => q.isLoading);
  const anomaliesFailed = anomalyQueries.some((q) => q.isError);
  const anomaliesUncovered = anomalyQueries.flatMap((q) => q.data?.uncovered_connectors ?? []);

  const atRisk = atRiskQ.data;
  const byProvider = useMemo(() => {
    if (!atRisk) return [];
    const shown = new Map<string, CostAtRiskItem[]>();
    for (const item of atRisk.items) {
      const list = shown.get(item.provider) ?? [];
      if (list.length < CHIPS_PER_PROVIDER) list.push(item);
      shown.set(item.provider, list);
    }
    return Object.entries(atRisk.by_provider)
      .map(([provider, total]) => ({ provider, total, items: shown.get(provider) ?? [] }))
      .sort((a, b) => b.total - a.total);
  }, [atRisk]);
  // The chips drawn, at most CHIPS_PER_PROVIDER per provider: the count the
  // section says it shows, never the rows the server returned.
  const shownAtRisk = byProvider.reduce((n, p) => n + p.items.length, 0);
  const byType = useMemo(() => (atRisk ? Object.entries(atRisk.by_type).sort((a, b) => b[1] - a[1]) : []), [atRisk]);

  const notCollecting = useMemo(
    () => (status?.connectors ?? []).filter((c) => c.outcome !== "" && c.outcome !== "ok"),
    [status],
  );

  return (
    <div style={{ fontFamily: "var(--font-body)" }}>
      <PageHeader
        title="Cost"
        subtitle="What AWS charged (actual, from Cost Explorer), what idle resources cost (estimated from inventory at list prices), and which billed resources carry serious findings."
      />

      <CostHeadline
        spend={spendQ}
        savings={savingsQ}
        atRisk={{
          value: atRiskQ.isError ? "unknown" : atRisk ? atRisk.total.toLocaleString("en-US") : "…",
          line: atRiskQ.isError
            ? "The rollup query failed: an error, not zero"
            : atRisk
              ? `Compute, storage, databases and other billed types with a finding scoring ≥ ${atRisk.min_score}`
              : "Counting…",
        }}
      />

      {/* ── Where it goes ───────────────────────────────────────────────── */}
      <SectionLabel>Where the money goes</SectionLabel>
      <p style={{ fontSize: 11, color: "var(--graph-text-3)", marginBottom: 16, marginTop: 4 }}>
        {spend?.basis ??
          "AWS Cost Explorer AmortizedCost, USD: on-demand usage, commitment-covered usage at its effective rate, Support and other fees; credits, refunds and tax excluded."}{" "}
        Per AWS account and service; an account read by two connectors counts once. A connector&apos;s newest day is
        provisional: AWS revises it for up to a day.
      </p>
      {spendQ.isError ? (
        <EmptyState
          icon={<ShieldAlert style={{ width: 14, height: 14, color: "var(--graph-text-3)" }} />}
          message="The spend summary failed to load. This is an error, not an absence of spend."
        />
      ) : spendQ.isLoading || !spend ? (
        <div style={{ fontSize: 12, color: "var(--graph-text-3)", marginBottom: 28 }}>Loading spend…</div>
      ) : spend.collected ? (
        <>
          <DailySpendChart spend={spend} />
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 12, marginBottom: 28 }}>
            <ServiceBreakdown spend={spend} />
            <AccountBreakdown spend={spend} outcomeCopy={(o) => outcomeCopy(o, requiredPermission)} />
          </div>
        </>
      ) : (
        <EmptyState message="No spend is stored for any AWS account, so where it goes is unknown. Billing collection below says why." />
      )}

      {/* ── What we could save ──────────────────────────────────────────── */}
      <SectionLabel>What you could save</SectionLabel>
      <p style={{ fontSize: 11, color: "var(--graph-text-3)", marginBottom: 16, marginTop: 4, display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
        <KindBadge kind="estimated" />
        <span>
          Idle resources seen in the last 48 hours, priced per month at{" "}
          {savingsQ.data?.pricing_basis ?? "AWS us-east-1 list prices"}. Vulngraph never deletes anything itself: each
          action is guidance for a person.
          {savingsQ.data ? ` Total: ${savingsValue(savingsQ.data)}.` : ""} Hygiene items are orphaned or forgotten
          resources billed while nothing uses them; rightsizing needs utilisation data Vulngraph does not collect.
        </span>
      </p>
      <SavingsExplorer onSelect={setSelectedAssetId} />

      {/* ── Billing collection status ───────────────────────────────────── */}
      <SectionLabel>AWS billing collection</SectionLabel>
      <p style={{ fontSize: 11, color: "var(--graph-text-3)", marginBottom: 16, marginTop: 4 }}>
        Spend is read from AWS Cost Explorer (<code>{requiredPermission}</code>) per connector by the worker about 30
        minutes after it starts and then every 6 hours. This panel reports whether that is happening, and lists services
        whose latest day spiked.
      </p>

      {status?.collection_state === "disabled" && (
        <div style={warningBox}>
          <WarningTitle>Cost collection is switched off</WarningTitle>
          <p style={{ fontSize: 12, color: "var(--graph-text-2)", margin: 0 }}>
            The worker has <code style={{ fontFamily: "var(--font-mono)" }}>COST_COLLECT_DISABLED</code> or{" "}
            <code style={{ fontFamily: "var(--font-mono)" }}>OFFLINE_MODE</code> set, so it makes no Cost Explorer call and
            no new billing data arrives.
          </p>
        </div>
      )}

      {status?.collected && notCollecting.length > 0 && (
        <div style={warningBox}>
          <WarningTitle>Some connectors are not collecting</WarningTitle>
          <CollectionHeadline outcome={sharedOutcome(notCollecting.map((c) => c.outcome))} requiredPermission={requiredPermission} />
          <FailureList rows={notCollecting} names={connectorName} requiredPermission={requiredPermission} />
        </div>
      )}
      {anomaliesUncovered.length > 0 && (
        <div style={warningBox}>Anomaly collection is unknown for: {anomaliesUncovered.map((id) => connectorName.get(id) ?? id).join(", ")}.</div>
      )}

      {statusQ.isError ? (
        <EmptyState
          icon={<ShieldAlert style={{ width: 14, height: 14, color: "var(--graph-text-3)" }} />}
          message="Collection status endpoint unavailable — cannot say whether billing data is being collected."
        />
      ) : status && !status.collected ? (
        <div style={warningBox}>
          <WarningTitle>No billing data collected</WarningTitle>
          <p style={{ fontSize: 12, color: "var(--graph-text-2)", margin: "0 0 10px" }}>
            {`Zero cost snapshots are stored, so no billed amount and no spend anomaly can be shown for any account — this is an absence of data, not an absence of spend.`}
          </p>
          <CollectionHeadline outcome={sharedOutcome(notCollecting.map((c) => c.outcome))} requiredPermission={requiredPermission} />
          <FailureList rows={notCollecting} names={connectorName} requiredPermission={requiredPermission} />
          {notCollecting.length === 0 && status.collection_state !== "disabled" && (
            <div style={{ fontSize: 11, color: "var(--graph-text-3)" }}>
              No collection attempt has been recorded yet. The first run begins about 30 minutes after the worker
              starts, then every 6 hours; outcomes appear here and in{" "}
              <span style={{ fontFamily: "var(--font-mono)" }}>graph_cost_collect_total</span>.
            </div>
          )}
        </div>
      ) : anomaliesLoading ? (
        <div style={{ fontSize: 12, color: "var(--graph-text-3)", marginBottom: 28 }}>Loading spend anomalies…</div>
      ) : anomaliesFailed ? (
        <EmptyState message="Spend anomalies failed to load for at least one account. This is an error, not a quiet week." />
      ) : liveAnomalies.length === 0 && (anomaliesUncovered.length > 0 || (spend?.connectors_not_priced ?? 0) > 0) ? (
        <EmptyState message="Anomalies are unknown for connectors without current billing collection." />
      ) : liveAnomalies.length === 0 ? (
        <EmptyState message="Billing data is being collected and no service's latest day is above 2× its 7-day average." />
      ) : (
        <div
          style={{
            background: "var(--graph-surface-2)",
            border: "1px solid var(--graph-border)",
            borderRadius: 12,
            overflow: "hidden",
            marginBottom: 28,
          }}
        >
          {liveAnomalies.map((a, i) => (
            <AnomalyRow
              key={`${a.connector_id}-${a.service}`}
              anomaly={a}
              account={connectorName.get(a.connector_id) ?? a.connector_id}
              isLast={i === liveAnomalies.length - 1}
            />
          ))}
        </div>
      )}

      {/* ── Spend that suggests compromise ──────────────────────────────── */}
      <SectionLabel>Security spend anomalies</SectionLabel>
      <CostSecurityPanel />

      {/* ── Cost-bearing resources at risk ──────────────────────────────── */}
      <SectionLabel>Billed resources at risk</SectionLabel>
      <p style={{ fontSize: 11, color: "var(--graph-text-3)", marginBottom: 16, marginTop: 4 }}>
        {atRisk
          ? `${atRisk.total.toLocaleString("en-US")} resources of billed types — compute, storage, databases, load balancers and other invoiced types — carry a finding scoring ≥ ${atRisk.min_score} (the high band). Packages, identities and IaC declarations are excluded: they carry risk but no bill. This is a count: Cost Explorer reports spend per service, not per resource. Showing the ${shownAtRisk.toLocaleString("en-US")} worst${shownAtRisk < atRisk.total ? `, at most ${CHIPS_PER_PROVIDER} per provider` : ""}.`
          : "Counting billed resources that carry serious findings."}
      </p>

      {atRiskQ.isError ? (
        <EmptyState message="The cost-bearing risk rollup failed — this is an error, not a clean result." />
      ) : atRisk && byProvider.length === 0 ? (
        <EmptyState message={`No billed resource currently carries a finding at score ≥ ${atRisk.min_score}.`} />
      ) : atRisk ? (
        <>
          <div style={{ display: "flex", flexDirection: "column", gap: 16, marginBottom: 20 }}>
            {byProvider.map(({ provider, total, items }) => (
              <ProviderAtRiskCard
                key={provider}
                provider={provider}
                total={total}
                assets={items}
                minScore={atRisk.min_score}
                onSelect={setSelectedAssetId}
              />
            ))}
          </div>
          <CompositionTable rows={byType} total={atRisk.total} />
        </>
      ) : null}

      <AssetDetailPanel assetId={selectedAssetId} onClose={() => setSelectedAssetId(null)} />
    </div>
  );
}

// ── Sub-components ─────────────────────────────────────────────────────────────

function SectionLabel({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 0 }}>
      <span
        style={{
          fontSize: 10,
          fontWeight: 600,
          letterSpacing: "0.08em",
          textTransform: "uppercase",
          color: "var(--graph-teal)",
        }}
      >
        {children}
      </span>
      <div style={{ flex: 1, height: 1, background: "var(--graph-border)" }} />
    </div>
  );
}


// CompositionTable publishes what the headline count is made of. The previous
// version of this page showed a headline of "100" over a list that was 50
// packages and 50 service accounts — the composition IS the audit trail.
function CompositionTable({ rows, total }: { rows: Array<[string, number]>; total: number }) {
  if (rows.length === 0) return null;
  const max = rows[0][1] || 1;
  return (
    <div
      style={{
        background: "var(--graph-surface-2)",
        border: "1px solid var(--graph-border)",
        borderRadius: 12,
        overflow: "hidden",
        marginBottom: 28,
      }}
    >
      <div style={{ padding: "12px 18px", borderBottom: "1px solid var(--graph-border)", fontSize: 11, color: "var(--graph-text-3)" }}>
        Composition of the {formatCount(total)} at-risk billed resources, by type
      </div>
      {rows.map(([type, n], i) => (
        <div
          key={type}
          style={{
            display: "grid",
            gridTemplateColumns: "180px 1fr 70px",
            gap: 12,
            alignItems: "center",
            padding: "9px 18px",
            borderBottom: i === rows.length - 1 ? "none" : "1px solid var(--graph-border)",
          }}
        >
          <span style={{ fontSize: 11, color: "var(--graph-text-2)", fontFamily: "var(--font-mono)" }}>
            {type}
          </span>
          <div style={{ height: 3, background: "var(--graph-surface-3)", borderRadius: 2, overflow: "hidden" }}>
            <div
              style={{
                height: "100%",
                width: `${Math.max(2, Math.round((n / max) * 100))}%`,
                background: "linear-gradient(90deg, var(--graph-teal), rgba(13,148,136,0.5))",
                borderRadius: 2,
              }}
            />
          </div>
          <span style={{ fontSize: 11, textAlign: "right", fontFamily: "var(--font-mono)", color: "var(--graph-text)" }}>
            {formatCount(n)}
          </span>
        </div>
      ))}
    </div>
  );
}

function ProviderAtRiskCard({
  provider, total, assets, minScore, onSelect,
}: {
  provider: string;
  total: number;
  assets: CostAtRiskItem[];
  minScore: number;
  onSelect: (id: string) => void;
}) {
  const providerColor: Record<string, { text: string; border: string; bg: string }> = {
    aws:        { text: "var(--graph-orange)", border: "rgba(249,115,22,0.2)",  bg: "rgba(249,115,22,0.05)"  },
    gcp:        { text: "var(--graph-sky)", border: "rgba(14,165,233,0.2)",  bg: "rgba(14,165,233,0.05)"  },
    azure:      { text: "var(--color-blue-400)", border: "rgba(96,165,250,0.2)",  bg: "rgba(96,165,250,0.05)"  },
    github:     { text: "var(--graph-text)", border: "var(--graph-border-2)", bg: "var(--graph-surface)" },
    kubernetes: { text: "var(--graph-teal)", border: "rgba(13,148,136,0.2)",  bg: "rgba(13,148,136,0.05)"  },
  };
  const c = providerColor[provider] ?? providerColor.github;

  return (
    <div
      style={{
        background: c.bg,
        border: `1px solid ${c.border}`,
        borderRadius: 12,
        padding: "14px 18px",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
        <span
          style={{
            fontSize: 10,
            fontWeight: 700,
            letterSpacing: "0.06em",
            textTransform: "uppercase",
            color: c.text,
          }}
        >
          {provider || "unattributed"}
        </span>
        {/* total is the server-side count for this provider; the chips below are
            a sample of it. Printing assets.length here (after a .slice) is the
            bug this line replaces. */}
        <span style={{ fontSize: 11, color: "var(--graph-text-3)" }}>
          {formatCount(total)} billed {total === 1 ? "resource" : "resources"} at score ≥ {minScore}
          {assets.length < total ? ` · showing ${assets.length}` : ""}
        </span>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
        {assets.map((a) => (
          <AssetChip key={a.id} asset={a} onSelect={onSelect} />
        ))}
      </div>
    </div>
  );
}

function AssetChip({ asset, onSelect }: { asset: CostAtRiskItem; onSelect: (id: string) => void }) {
  const score = asset.max_score;
  const scoreColor =
    score >= SCORE_THRESHOLDS.page ? "var(--graph-red)" :
    score >= SCORE_THRESHOLDS.high ? "var(--graph-orange)" :
    score >= SCORE_THRESHOLDS.pipeline ? "var(--graph-amber)" :
    "var(--graph-text-3)";

  const typeIcon: Record<string, React.ElementType> = {
    ec2_instance:       Server,
    gce_instance:       Server,
    rds_instance:       Database,
    cloudsql_instance:  Database,
    s3_bucket:          Cylinder,
    gcs_bucket:         Cylinder,
    ebs_volume:         Cylinder,
    lambda_function:    Zap,
    cloud_function:     Zap,
  };
  const Icon = typeIcon[asset.type] ?? Box;

  return (
    <Link
      to="/investigate/assets/$id"
      params={{ id: asset.id }}
      // Plain click opens the slide-over; the href stays real so modifier-clicks
      // (new tab / new window) still work as a secondary affordance.
      onClick={(e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return; e.preventDefault(); onSelect(asset.id); }}
      style={{ textDecoration: "none" }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 6,
          background: "var(--graph-surface-2)",
          border: "1px solid var(--graph-border)",
          borderRadius: 8,
          padding: "5px 9px",
          fontSize: 11,
          color: "var(--graph-text-2)",
          cursor: "pointer",
          transition: "border-color 0.15s",
        }}
        className="card-hover"
      >
        <Icon style={{ width: 11, height: 11, color: "var(--graph-text-3)" }} />
        <span style={{ maxWidth: 140, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {asset.name || asset.id}
        </span>
        <span
          style={{
            fontFamily: "var(--font-mono)",
            fontSize: 10,
            fontWeight: 700,
            color: scoreColor,
            marginLeft: 2,
          }}
        >
          {score}
        </span>
      </div>
    </Link>
  );
}

function AnomalyRow({ anomaly, account, isLast }: { anomaly: CostAnomaly; account: string; isLast: boolean }) {
  return (
    <div
      style={{
        padding: "14px 18px",
        borderBottom: isLast ? "none" : "1px solid var(--graph-border)",
        display: "grid",
        gridTemplateColumns: "1fr auto",
        gap: "12px",
        alignItems: "center",
      }}
    >
      <div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
          <TrendingUp style={{ width: 12, height: 12, color: "var(--graph-red)", flexShrink: 0 }} />
          <span style={{ fontSize: 12, fontWeight: 500, color: "var(--graph-text)" }}>
            {anomaly.service}
          </span>
          <span style={{ fontSize: 10, color: "var(--graph-text-3)", fontFamily: "var(--font-mono)" }}>
            {account}
          </span>
        </div>
        <div style={{ fontSize: 11, color: "var(--graph-text-3)" }}>
          7-day avg: <span style={{ fontFamily: "var(--font-mono)" }}>{formatUsd(anomaly.rolling_avg_usd)}/day</span>
          {" · "}period: <span style={{ fontFamily: "var(--font-mono)" }}>{anomaly.period_date}</span>
        </div>
      </div>
      <div style={{ textAlign: "right", flexShrink: 0 }}>
        <div
          style={{
            fontFamily: "var(--font-mono)",
            fontSize: 15,
            fontWeight: 600,
            color: "var(--graph-red)",
            letterSpacing: "-0.01em",
          }}
        >
          {formatUsd(anomaly.latest_cost_usd)}<span style={{ fontSize: 10, color: "var(--graph-text-3)", fontWeight: 400 }}>/day</span>
        </div>
        <div style={{ fontSize: 11, color: "var(--graph-text-3)", marginTop: 2 }}>
          +{formatUsd(anomaly.delta_usd)} above avg
        </div>
      </div>
    </div>
  );
}

function EmptyState({ message, icon }: { message: string; icon?: React.ReactNode }) {
  return (
    <div
      style={{
        border: "1px dashed var(--graph-border)",
        borderRadius: 12,
        padding: "36px 24px",
        textAlign: "center",
        marginBottom: 28,
      }}
    >
      <div
        style={{
          width: 36, height: 36, borderRadius: "50%",
          background: "var(--graph-surface-2)",
          border: "1px solid var(--graph-border)",
          display: "flex", alignItems: "center", justifyContent: "center",
          margin: "0 auto 12px",
        }}
      >
        {icon ?? <DollarSign style={{ width: 14, height: 14, color: "var(--graph-text-3)" }} />}
      </div>
      <p style={{ fontSize: 12, color: "var(--graph-text-3)", margin: 0 }}>{message}</p>
    </div>
  );
}
