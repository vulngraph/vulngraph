import { Link } from "@tanstack/react-router";
import { useCostSecurityAnomalies } from "../lib/queries";
import { type CostSecurityAnomalies, type CostSecurityAnomaly } from "../lib/api";
import { findingsListSearch } from "../lib/findingLinks";

// What each status means for an empty list: only "evaluated" is a clean answer.
const STATUS_COPY: Record<string, string> = {
  evaluated: "Every AWS connector's Bedrock and EC2 instance spend was judged.",
  partial: "Some connectors or accounts could not be judged; nothing is known about them.",
  unknown: "Nothing could be judged yet, so no anomaly list can be trusted as clean.",
  not_enabled: "The rules cannot run: their input is not collected.",
};

const muted = { fontSize: 11, color: "var(--graph-text-3)" } as const;

function usd(n: number): string {
  return `$${n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function AnomalyLine({ a }: { a: CostSecurityAnomaly }) {
  const baseline = a.baseline_known && a.baseline_usd !== undefined ? `baseline ${usd(a.baseline_usd)}/day` : "no baseline";
  return (
    <li style={{ fontSize: 12, color: "var(--graph-text-2)", marginBottom: 4 }}>
      <span style={{ fontFamily: "var(--font-mono)" }}>{a.account_id}</span> · {a.region_known ? a.region : "unknown region"} ·{" "}
      {usd(a.amount_usd)} on {a.observed_date}
      {a.provisional ? " (provisional)" : ""} · {baseline} — {a.reason}
    </li>
  );
}

// CostSecurityPanel is the Cost page's view of GET /api/cost/security-anomalies:
// the rules' status first, so "nothing found" is never shown for what was not
// measured. The findings themselves live on the Findings page.
export function CostSecurityPanel() {
  const q = useCostSecurityAnomalies();
  if (q.isLoading) return <div style={{ ...muted, marginBottom: 28 }}>Loading security spend anomalies…</div>;
  if (q.isError || !q.data) {
    return (
      <div style={{ ...muted, marginBottom: 28 }}>
        Security spend anomalies are unavailable — this is an error, not a clean result.
      </div>
    );
  }
  return <CostSecurityBody data={q.data} />;
}

export function CostSecurityBody({ data }: { data: CostSecurityAnomalies }) {
  const notJudged = data.connectors.filter((c) => c.status !== "evaluated");
  return (
    <div style={{ marginBottom: 28 }}>
      <p style={{ ...muted, marginTop: 4 }}>
        Amazon Bedrock spend with no baseline, spiking or in a region the organization does not use (LLMjacking), and EC2
        instance spend that spikes, runs a new GPU or large instance family, or runs in an unused region (cryptomining). The
        newest {data.thresholds.eval_days} days are judged against the earlier days of the 30-day window.
      </p>
      <div style={{ fontSize: 12, color: "var(--graph-text-1)", marginBottom: 6 }}>
        <strong>Status: {data.status.replace("_", " ")}</strong> — {STATUS_COPY[data.status] ?? data.status}
        {data.reason ? ` ${data.reason}` : ""}
      </div>
      {notJudged.length > 0 && (
        <ul style={{ margin: "0 0 8px 16px", padding: 0 }}>
          {notJudged.map((c) => (
            <li key={c.connector_id} style={{ fontSize: 12, color: "var(--graph-text-2)" }}>
              {c.name || c.connector_id}: {c.reason}
            </li>
          ))}
        </ul>
      )}
      {data.region_rules?.status === "unknown" && <div style={muted}>{data.region_rules.reason}</div>}
      {data.accounts.length > 0 && (
        <div style={muted}>{data.accounts.length} account(s) have too little history to judge.</div>
      )}
      {data.anomalies.length > 0 ? (
        <>
          <ul style={{ margin: "8px 0 8px 16px", padding: 0 }}>
            {data.anomalies.map((a) => (
              <AnomalyLine key={`${a.account_id}-${a.region ?? a.region_code ?? ""}-${a.rule}-${a.subject ?? ""}`} a={a} />
            ))}
          </ul>
          <Link
            to="/investigate/findings"
            search={findingsListSearch({ source: data.finding_source, grouped: false })}
            className="text-[11px] text-teal hover:underline"
          >
            Open them as findings
          </Link>
        </>
      ) : data.status === "evaluated" ? (
        <div style={muted}>No spend matched the rules.</div>
      ) : null}
      <div style={{ ...muted, marginTop: 8 }}>{data.not_covered.join(" ")}</div>
    </div>
  );
}
