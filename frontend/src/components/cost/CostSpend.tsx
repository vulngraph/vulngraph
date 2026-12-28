import { useState } from "react";
import { Link } from "@tanstack/react-router";
import type { CostOpportunities, CostOpportunity, CostSpendSummary } from "../../lib/api";
import { timeAgo } from "../../lib/format";

// Presentation of the Cost page's two dollar sections. Every figure carries
// its kind (actual: reported by AWS Cost Explorer; estimated: inventory priced
// at list prices), its unit, its period and its source. Missing data renders
// as "unknown", "not priced" or "no data", never as $0. Each card reads its
// own query, so one still loading never shows another's copy.

export type SpendAccount = CostSpendSummary["accounts"][number];
export type SpendConnector = CostSpendSummary["connectors"][number];

/** The three states a section renders from; data is only read when neither of the others holds. */
export interface Q<T> {
  data?: T;
  isLoading: boolean;
  isError: boolean;
}

const usdWhole = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const usdCents = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 2 });

export function usd(n: number): string {
  return Math.abs(n) >= 100 ? usdWhole.format(n) : usdCents.format(n);
}

function shortDate(d?: string): string {
  if (!d) return "";
  const dt = new Date(`${d}T00:00:00Z`);
  return dt.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
}

/** The basis in a few words, for card lines; the full sentence is the section's note and the API's `basis`. */
export const SPEND_BASIS_SHORT = "USD, amortized; credits, refunds and tax excluded";

export function KindBadge({ kind }: { kind: "actual" | "estimated" }) {
  const actual = kind === "actual";
  return (
    <span
      title={actual ? "Reported by AWS Cost Explorer" : "Vulngraph's estimate from inventory and list prices, not a bill"}
      style={{
        fontSize: 9,
        fontWeight: 700,
        letterSpacing: "0.08em",
        textTransform: "uppercase",
        padding: "2px 6px",
        borderRadius: 4,
        color: actual ? "var(--graph-teal)" : "var(--graph-amber)",
        border: `1px solid ${actual ? "rgba(13,148,136,0.35)" : "rgba(245,158,11,0.35)"}`,
      }}
    >
      {kind}
    </span>
  );
}

export const card = {
  background: "var(--graph-surface-2)",
  border: "1px solid var(--graph-border)",
  borderRadius: 12,
  padding: "16px 18px",
  minWidth: 0,
} as const;

function StatCard({
  label,
  kind,
  value,
  muted,
  lines,
}: {
  label: string;
  kind?: "actual" | "estimated";
  value: string;
  muted?: boolean;
  lines: React.ReactNode[];
}) {
  return (
    <div style={card}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
        <span style={{ fontSize: 10, fontWeight: 600, letterSpacing: "0.06em", textTransform: "uppercase", color: "var(--graph-text-2)" }}>
          {label}
        </span>
        {kind && <KindBadge kind={kind} />}
      </div>
      <div
        style={{
          fontFamily: "var(--font-display)",
          fontSize: 26,
          fontWeight: 700,
          letterSpacing: "-0.03em",
          color: muted ? "var(--graph-text-3)" : "var(--graph-text)",
          marginBottom: 6,
        }}
      >
        {value}
      </div>
      {lines.map((l, i) => (
        <div key={i} style={{ fontSize: 11, color: "var(--graph-text-3)", lineHeight: 1.5 }}>
          {l}
        </div>
      ))}
    </div>
  );
}

const LOADING = "…";

function spendCard(q: Q<CostSpendSummary>) {
  if (q.isError) return { value: "unknown", muted: true, lines: ["The spend summary failed to load: an error, not $0."] };
  const s = q.data;
  if (q.isLoading || !s) return { value: LOADING, muted: true, lines: ["Loading spend…"] };
  if (!s.collected || s.total_usd == null) {
    return { value: "unknown", muted: true, lines: ["No spend is stored for any AWS account. See billing collection below."] };
  }
  return {
    value: usd(s.total_usd),
    muted: false,
    lines: [
      ...(!s.totals_complete ? [`Incomplete total: ${s.partial_reason ?? "some spend is missing or stale"}.`] : []),
      `${shortDate(s.window_start)} to ${shortDate(s.window_end)} · ${SPEND_BASIS_SHORT}`,
      `${s.accounts_billed} AWS ${s.accounts_billed === 1 ? "account" : "accounts"} · ${s.connectors_reporting} of ${s.connectors_total} connectors reporting${
        s.connectors_not_priced ? ` · ${s.connectors_not_priced} not priced` : ""
      }${s.connectors_stale ? ` · ${s.connectors_stale} latest collection did not complete, showing older spend` : ""}`,
      `AWS Cost Explorer · collected ${timeAgo(s.last_collected_at)}`,
    ],
  };
}

function weekCard(q: Q<CostSpendSummary>) {
  if (q.isError) return { value: "unknown", muted: true, lines: ["The spend summary failed to load."] };
  const w = q.data?.week;
  if (q.isLoading || !w) return { value: LOADING, muted: true, lines: ["Loading spend…"] };
  if (!w.known || w.prior_7d_usd <= 0) {
    return { value: "n/a", muted: true, lines: [`Not comparable: ${w.reason ?? "no spend in the earlier week"}.`] };
  }
  const pct = ((w.last_7d_usd - w.prior_7d_usd) / w.prior_7d_usd) * 100;
  return {
    value: `${pct >= 0 ? "+" : ""}${pct.toFixed(1)}%`,
    muted: false,
    lines: [
      `${usd(w.last_7d_usd)} (${shortDate(w.last_7d_start)} to ${shortDate(w.last_7d_end)})`,
      `vs ${usd(w.prior_7d_usd)} (${shortDate(w.prior_7d_start)} to ${shortDate(w.prior_7d_end)})`,
      "Complete days only; each connector's newest day is left out",
    ],
  };
}

/** The savings total as it may be stated: unknown, a floor ("≥"), or exact. */
export function savingsValue(s: CostOpportunities): string {
  if (s.monthly_usd == null) return "unknown";
  return `${s.monthly_is_floor ? "≥ " : ""}${usd(s.monthly_usd)}/mo`;
}

function savingsCard(q: Q<CostOpportunities>) {
  if (q.isError) return { value: "unknown", muted: true, lines: ["The savings read failed: an error, not $0."] };
  const s = q.data;
  if (q.isLoading || !s) return { value: LOADING, muted: true, lines: ["Loading savings…"] };
  const idle = s.priced + s.not_priced;
  const counts = [
    `${s.truncated ? "at least " : ""}${idle.toLocaleString("en-US")} idle`,
    `${s.priced} priced`,
    s.not_priced ? `${s.not_priced} not priced` : "",
    s.stale ? `${s.stale} not seen in 48h` : "",
    s.truncated ? "list truncated" : "",
  ].filter(Boolean);
  const lines = [counts.join(" · "), "Inventory seen in the last 48h, at AWS us-east-1 list prices"];
  if (s.unread_types.length > 0) lines.push(`Not collected recently: ${s.unread_types.join(", ")}`);
  return { value: savingsValue(s), muted: s.monthly_usd == null, lines };
}

/** The headline row: spend, its weekly trend, estimated savings, and the at-risk count. */
export function CostHeadline({
  spend,
  savings,
  atRisk,
}: {
  spend: Q<CostSpendSummary>;
  savings: Q<CostOpportunities>;
  atRisk: { value: string; line: string };
}) {
  return (
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12, marginBottom: 28 }}>
      <StatCard label="AWS spend, 30 days" kind="actual" {...spendCard(spend)} />
      <StatCard label="Last 7 days vs prior 7" kind="actual" {...weekCard(spend)} />
      <StatCard label="Idle spend you could save" kind="estimated" {...savingsCard(savings)} />
      <StatCard label="Billed resources at risk" value={atRisk.value} lines={[atRisk.line, "A count from findings; no per-resource dollar figure exists"]} />
    </div>
  );
}

/** Daily spend as bars. A day nobody reported is drawn as a gap labelled "no data". */
export function DailySpendChart({ spend }: { spend: CostSpendSummary }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...spend.daily.map((d) => d.cost_usd));
  const most = Math.max(0, ...spend.daily.map((d) => d.accounts_reporting));
  const shown = hover != null ? spend.daily[hover] : undefined;
  return (
    <div style={{ ...card, marginBottom: 28 }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "baseline", gap: 8, marginBottom: 12 }}>
        <span style={{ fontSize: 12, fontWeight: 600, color: "var(--graph-text)" }}>Spend per day</span>
        <KindBadge kind="actual" />
        <span style={{ fontSize: 11, color: "var(--graph-text-3)", marginLeft: "auto" }}>
          {shown
            ? shown.accounts_reporting === 0
              ? `${shortDate(shown.date)}: no data from any account`
              : `${shortDate(shown.date)}: ${usd(shown.cost_usd)} from ${shown.accounts_reporting} AWS ${
                  shown.accounts_reporting === 1 ? "account" : "accounts"
                }${shown.provisional ? " (provisional)" : ""}`
            : `USD per day · peak ${usd(max)}`}
        </span>
      </div>
      <div
        role="img"
        aria-label={`Daily spend from ${spend.window_start} to ${spend.window_end}`}
        style={{ display: "flex", alignItems: "flex-end", gap: 2, height: 120 }}
        onMouseLeave={() => setHover(null)}
      >
        {spend.daily.map((d, i) => {
          const noData = d.accounts_reporting === 0;
          const partial = !noData && d.accounts_reporting < most;
          return (
            <div
              key={d.date}
              onMouseEnter={() => setHover(i)}
              title={noData ? `${d.date}: no data` : `${d.date}: ${usd(d.cost_usd)}`}
              style={{ flex: 1, minWidth: 0, height: "100%", display: "flex", alignItems: "flex-end" }}
            >
              <div
                style={{
                  width: "100%",
                  height: noData ? "100%" : `${Math.max(2, (d.cost_usd / max) * 100)}%`,
                  borderRadius: 2,
                  background: noData
                    ? "repeating-linear-gradient(45deg, transparent 0 3px, var(--graph-border) 3px 4px)"
                    : d.provisional || partial
                      ? "rgba(13,148,136,0.35)"
                      : "var(--graph-teal)",
                  opacity: hover == null || hover === i ? 1 : 0.6,
                }}
              />
            </div>
          );
        })}
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10, color: "var(--graph-text-3)", marginTop: 6 }}>
        <span>{shortDate(spend.window_start)}</span>
        <span>{shortDate(spend.window_end)}</span>
      </div>
      <div style={{ fontSize: 10, color: "var(--graph-text-3)", marginTop: 8 }}>
        Lighter bars: a connector's newest day (AWS may still revise it) or a day fewer accounts reported. Hatched: no data.
      </div>
    </div>
  );
}

const TOP_SERVICES = 10;

/** Where spend goes, by AWS service. */
export function ServiceBreakdown({ spend }: { spend: CostSpendSummary }) {
  const total = spend.total_usd ?? 0;
  const top = spend.services.slice(0, TOP_SERVICES);
  const rest = spend.services.slice(TOP_SERVICES);
  const restTotal = rest.reduce((a, s) => a + s.cost_usd, 0);
  return (
    <div style={card}>
      <BreakdownTitle title="By service" note="30 days, USD" />
      {top.map((s) => (
        <ShareRow
          key={s.service}
          label={s.service}
          value={s.cost_usd}
          share={total > 0 ? s.cost_usd / total : 0}
          change={spend.week.known ? weekChange(s.last_7d_usd, s.prior_7d_usd) : undefined}
        />
      ))}
      {rest.length > 0 && (
        <ShareRow label={`${rest.length} other services`} value={restTotal} share={total > 0 ? restTotal / total : 0} />
      )}
      {spend.week.known && (
        <div style={{ fontSize: 10, color: "var(--graph-text-3)", marginTop: 8 }}>
          The percentage is the last 7 complete days against the 7 before.
        </div>
      )}
    </div>
  );
}

function weekChange(last: number, prior: number): string | undefined {
  if (prior <= 0) return last > 0 ? "new" : undefined;
  const p = ((last - prior) / prior) * 100;
  if (Math.abs(p) < 0.5) return "flat";
  return `${p > 0 ? "+" : ""}${p.toFixed(0)}%`;
}

/**
 * Where spend goes, by AWS account, each counted once whichever connector
 * read it, then the connectors that stored nothing: their accounts are not
 * priced.
 */
export function AccountBreakdown({
  spend,
  outcomeCopy,
}: {
  spend: CostSpendSummary;
  outcomeCopy: (outcome: string) => string;
}) {
  const total = spend.total_usd ?? 0;
  const names = new Map(spend.connectors.map((c) => [c.connector_id, c.name]));
  const unpriced = spend.connectors.filter((c) => !c.priced);
  return (
    <div style={card}>
      <BreakdownTitle title="By AWS account" note="30 days, USD" />
      {spend.accounts.map((a) => (
        <ShareRow
          key={a.account_id}
          label={a.account_known ? a.account_id : `${names.get(a.account_id) ?? a.account_id} (account not recorded)`}
          sublabel={`read by ${a.connector_ids.map((id) => names.get(id) ?? id).join(", ")}`}
          value={a.cost_usd}
          share={total > 0 ? a.cost_usd / total : 0}
          change={a.days_reported < spend.window_days ? `${a.days_reported} days` : undefined}
          changeTitle="Days with stored spend in the window; missing days are not counted as $0"
        />
      ))}
      {unpriced.map((c) => (
        <div key={c.connector_id} style={{ padding: "7px 0", borderTop: "1px solid var(--graph-border)", fontSize: 11 }}>
          <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <span style={{ color: "var(--graph-text-2)", overflow: "hidden", textOverflow: "ellipsis" }}>
              {c.name}
              {c.account_known ? ` (${c.account_id})` : ""}
            </span>
            <span style={{ color: "var(--graph-orange)", whiteSpace: "nowrap" }}>not priced</span>
          </div>
          <div style={{ color: "var(--graph-text-3)", marginTop: 2 }}>{outcomeCopy(c.outcome)}</div>
        </div>
      ))}
      <div style={{ fontSize: 10, color: "var(--graph-text-3)", marginTop: 8 }}>
        Spend by owner or environment is not shown: Cost Explorer is read per account and service, not per tag.
      </div>
    </div>
  );
}

function BreakdownTitle({ title, note }: { title: string; note: string }) {
  return (
    <div style={{ display: "flex", alignItems: "baseline", gap: 8, marginBottom: 8 }}>
      <span style={{ fontSize: 12, fontWeight: 600, color: "var(--graph-text)" }}>{title}</span>
      <KindBadge kind="actual" />
      <span style={{ fontSize: 10, color: "var(--graph-text-3)", marginLeft: "auto" }}>{note}</span>
    </div>
  );
}

function ShareRow({
  label,
  sublabel,
  value,
  share,
  change,
  changeTitle,
}: {
  label: string;
  sublabel?: string;
  value: number;
  share: number;
  change?: string;
  changeTitle?: string;
}) {
  return (
    <div style={{ padding: "7px 0", borderTop: "1px solid var(--graph-border)" }}>
      <div style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: 11 }}>
        <span style={{ color: "var(--graph-text-2)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{label}</span>
        <span style={{ whiteSpace: "nowrap", fontFamily: "var(--font-mono)", color: "var(--graph-text)" }}>
          {usd(value)}
          <span style={{ color: "var(--graph-text-3)" }}> · {(share * 100).toFixed(1)}%</span>
          {change && (
            <span title={changeTitle} style={{ color: "var(--graph-text-3)" }}>
              {" "}
              · {change}
            </span>
          )}
        </span>
      </div>
      {sublabel && <div style={{ fontSize: 10, color: "var(--graph-text-3)", marginTop: 2 }}>{sublabel}</div>}
      <div style={{ height: 3, background: "var(--graph-surface-3)", borderRadius: 2, marginTop: 5, overflow: "hidden" }}>
        <div style={{ height: "100%", width: `${Math.max(1, share * 100)}%`, background: "var(--graph-teal)", borderRadius: 2 }} />
      </div>
    </div>
  );
}

export const REASON_LABEL: Record<string, string> = {
  unattached_volume: "Unattached EBS volume",
  unassociated_ip: "Unassociated Elastic IP",
  orphaned_snapshot: "Snapshot of a deleted volume",
  unused_ami: "AMI no instance runs",
  idle_load_balancer: "Load balancer with no targets",
  stopped_instance: "Long-stopped instance",
};

/** The DNS records that still resolve to an idle resource, or why that is unknown. */
function DNSLink({ o }: { o: CostOpportunity }) {
  const records = o.dns_records ?? [];
  if (records.length === 0 && !o.dns_note) return null;
  const tone = o.dns_known ? "var(--graph-orange)" : "var(--graph-text-3)";
  return (
    <div style={{ fontSize: 11, marginTop: 4, lineHeight: 1.5 }}>
      {o.dns_note && <div style={{ color: tone }}>{o.dns_note}</div>}
      {records.map((r) => (
        <div key={r.record_id} style={{ display: "flex", flexWrap: "wrap", gap: 6, color: "var(--graph-text-2)" }}>
          <Link to="/investigate/assets/$id" params={{ id: r.record_id }} style={{ color: "var(--graph-teal)", overflowWrap: "anywhere" }}>
            {r.name || r.record_id}
          </Link>
          {r.record_type && <span style={{ color: "var(--graph-text-3)" }}>{r.record_type}</span>}
          {r.matched_value && <span style={{ color: "var(--graph-text-3)", fontFamily: "var(--font-mono)" }}>→ {r.matched_value}</span>}
          {r.finding_id && (
            <Link to="/investigate/findings/$id" params={{ id: r.finding_id }} style={{ color: "var(--graph-teal)" }}>
              takeover finding {r.check_id ? `(${r.check_id})` : ""}
            </Link>
          )}
        </div>
      ))}
      {o.dns_records_truncated && <div style={{ color: "var(--graph-text-3)" }}>More records point here than are listed.</div>}
    </div>
  );
}

/** One idle resource: what it is, the evidence, the action, and its estimated monthly saving. */
export function OpportunityRow({ o, first, onSelect }: { o: CostOpportunity; first: boolean; onSelect: (id: string) => void }) {
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(0, 1fr) auto",
        gap: 12,
        padding: "12px 18px",
        borderTop: first ? "none" : "1px solid var(--graph-border)",
      }}
    >
      <div style={{ minWidth: 0 }}>
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8, marginBottom: 4 }}>
          <Link
            to="/investigate/assets/$id"
            params={{ id: o.asset_id }}
            onClick={(e) => {
              if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
              e.preventDefault();
              onSelect(o.asset_id);
            }}
            style={{ fontSize: 12, fontWeight: 500, color: "var(--graph-text)", textDecoration: "none", overflowWrap: "anywhere" }}
          >
            {o.name || o.asset_id}
          </Link>
          <span style={{ fontSize: 10, color: "var(--graph-text-3)" }}>{REASON_LABEL[o.reason] ?? o.reason}</span>
        </div>
        <div style={{ fontSize: 11, color: "var(--graph-text-3)", lineHeight: 1.5 }}>
          {o.evidence} · {o.account_id || "account unknown"} · {o.region || "region unknown"} · owner{" "}
          {o.owner_known ? o.owner || "none named" : "unknown"} · env {o.environment}
        </div>
        <div style={{ fontSize: 11, color: "var(--graph-text-2)", marginTop: 2 }}>{o.action}</div>
        <DNSLink o={o} />
      </div>
      <div style={{ textAlign: "right", whiteSpace: "nowrap" }}>
        {o.priced && o.monthly_usd != null ? (
          <>
            <div style={{ fontFamily: "var(--font-mono)", fontSize: 14, fontWeight: 600, color: "var(--graph-amber)" }}>
              {usd(o.monthly_usd)}
              <span style={{ fontSize: 10, color: "var(--graph-text-3)", fontWeight: 400 }}>/mo</span>
            </div>
            <div style={{ fontSize: 10, color: "var(--graph-text-3)", maxWidth: 220, whiteSpace: "normal" }}>{o.price_basis}</div>
          </>
        ) : (
          <>
            <div style={{ fontSize: 12, color: "var(--graph-orange)" }}>not priced</div>
            <div style={{ fontSize: 10, color: "var(--graph-text-3)", maxWidth: 220, whiteSpace: "normal" }}>{o.not_priced_reason}</div>
          </>
        )}
      </div>
    </div>
  );
}
