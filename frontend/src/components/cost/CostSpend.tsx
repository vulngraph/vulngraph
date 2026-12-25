import { useState } from "react";
import { Link } from "@tanstack/react-router";
import type { CostOpportunities, CostOpportunity, CostSpendSummary } from "../../lib/api";
import { timeAgo } from "../../lib/format";

// Presentation of the Cost page's two dollar sections. Every figure carries
// its kind (actual: billed by AWS; estimated: inventory priced at list
// prices), its unit, its period and its source. Missing data renders as
// "not priced" or "no data", never as $0.

export type SpendAccount = CostSpendSummary["accounts"][number];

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

export function KindBadge({ kind }: { kind: "actual" | "estimated" }) {
  const actual = kind === "actual";
  return (
    <span
      title={actual ? "Billed by AWS, read from Cost Explorer" : "Vulngraph's estimate from inventory and list prices, not a bill"}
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

const card = {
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

/** The headline row: billed spend, its weekly trend, estimated savings, and the at-risk count. */
export function CostHeadline({
  spend,
  spendError,
  savings,
  savingsError,
  accountsTotal,
  atRisk,
}: {
  spend?: CostSpendSummary;
  spendError: boolean;
  savings?: CostOpportunities;
  savingsError: boolean;
  accountsTotal: number;
  atRisk: { value: string; line: string };
}) {
  const week = spend?.week;
  const pct =
    week?.known && week.prior_7d_usd > 0 ? ((week.last_7d_usd - week.prior_7d_usd) / week.prior_7d_usd) * 100 : null;
  return (
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12, marginBottom: 28 }}>
      <StatCard
        label="Billed spend, 30 days"
        kind="actual"
        value={spendError ? "unknown" : spend?.collected && spend.total_usd != null ? usd(spend.total_usd) : "unknown"}
        muted={!spend?.collected}
        lines={
          spendError
            ? ["The spend summary failed to load: this is an error, not $0."]
            : spend?.collected
              ? [
                  `${shortDate(spend.window_start)} to ${shortDate(spend.window_end)} · USD, unblended, usage only`,
                  `${spend.accounts_priced} of ${accountsTotal} AWS accounts priced${
                    accountsTotal > spend.accounts_priced ? ` · ${accountsTotal - spend.accounts_priced} not priced` : ""
                  }`,
                  `AWS Cost Explorer · collected ${timeAgo(spend.last_collected_at)}`,
                ]
              : ["No billed spend is stored for any account. See billing collection below."]
        }
      />
      <StatCard
        label="Last 7 days vs prior 7"
        kind="actual"
        value={pct == null ? "n/a" : `${pct >= 0 ? "+" : ""}${pct.toFixed(1)}%`}
        muted={pct == null}
        lines={
          week?.known
            ? [
                `${usd(week.last_7d_usd)} (${shortDate(week.last_7d_start)} to ${shortDate(week.last_7d_end)})`,
                `vs ${usd(week.prior_7d_usd)} (${shortDate(week.prior_7d_start)} to ${shortDate(week.prior_7d_end)})`,
                "Complete days only; the newest day is still being finalised by AWS",
              ]
            : [week?.reason ? `Not comparable: ${week.reason}.` : "Not comparable: no billed spend is stored."]
        }
      />
      <StatCard
        label="Idle spend you could save"
        kind="estimated"
        value={savingsError || !savings ? "unknown" : `${usd(savings.monthly_usd)}/mo`}
        muted={savingsError || !savings}
        lines={
          savingsError || !savings
            ? ["The savings read failed: this is an error, not $0."]
            : [
                `${savings.priced} priced idle ${savings.priced === 1 ? "resource" : "resources"}${
                  savings.not_priced ? ` · ${savings.not_priced} not priced` : ""
                }${savings.stale ? ` · ${savings.stale} unconfirmed` : ""}${savings.truncated ? " · list truncated, a floor" : ""}`,
                "Inventory at the last sync, priced at AWS us-east-1 list prices",
              ]
        }
      />
      <StatCard label="Billed resources at risk" value={atRisk.value} lines={[atRisk.line, "A count from findings; no per-resource dollar figure exists"]} />
    </div>
  );
}

/** Daily billed spend as bars. A day nobody reported is drawn as a gap labelled "no data". */
export function DailySpendChart({ spend, accountsPriced }: { spend: CostSpendSummary; accountsPriced: number }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...spend.daily.map((d) => d.cost_usd));
  const shown = hover != null ? spend.daily[hover] : undefined;
  return (
    <div style={{ ...card, marginBottom: 28 }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "baseline", gap: 8, marginBottom: 12 }}>
        <span style={{ fontSize: 12, fontWeight: 600, color: "var(--graph-text)" }}>Billed spend per day</span>
        <KindBadge kind="actual" />
        <span style={{ fontSize: 11, color: "var(--graph-text-3)", marginLeft: "auto" }}>
          {shown
            ? shown.accounts_reporting === 0
              ? `${shortDate(shown.date)}: no data from any account`
              : `${shortDate(shown.date)}: ${usd(shown.cost_usd)} from ${shown.accounts_reporting} of ${accountsPriced} accounts${
                  shown.date === spend.provisional_date ? " (provisional)" : ""
                }`
            : `USD per day · peak ${usd(max)}`}
        </span>
      </div>
      <div
        role="img"
        aria-label={`Daily billed spend from ${spend.window_start} to ${spend.window_end}`}
        style={{ display: "flex", alignItems: "flex-end", gap: 2, height: 120 }}
        onMouseLeave={() => setHover(null)}
      >
        {spend.daily.map((d, i) => {
          const noData = d.accounts_reporting === 0;
          const partial = !noData && d.accounts_reporting < accountsPriced;
          const provisional = d.date === spend.provisional_date;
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
                    : provisional || partial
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
        Lighter bars: the newest day (AWS is still finalising it) or a day not every account reported. Hatched: no data.
      </div>
    </div>
  );
}

const TOP_SERVICES = 10;

/** Where billed spend goes, by AWS service. */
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

/** Where billed spend goes, by account. An account with nothing stored is listed as not priced. */
export function AccountBreakdown({
  accounts,
  total,
  name,
  outcomeCopy,
}: {
  accounts: SpendAccount[];
  total: number;
  name: (a: SpendAccount) => string;
  outcomeCopy: (outcome: string) => string;
}) {
  return (
    <div style={card}>
      <BreakdownTitle title="By account" note="30 days, USD" />
      {accounts.map((a) =>
        a.priced && a.cost_usd != null ? (
          <ShareRow
            key={a.connector_id}
            label={name(a)}
            value={a.cost_usd}
            share={total > 0 ? a.cost_usd / total : 0}
            change={a.days_reported < 30 ? `${a.days_reported} days` : undefined}
            changeTitle="Days with stored spend in the window; missing days are not counted as $0"
          />
        ) : (
          <div key={a.connector_id} style={{ padding: "7px 0", borderTop: "1px solid var(--graph-border)", fontSize: 11 }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span style={{ color: "var(--graph-text-2)", fontFamily: "var(--font-mono)", overflow: "hidden", textOverflow: "ellipsis" }}>
                {name(a)}
              </span>
              <span style={{ color: "var(--graph-orange)", whiteSpace: "nowrap" }}>not priced</span>
            </div>
            <div style={{ color: "var(--graph-text-3)", marginTop: 2 }}>{outcomeCopy(a.outcome)}</div>
          </div>
        ),
      )}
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
  value,
  share,
  change,
  changeTitle,
}: {
  label: string;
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
      <div style={{ height: 3, background: "var(--graph-surface-3)", borderRadius: 2, marginTop: 5, overflow: "hidden" }}>
        <div style={{ height: "100%", width: `${Math.max(1, share * 100)}%`, background: "var(--graph-teal)", borderRadius: 2 }} />
      </div>
    </div>
  );
}

const REASON_LABEL: Record<string, string> = {
  unattached_volume: "Unattached EBS volume",
  unassociated_ip: "Unassociated Elastic IP",
};

/** Ranked idle resources with an estimated monthly saving, the evidence and the action. */
export function OpportunityList({
  savings,
  onSelect,
}: {
  savings: CostOpportunities;
  onSelect: (id: string) => void;
}) {
  if (savings.items.length === 0) {
    return (
      <div style={{ ...card, fontSize: 12, color: "var(--graph-text-3)", marginBottom: 28 }}>
        The inventory holds no unattached EBS volume and no unassociated Elastic IP. These are the only idle shapes
        Vulngraph prices today; other waste (oversized or stopped instances, old snapshots) is not assessed.
      </div>
    );
  }
  return (
    <div style={{ ...card, padding: 0, overflow: "hidden", marginBottom: 28 }}>
      {savings.items.map((o, i) => (
        <OpportunityRow key={o.asset_id} o={o} first={i === 0} onSelect={onSelect} />
      ))}
      {savings.truncated && (
        <div style={{ padding: "10px 18px", fontSize: 11, color: "var(--graph-text-3)", borderTop: "1px solid var(--graph-border)" }}>
          More idle resources exist than were read; the total is a floor.
        </div>
      )}
    </div>
  );
}

function OpportunityRow({ o, first, onSelect }: { o: CostOpportunity; first: boolean; onSelect: (id: string) => void }) {
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(0, 1fr) auto",
        gap: 12,
        padding: "12px 18px",
        borderTop: first ? "none" : "1px solid var(--graph-border)",
        opacity: o.stale ? 0.65 : 1,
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
          {o.stale && (
            <span style={{ fontSize: 10, color: "var(--graph-orange)" }} title="Last seen over 48 hours ago; not counted in the total">
              unconfirmed, last seen {timeAgo(o.last_seen)}
            </span>
          )}
        </div>
        <div style={{ fontSize: 11, color: "var(--graph-text-3)", lineHeight: 1.5 }}>
          {o.evidence} · {o.account_id || "account unknown"} · {o.region || "region unknown"} · owner{" "}
          {o.owner_known ? o.owner || "none named" : "unknown"} · env {o.environment}
        </div>
        <div style={{ fontSize: 11, color: "var(--graph-text-2)", marginTop: 2 }}>{o.action}</div>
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
