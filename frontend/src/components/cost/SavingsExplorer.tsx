import { useState } from "react";
import { X } from "lucide-react";
import type { CostOpportunities } from "../../lib/api";
import { errorMessage } from "../../lib/api";
import { downloadCSV, toCSV } from "../../lib/csv";
import { fetchAllSavings, useCostSavingsPages, DEFAULT_SAVINGS_FILTER, type SavingsFilter } from "../../lib/queries";
import { card, OpportunityRow, REASON_LABEL, usd } from "./CostSpend";

// The "what you could save" list at any size: grouped totals first (computed
// by the server over every matching item, not the loaded pages), then the
// matching items in pages of 50, sorted by estimated monthly saving. Clicking
// a group narrows the list to it; the filters, sort and grouping are the same
// arguments MCP get_cost_summary takes.

type GroupBy = NonNullable<SavingsFilter["group_by"]>;
type FilterKey = "category" | "reason" | "account_id" | "region" | "type" | "dns_dangling";

const GROUPS: Array<{ by: GroupBy; label: string; filter: FilterKey }> = [
  { by: "category", label: "Category", filter: "category" },
  { by: "account", label: "Account", filter: "account_id" },
  { by: "region", label: "Region", filter: "region" },
  { by: "type", label: "Type", filter: "type" },
  { by: "reason", label: "Reason", filter: "reason" },
];

const FILTER_LABEL: Record<FilterKey, string> = {
  category: "category",
  reason: "reason",
  account_id: "account",
  region: "region",
  type: "type",
  dns_dangling: "DNS still points here",
};

const CATEGORY_LABEL: Record<string, string> = {
  hygiene: "Hygiene: orphaned or forgotten",
};

function groupLabel(by: GroupBy, key: string): string {
  if (key === "unknown") return `${by} unknown`;
  if (by === "category") return CATEGORY_LABEL[key] ?? key;
  if (by === "reason") return REASON_LABEL[key] ?? key;
  return key;
}

/** A dollar figure as it may be stated: unknown, a floor ("≥") or exact. */
function amount(v: number | undefined, floor: boolean): string {
  if (v == null) return "unknown";
  return `${floor ? "≥ " : ""}${usd(v)}/mo`;
}

/** A count as it may be stated: a floor when the read was truncated. */
function countOf(n: number, truncated: boolean): string {
  return truncated ? `at least ${n.toLocaleString("en-US")}` : n.toLocaleString("en-US");
}

const pill = (active: boolean) =>
  ({
    fontSize: 11,
    padding: "3px 9px",
    borderRadius: 999,
    border: `1px solid ${active ? "var(--graph-teal)" : "var(--graph-border)"}`,
    background: active ? "rgba(13,148,136,0.12)" : "transparent",
    color: active ? "var(--graph-text)" : "var(--graph-text-2)",
    cursor: "pointer",
  }) as const;

const note = { padding: "10px 18px", fontSize: 11, color: "var(--graph-text-3)", borderTop: "1px solid var(--graph-border)" } as const;

function notesFor(s: CostOpportunities): string[] {
  return [
    s.stale > 0 ? `${s.stale} more idle resources were last seen over 48 hours ago and may be gone; they are not listed or priced.` : "",
    s.unassessed > 0
      ? `${s.unassessed} more resources could not be assessed: a fact their verdict needs (their account and region's volumes, instances or AMIs, a load balancer's listeners or target registrations, a snapshot's source volume, an instance's stop time) was not read.`
      : "",
    s.unread_types.length > 0
      ? `No ${s.unread_types.join(" or ")} inventory was seen in the last 48 hours, so its waste is unknown, not zero.`
      : "",
    s.truncated
      ? `More idle resources exist than the ${s.read_limit} read: every count and total here is a floor.`
      : "",
  ].filter(Boolean);
}

export function SavingsExplorer({ onSelect }: { onSelect: (id: string) => void }) {
  const [filter, setFilter] = useState<SavingsFilter>(DEFAULT_SAVINGS_FILTER);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const q = useCostSavingsPages(filter);

  if (q.isError) {
    return (
      <div style={{ ...card, marginBottom: 28, fontSize: 12, color: "var(--graph-text-3)" }}>
        The savings read failed. This is an error, not a clean bill.
      </div>
    );
  }
  const pages = q.data?.pages ?? [];
  const first = pages[0];
  if (!first) return <div style={{ fontSize: 12, color: "var(--graph-text-3)", marginBottom: 28 }}>Loading savings…</div>;

  const items = pages.flatMap((p) => p.items);
  const groupBy = filter.group_by ?? "category";
  const groupDef = GROUPS.find((g) => g.by === groupBy) ?? GROUPS[0];
  const active = (Object.keys(FILTER_LABEL) as FilterKey[]).filter((k) => filter[k]);

  const exportCSV = async () => {
    setExporting(true);
    setExportError(null);
    try {
      const all = await fetchAllSavings(filter);
      const header = ["asset_id", "name", "category", "reason", "type", "account_id", "region", "monthly_usd", "price_basis", "not_priced_reason", "owner", "environment", "evidence", "action", "dns_records"];
      const rows = all.items.map((o) => [
        o.asset_id, o.name, o.category, o.reason, o.type, o.account_id, o.region, o.monthly_usd,
        o.price_basis, o.not_priced_reason, o.owner_known ? o.owner : "unknown", o.environment, o.evidence, o.action,
        o.dns_known ? (o.dns_records ?? []).map((r) => r.name || r.record_id).join(" ") : "unknown",
      ]);
      downloadCSV("idle-savings.csv", toCSV(header, rows));
    } catch (e) {
      setExportError(errorMessage(e, "The export failed."));
    } finally {
      setExporting(false);
    }
  };

  return (
    <div style={{ marginBottom: 28 }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6, marginBottom: 10 }}>
        <span style={{ fontSize: 11, color: "var(--graph-text-3)", marginRight: 2 }}>Group by</span>
        {GROUPS.map((g) => (
          <button key={g.by} type="button" style={pill(g.by === groupBy)} aria-pressed={g.by === groupBy} onClick={() => setFilter({ ...filter, group_by: g.by })}>
            {g.label}
          </button>
        ))}
        <label style={{ fontSize: 11, color: "var(--graph-text-3)", marginLeft: 10 }}>
          Sort{" "}
          <select
            aria-label="Sort savings"
            value={filter.sort ?? "saving_desc"}
            onChange={(e) => setFilter({ ...filter, sort: e.target.value as SavingsFilter["sort"] })}
            style={{ fontSize: 11, background: "var(--graph-surface-2)", color: "var(--graph-text)", border: "1px solid var(--graph-border)", borderRadius: 6 }}
          >
            <option value="saving_desc">Largest saving first</option>
            <option value="saving_asc">Smallest saving first</option>
          </select>
        </label>
        <label style={{ fontSize: 11, color: "var(--graph-text-3)", marginLeft: 10 }}>
          DNS{" "}
          <select
            aria-label="DNS filter"
            value={filter.dns_dangling ?? ""}
            onChange={(e) => setFilter({ ...filter, dns_dangling: (e.target.value || undefined) as SavingsFilter["dns_dangling"] })}
            style={{ fontSize: 11, background: "var(--graph-surface-2)", color: "var(--graph-text)", border: "1px solid var(--graph-border)", borderRadius: 6 }}
          >
            <option value="">Any</option>
            <option value="true">DNS still points here</option>
            <option value="false">No record in the collected DNS zones points here</option>
          </select>
        </label>
        <button type="button" style={{ ...pill(false), marginLeft: "auto" }} onClick={exportCSV} disabled={exporting || first.items_total === 0}>
          {exporting ? "Exporting…" : "Export CSV"}
        </button>
      </div>

      {active.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
          {active.map((k) => (
            <button
              key={k}
              type="button"
              style={pill(true)}
              aria-label={`Remove ${FILTER_LABEL[k]} filter`}
              onClick={() => setFilter({ ...filter, [k]: undefined })}
            >
              {FILTER_LABEL[k]}: {filter[k]} <X style={{ width: 10, height: 10, verticalAlign: "middle" }} />
            </button>
          ))}
        </div>
      )}
      {exportError && <div style={{ fontSize: 11, color: "var(--graph-orange)", marginBottom: 8 }}>{exportError}</div>}

      <div style={{ ...card, padding: 0, overflow: "hidden", marginBottom: 12 }}>
        <div style={{ padding: "10px 18px", fontSize: 12, color: "var(--graph-text-2)", borderBottom: "1px solid var(--graph-border)" }}>
          <strong>{countOf(first.items_total, first.truncated)}</strong> idle {first.items_total === 1 ? "resource" : "resources"}
          {active.length > 0 ? " matching" : ""} · <strong>{amount(first.matched_monthly_usd, first.matched_monthly_is_floor)}</strong>
          {active.length > 0 ? ` of ${amount(first.monthly_usd, first.monthly_is_floor)} in all` : ""}
        </div>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
          <thead>
            <tr style={{ color: "var(--graph-text-3)", fontSize: 10, textTransform: "uppercase", letterSpacing: "0.06em" }}>
              <th style={{ textAlign: "left", padding: "8px 18px", fontWeight: 600 }}>{groupDef.label}</th>
              <th style={{ textAlign: "right", padding: "8px 12px", fontWeight: 600 }}>Resources</th>
              <th style={{ textAlign: "right", padding: "8px 18px", fontWeight: 600 }}>Estimated saving</th>
            </tr>
          </thead>
          <tbody>
            {(first.groups ?? []).map((g) => {
              const canFilter = g.key !== "unknown";
              return (
                <tr key={g.key} style={{ borderTop: "1px solid var(--graph-border)" }}>
                  <td style={{ padding: "8px 18px" }}>
                    {canFilter ? (
                      <button
                        type="button"
                        onClick={() => setFilter({ ...filter, [groupDef.filter]: g.key })}
                        style={{ background: "none", border: "none", padding: 0, color: "var(--graph-text)", cursor: "pointer", textAlign: "left", overflowWrap: "anywhere" }}
                        title={`Show only ${groupLabel(groupBy, g.key)}`}
                      >
                        {groupLabel(groupBy, g.key)}
                      </button>
                    ) : (
                      <span style={{ color: "var(--graph-text-3)" }}>{groupLabel(groupBy, g.key)}</span>
                    )}
                  </td>
                  <td style={{ padding: "8px 12px", textAlign: "right", fontFamily: "var(--font-mono)" }}>
                    {countOf(g.count, first.truncated)}
                    {g.not_priced > 0 ? <span style={{ color: "var(--graph-text-3)" }}> ({g.not_priced} not priced)</span> : null}
                  </td>
                  <td style={{ padding: "8px 18px", textAlign: "right", fontFamily: "var(--font-mono)", color: "var(--graph-amber)" }}>
                    {amount(g.monthly_usd, g.monthly_is_floor)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div style={{ ...card, padding: 0, overflow: "hidden", opacity: q.isPlaceholderData ? 0.6 : 1 }}>
        {items.length === 0 && (
          <div style={{ padding: "12px 18px", fontSize: 12, color: "var(--graph-text-3)" }}>
            {active.length > 0
              ? "No idle resource matches these filters."
              : "No current idle resource of the shapes Vulngraph assesses: unattached EBS volumes, unassociated Elastic IPs, snapshots of deleted volumes, unused AMIs, load balancers with no targets and long-stopped instances. Not assessed: idle NAT gateways (not collected; they need ec2:DescribeNatGateways), ECR and S3 storage (image and object sizes are not collected), and oversized resources (no utilisation data)."}
          </div>
        )}
        {items.map((o, i) => (
          <OpportunityRow key={o.asset_id} o={o} first={i === 0} onSelect={onSelect} />
        ))}
        {items.length > 0 && (
          <div style={{ ...note, display: "flex", alignItems: "center", gap: 10 }}>
            <span>
              Showing {items.length.toLocaleString("en-US")} of {countOf(first.items_total, first.truncated)}
            </span>
            {q.hasNextPage && (
              <button type="button" style={pill(false)} onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
                {q.isFetchingNextPage ? "Loading…" : "Load more"}
              </button>
            )}
          </div>
        )}
        {notesFor(first).map((n) => (
          <div key={n} style={note}>
            {n}
          </div>
        ))}
      </div>
    </div>
  );
}
