import type { QueueItem } from "../lib/api";
import { useState } from "react";
import { openChat, truncateChatText } from "../lib/assistant";
import { getRiskBand, QueueCard, RiskScoreBandBadge, family } from "./queue";

export function campaignSubject(item: QueueItem): string {
  const pkg = item.title.match(/\bCVE-\d{4}-\d+\s+in\s+([^\s,;:()]+)/i)?.[1];
  if (pkg) return pkg;
  const titleFamily = family(item.title);
  if (titleFamily !== item.title) return titleFamily;
  return item.check_id || item.title || item.cluster_key;
}

export function CampaignCards({ items, isAdmin, incomplete }: { items: QueueItem[]; isAdmin: boolean; incomplete: boolean }) {
  const groups = new Map<string, QueueItem[]>();
  for (const item of items) {
    const subject = campaignSubject(item);
    const key = subject.toLowerCase();
    groups.set(key, [...(groups.get(key) ?? []), item]);
  }
  return <div className="space-y-3">{[...groups.values()].map((group) => <Campaign key={group[0].cluster_key} group={group} isAdmin={isAdmin} incomplete={incomplete} />)}</div>;
}

function Campaign({ group, isAdmin, incomplete }: { group: QueueItem[]; isAdmin: boolean; incomplete: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const subject = campaignSubject(group[0]);
  const scored = group.filter((item) => getRiskBand(item) !== "unscored");
  const worst = scored.reduce<QueueItem | undefined>((a, b) => !a || b.worst_score > a.worst_score ? b : a, undefined);
  const resources = group.reduce((n, item) => n + item.resources, 0);
  function ask() {
    openChat({
      subject: `Campaign: ${truncateChatText(subject, 150)}`,
      facts: [`${group.length} clusters; verdicts apply to individual clusters.`, `Clusters: ${truncateChatText(group.map((q) => `${q.cluster_key}: ${q.title}`).join("; "), 2000)}`],
      question: "Review these related clusters and their individual plans.",
      context: `campaign:${truncateChatText(subject, 150)}`,
    });
  }
  return <section className="rounded-xl border border-border-subtle bg-surface-2 p-3">
    <div className="flex flex-wrap items-center gap-2">
      <h3 className="min-w-0 flex-1 text-sm font-medium text-text wrap-anywhere">{subject} ({group.length} clusters · {resources} resource appearances)</h3>
      <RiskScoreBandBadge score={worst?.worst_score ?? 0} band={worst?.worst_band} />
      <button type="button" onClick={ask} className="rounded border border-teal/30 px-2 py-1 text-[11px] text-teal">Ask AI</button>
    </div>
    <p className="mt-1 text-[11px] text-text-3">Resource counts are summed across clusters and may overlap.{group.length !== scored.length ? " Some clusters are unscored; the maximum is incomplete." : ""}{incomplete ? " This scan window may omit clusters." : ""}</p>
    <details className="mt-2" onToggle={(e) => setExpanded(e.currentTarget.open)}><summary className="cursor-pointer text-[11px] text-teal">Show clusters</summary>{expanded && <div className="mt-2 space-y-2">{group.map((item) => <QueueCard key={item.cluster_key} item={item} isAdmin={isAdmin} />)}</div>}</details>
  </section>;
}
