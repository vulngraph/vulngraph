import type { DriftEvent } from "./queries";

// A read of drift events: the server's page and whether it cut it.
export type DriftRead = { events: DriftEvent[]; truncated?: boolean } | undefined;

// The events the worst-change-first list ranks: the feed, plus each kind's
// own read when the feed was capped, so a change the cap left out can still
// lead. Duplicates (an event both reads hold) are kept once.
export function mergeDriftReads(feed: DriftRead, ...own: DriftRead[]): DriftEvent[] {
  const seen = new Set<string>();
  const out: DriftEvent[] = [];
  for (const read of [feed, ...own]) {
    for (const e of read?.events ?? []) {
      const key = `${e.kind}:${e.asset_id}:${e.detected_at}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(e);
    }
  }
  return out;
}
