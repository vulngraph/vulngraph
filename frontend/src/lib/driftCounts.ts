import type { DriftEvent } from "./queries";

export type DriftKind = DriftEvent["kind"];

export const DRIFT_KINDS: DriftKind[] = ["new_asset", "changed", "new_exposure", "removed_exposure"];

// A read of drift events: the server's page and whether it cut it.
export type DriftRead = { events: DriftEvent[]; truncated?: boolean } | undefined;

// The count one kind shows. A capped unfiltered feed fills with whichever kind
// is most numerous (a burst of first sightings), so a kind missing from it is
// not counted as none: its count comes from its own read. Unknown while that
// read is missing (loading or failed); at_least when it was cut too.
export type KindCount = { known: false } | { known: true; n: number; atLeast: boolean };

export function driftKindCount(kind: DriftKind, feed: DriftRead, feedCapped: boolean, own: DriftRead): KindCount {
  if (!feedCapped) {
    return { known: true, n: (feed?.events ?? []).filter((e) => e.kind === kind).length, atLeast: false };
  }
  if (!own) return { known: false };
  return { known: true, n: own.events.length, atLeast: Boolean(own.truncated) };
}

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
