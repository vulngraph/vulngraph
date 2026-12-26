import type { BlastDir } from "./locations";

// A blast radius of zero that is only a lower bound (the walk holds an AWS
// identity whose data-plane grants are not modelled) is no answer: "at least 0"
// reads as "touches nothing". Every surface words it as unmeasured, in the
// sentence the score factor (enrich/factor_text.go) and the finding page use.
export const BLAST_ZERO_FLOOR = "unmeasured: nothing modelled is reachable from it, but that is a lower bound";

// The same zero floor, worded for each walk the asset page offers.
const ZERO_FLOOR_BY_DIR: Record<BlastDir, string> = {
  attack: BLAST_ZERO_FLOOR,
  in: "unmeasured: nothing modelled reaches it, but that is a lower bound",
  both: "unmeasured: nothing modelled connects to it, but that is a lower bound",
};

// isZeroFloor is a zero that is only a lower bound.
export function isZeroFloor(count: number | undefined, lowerBound: boolean | undefined): boolean {
  return (count ?? 0) === 0 && !!lowerBound;
}

// blastHeadingCount is the count beside the asset page's walk heading: count
// is blastHeading's text for the walk. A floor reads "at least …"; a zero
// floor is no answer in any direction, so it reads unmeasured, never "at least
// 0". A zero that the internet reaches is not empty: the internet is named.
export function blastHeadingCount(
  dir: BlastDir,
  b: { reachable: number; lower_bound?: boolean; truncated?: boolean },
  count: string,
  internet = false,
): string {
  if (isZeroFloor(b.reachable, b.lower_bound) && !internet) return ZERO_FLOOR_BY_DIR[dir];
  return `${b.lower_bound || b.truncated ? "at least " : ""}${count}`;
}
