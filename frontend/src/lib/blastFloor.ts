// A blast radius of zero that is only a lower bound (the walk holds an AWS
// identity whose data-plane grants are not modelled) is no answer: "at least 0"
// reads as "touches nothing". Every surface words it as unmeasured, in the
// sentence the score factor (enrich/factor_text.go) and the finding page use.
export const BLAST_ZERO_FLOOR = "unmeasured: nothing modelled is reachable from it, but that is a lower bound";

// isZeroFloor is a zero that is only a lower bound.
export function isZeroFloor(count: number | undefined, lowerBound: boolean | undefined): boolean {
  return (count ?? 0) === 0 && !!lowerBound;
}
