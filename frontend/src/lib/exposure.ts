import type { Asset } from "./api";

// What the asset API says about internet exposure. Only the backend's graded
// answer counts: an address or a load balancer scheme is not evidence of a path,
// and a missing answer is "unknown", never "not exposed".
export type ExposureTier = NonNullable<Asset["exposure_tier"]>;

// "unknown" has its own tone so a missing answer never looks like "none".
export type ExposureTone = "red" | "amber" | "muted" | "unknown";

// The words for each claim. The Assets list, the asset page header and the
// detail panel all name a tier with exposureView, so one asset never reads
// "possible" on its row and "internet-facing" on its page.
export const EXPOSURE_CONFIRMED_TITLE =
  "Internet-exposed (confirmed): the exposure rules confirmed a path from the internet to it";
export const EXPOSURE_POSSIBLE_TITLE =
  "Possibly internet-exposed: the rules found a path from the internet that may be open, but could not confirm it";

export function exposureView(tier: Asset["exposure_tier"] | string): { label: string; tone: ExposureTone; title: string } {
  switch (tier) {
    case "confirmed":
      return { label: "Internet-exposed", tone: "red", title: EXPOSURE_CONFIRMED_TITLE };
    case "possible":
      return { label: "Possibly internet-exposed", tone: "amber", title: EXPOSURE_POSSIBLE_TITLE };
    case "none":
      return { label: "Not internet-exposed", tone: "muted", title: "A completed exposure sweep found no internet entry point of its own; reach through a load balancer in front of it is the graph's internet reach" };
    default:
      return { label: "Exposure unknown", tone: "unknown", title: "Whether it is reachable from the internet is not measured" };
  }
}

// isExposureClaim is a tier that claims exposure, confirmed or possible.
export function isExposureClaim(tier: string | null | undefined): tier is "confirmed" | "possible" {
  return tier === "confirmed" || tier === "possible";
}

export type InternetReach = NonNullable<Asset["internet_reach"]>;

// ReachView is how the asset page states the graph's internet reach, in every
// state get_asset_context serves. exposure_tier grades only the asset's own
// entry point, so a node the graph reaches through a load balancer in front of
// it carries tier "none" and a reachable reach: the page must say both, never
// the muted "Not internet-exposed" alone.
export type ReachView = { label: string; tone: ExposureTone; summary: string };

// reachView is null only when no reach was served (no graph engine connected).
// The summary is the backend's sentence, the one get_asset_context returns.
export function reachView(reach: Asset["internet_reach"] | null | undefined): ReachView | null {
  if (!reach) return null;
  switch (reach.state) {
    case "reachable": {
      const hops = reach.hops ?? 0;
      const label = hops === 0 ? "Internet-reachable" : `Internet-reachable in ${hops} hop${hops === 1 ? "" : "s"} through the graph`;
      return { label, tone: "amber", summary: reach.summary };
    }
    case "not_reachable":
      return { label: "No internet path in the graph", tone: "muted", summary: reach.summary };
    default:
      return { label: "Reach not measured", tone: "unknown", summary: reach.summary };
  }
}

// exposureTierLabel names the tier chip. Tier "none" beside a reachable graph
// reach means no entry point of its own, not "not exposed".
export function exposureTierLabel(tier: Asset["exposure_tier"] | string, reach: Asset["internet_reach"] | null | undefined): string {
  if (tier === "none" && reach?.state === "reachable") return "No direct internet entry";
  return exposureView(tier).label;
}
