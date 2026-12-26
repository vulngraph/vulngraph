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

// reachNotMeasured is the backend's sentence when the graph could not measure
// the asset's internet reach, or null. exposure_tier grades only the asset's
// own entry point, so "Not internet-exposed" beside a reach the graph could not
// measure must say so; the sentence is the one get_asset_context returns.
export function reachNotMeasured(reach: Asset["internet_reach"] | null | undefined): string | null {
  return reach?.state === "not_measured" ? reach.summary : null;
}
