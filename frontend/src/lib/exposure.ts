import type { Asset } from "./api";

// What the asset API says about internet exposure. Only the backend's graded
// answer counts: an address or a load balancer scheme is not evidence of a path,
// and a missing answer is "unknown", never "not exposed".
export type ExposureTier = NonNullable<Asset["exposure_tier"]>;

// "unknown" has its own tone so a missing answer never looks like "none".
export type ExposureTone = "red" | "amber" | "muted" | "unknown";

export function exposureView(tier: Asset["exposure_tier"]): { label: string; tone: ExposureTone } {
  switch (tier) {
    case "confirmed":
      return { label: "Internet-exposed (confirmed)", tone: "red" };
    case "possible":
      return { label: "Possibly internet-exposed", tone: "amber" };
    case "none":
      return { label: "Not internet-exposed", tone: "muted" };
    default:
      return { label: "Exposure unknown", tone: "unknown" };
  }
}
