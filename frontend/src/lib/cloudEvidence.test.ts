import { describe, expect, it } from "vitest";

import { type ComplianceCloud, staleCloudReason } from "./cloudEvidence";

const hoursAgo = (h: number) => new Date(Date.now() - h * 3600_000).toISOString();

function cloud(sc: Partial<ComplianceCloud["stale_connectors"][number]>): ComplianceCloud {
  return {
    provider: "aws", connectors: 1, has_inventory: true, evidence_as_of: hoursAgo(4), stale: true, excluded_regions: [],
    stale_connectors: [{
      id: "c1", name: "aws-main", reason: "partial_streak", partial_streak: 96, last_success_at: hoursAgo(4),
      latest_sync_failed: false, last_attempt_at: hoursAgo(4), note: "", ...sc,
    }],
  };
}

describe("staleCloudReason", () => {
  it("names a partial streak by its newest partial sync", () => {
    expect(staleCloudReason(cloud({}))).toBe("aws-main finished partial 96 syncs in a row (the latest 4h ago)");
  });

  // The latest sync failed: the failure leads, and the newest partial sync is
  // never called the latest.
  it("names a failed latest sync before the partial streak behind it", () => {
    const reason = staleCloudReason(cloud({
      latest_sync_failed: true, last_attempt_at: hoursAgo(1), note: "the sync's write phase exceeded its reserved window",
    }));
    expect(reason).toBe("aws-main's latest sync failed 1h ago: the sync's write phase exceeded its reserved window; " +
      "before that it finished partial 96 syncs in a row, the newest 4h ago");
    expect(reason).not.toContain("the latest 4h ago");
  });

  it("names a failed latest sync with no success in 24 hours", () => {
    expect(staleCloudReason(cloud({
      reason: "no_recent_success", last_success_at: hoursAgo(30), latest_sync_failed: true, last_attempt_at: hoursAgo(1), note: "AccessDenied",
    }))).toBe("aws-main's latest sync failed 1h ago: AccessDenied; it has not synced successfully in 24 hours (last success 1d ago)");
  });
});
