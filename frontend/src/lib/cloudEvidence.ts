import type { ComplianceCoverage } from "./api";
import { timeAgo } from "./format";

export type ComplianceCloud = ComplianceCoverage["clouds"][number];

// noteOf is a connector's sync note (what it could not read), bounded.
function noteOf(note: string | undefined): string {
  if (!note) return "";
  return `: ${note.length > 300 ? `${note.slice(0, 300)}…` : note}`;
}

// staleCloudReason says why one stale cloud's evidence cannot vouch for a
// pass: each connector behind it and why (a partial streak, no recent
// success, never synced), or the cloud-level reason. last_success_at is the
// newest sync that finished without error, partial ones included, so under a
// partial streak it is the newest partial sync: it is never called a success.
// When the latest sync failed, that failure leads and last_success_at is
// named as the older sync it is, never as the latest.
export function staleCloudReason(c: ComplianceCloud): string {
  const parts = (c.stale_connectors ?? []).map((sc) => {
    const last = sc.last_success_at ? `last success ${timeAgo(sc.last_success_at)}` : "no successful sync yet";
    const name = sc.name || sc.id;
    if (sc.latest_sync_failed) {
      const when = sc.last_attempt_at ? ` ${timeAgo(sc.last_attempt_at)}` : "";
      const before = sc.reason === "partial_streak"
        ? `; before that it finished partial ${sc.partial_streak} syncs in a row, the newest ${sc.last_success_at ? timeAgo(sc.last_success_at) : "at an unknown time"}`
        : sc.reason === "no_recent_success" ? `; it has not synced successfully in 24 hours (${last})` : `; ${last}`;
      return `${name}'s latest sync failed${when}${noteOf(sc.note)}${before}`;
    }
    switch (sc.reason) {
      case "partial_streak": {
        const latest = sc.last_success_at ? ` (the latest ${timeAgo(sc.last_success_at)})` : "";
        return `${name} finished partial ${sc.partial_streak} syncs in a row${latest}${noteOf(sc.note)}`;
      }
      case "no_recent_success":
        return `${name} has not synced successfully in 24 hours (${last})`;
      default:
        return `${name} has not synced successfully yet`;
    }
  });
  if (c.stale_reason === "no_connector") parts.push("no enabled connector refreshes its inventory");
  if (c.stale_reason === "no_inventory") parts.push("its connector has produced no inventory");
  return parts.length > 0 ? parts.join("; ") : "its connectors cannot vouch for the inventory";
}

// excludedRegionsText names the regions a cloud's connectors leave out as a
// known coverage gap, or "" when there are none. A cloud that passes controls
// over the rest must never read as wholly assessed.
export function excludedRegionsText(c: ComplianceCloud): string {
  const regions = c.excluded_regions ?? [];
  if (regions.length === 0) return "";
  const parts = regions.map((r) => {
    const why = r.reason === "unreachable"
      ? "unreachable from the collector's network, never read"
      : "excluded by an admin; inventory read there before is last known and fails no control";
    return `${r.region} (${why}; ${r.connector_name || r.connector_id})`;
  });
  return `not assessed in ${parts.join(", ")}`;
}

// staleCloudsNotice is the banner for stale clouds. Staleness only withholds a
// pass: a control with a failing live finding still reads failing, so the
// notice never says such controls are not assessed.
export function staleCloudsNotice(clouds: ComplianceCloud[]): string {
  const stale = clouds.filter((c) => c.stale);
  if (stale.length === 0) return "";
  const why = stale.map((c) => `${c.provider}: ${staleCloudReason(c)}`).join(". ");
  return `Evidence is stale for ${stale.map((c) => c.provider).join(", ")}. ${why}. ` +
    `Until it syncs fully, a control that reads it cannot pass: with no failing finding it shows not assessed or partial; one failing on a live finding still shows failing.`;
}
