import type { AssetChange } from "../lib/queries";
import { formatDateTime, timeAgo as timeAgoBase } from "../lib/format";
import { changeFieldLabel, isFirstRecorded, isHistoryGap, jsonFieldDiff } from "../lib/assetMetadata";

const timeAgo = (iso?: string) => timeAgoBase(iso, "compact");

// Row rendering shared by AssetDetail.tsx's full-page "Change history" section
// and AssetDetailPanel.tsx's "Change history" disclosure — same per-field drift
// rows, each caller owns its own heading/collapse chrome. A change between two
// JSON documents shows the fields that differ, not the two documents.
export function AssetChangeRows({ changes }: { changes: AssetChange[] }) {
  return (
    <div className="space-y-px">
      {changes.map((c, i) => {
        if (isHistoryGap(c)) {
          return (
            <div key={i} className="flex items-start gap-3 rounded border border-amber/40 bg-surface px-3 py-2 text-[11px]">
              <span className="shrink-0 rounded bg-amber/10 px-1.5 py-0.5 font-medium text-amber">changes not recorded</span>
              <span className="min-w-0 flex-1 text-text-2">
                {c.new_value || "This sweep's changes to the asset were not recorded."} Older rows may no longer be current.
              </span>
              <span className="shrink-0 text-text-3" title={formatDateTime(c.changed_at)}>{timeAgo(c.changed_at)}</span>
            </div>
          );
        }
        const leaves = jsonFieldDiff(c.old_value, c.new_value);
        return (
          <div key={i} className="flex items-start gap-3 rounded border border-border-subtle/50 bg-surface px-3 py-2">
            <span className="max-w-[40%] shrink-0 truncate rounded border border-border-subtle px-1.5 py-0.5 text-[11px] text-text-2" title={c.field}>
              {changeFieldLabel(c.field)}
            </span>
            {isFirstRecorded(c) ? (
              <div className="flex min-w-0 flex-1 items-center gap-2 text-[11px]">
                <span className="shrink-0 rounded bg-surface-3 px-1.5 py-0.5 text-text-3"
                  title="Not recorded by an earlier sync: either new on the resource or newly collected">
                  first recorded
                </span>
                <span className="truncate text-text" title={c.new_value}>{c.new_value}</span>
              </div>
            ) : leaves ? (
              <ul className="min-w-0 flex-1 space-y-0.5 text-[11px]">
                {leaves.map((l) => (
                  <li key={l.path} className="flex min-w-0 items-center gap-2">
                    <span className="min-w-0 max-w-[50%] font-mono text-text-2 wrap-anywhere">{l.path}</span>
                    <ChangeValues oldValue={l.old} newValue={l.new} />
                  </li>
                ))}
              </ul>
            ) : (
              <div className="flex min-w-0 flex-1 items-center gap-2 text-[11px]">
                <ChangeValues oldValue={c.old_value} newValue={c.new_value} />
              </div>
            )}
            <span className="shrink-0 text-[11px] text-text-3" title={formatDateTime(c.changed_at)}>{timeAgo(c.changed_at)}</span>
          </div>
        );
      })}
    </div>
  );
}

function ChangeValues({ oldValue, newValue }: { oldValue: string; newValue: string }) {
  return (
    <>
      <span className="truncate text-text-3 line-through" title={oldValue}>{oldValue || "∅"}</span>
      <span className="shrink-0 text-text-3">→</span>
      <span className="truncate text-text" title={newValue}>{newValue || "∅"}</span>
    </>
  );
}
