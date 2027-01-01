import { Link } from "@tanstack/react-router";
import { useAssetClaims } from "../lib/queries";
import { RELATION_LABEL, checkText, valueParts, type ClaimRelation } from "../lib/claims";
import { timeAgo } from "../lib/format";

const USE_LABEL = {
  answer: "answer",
  verify_first: "verify first",
  lead: "lead",
  withheld: "withheld",
} as const;

// AssetClaims shows the knowledge claims declared on one asset, read-only, with
// the label assistants get and the state of the latest recheck. Declaring and
// deleting happen in Settings.
export function AssetClaims({ assetId }: { assetId: string }) {
  const q = useAssetClaims(assetId);
  const rows = q.data?.pages.flatMap((p) => p.items);
  return (
    <div className="flex flex-col gap-2">
      {q.isLoading && <span className="text-[11px] text-text-3">Loading claims…</span>}
      {q.error && (
        <span role="alert" className="text-[11px] text-red">
          Could not load claims: {(q.error as Error).message}
        </span>
      )}
      {rows && rows.length === 0 && <span className="text-[11px] text-text-3">No claims declared.</span>}
      {rows && rows.length > 0 && (
        <ul className="flex flex-col gap-2">
          {rows.map((n) => {
            const check = checkText(n, (iso) => timeAgo(iso, "ago"));
            return (
              <li key={n.id} className="rounded-lg border border-border-subtle bg-surface p-2.5 text-[12px] text-text-2">
                <span className="font-medium text-text">{RELATION_LABEL[n.relation as ClaimRelation] ?? n.relation}</span>{" "}
                {valueParts(n).map((p) => p.text).join(" ")}
                <div className="mt-1 text-[11px] text-text-3">
                  {n.use && <span>use: {USE_LABEL[n.use]}</span>}
                  {check && <span> · {check}</span>}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {q.hasNextPage && (
        <button onClick={() => q.fetchNextPage()} disabled={q.isFetchingNextPage} className="self-start text-[11px] text-text-2 hover:text-teal">
          More claims exist. Load more
        </button>
      )}
      <Link to="/settings" search={{ sub: "knowledge" } as Record<string, string>} className="text-[11px] text-teal hover:underline">
        Knowledge & Skills settings →
      </Link>
    </div>
  );
}
