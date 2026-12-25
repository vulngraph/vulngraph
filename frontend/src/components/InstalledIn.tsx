import { Link } from "@tanstack/react-router";
import { useAssetLocations } from "../lib/queries";
import type { InstalledImage } from "../lib/api";
import { digest12, imageLabel, installedSummary, runningLabel } from "../lib/locations";
import { ErrorNote, Loading } from "./ui";

type ImageOwner = InstalledImage["owners"][number];

// provenanceLabel says in words how a repository was linked to an image.
export function provenanceLabel(o: ImageOwner): string {
  switch (o.provenance) {
    case "build_push": return "a workflow in the repository pushes this image";
    case "compose_build": return "a compose file in the repository builds this image";
    case "image_ref": return "a file in the repository names this image";
    case "tag_commit": {
      const among = o.searched_repos ? `, the only commit it names among the ${o.searched_repos} repositories searched` : "";
      const oci = o.oci_source === "agrees" ? "; the image's OCI source annotation names the same commit" : "";
      return `the image tag ${o.tag ?? ""} is a commit of the repository${among}${oci}`;
    }
    case "oci_revision": {
      const among = o.searched_repos ? ` among the ${o.searched_repos} repositories searched` : "";
      return `the image's own OCI revision annotation names commit ${(o.commit ?? "").slice(0, 12)}, found in this repository${among}`;
    }
    default: return o.provenance;
  }
}

// OwnerCell names the repository linked to an image. No link is "unknown":
// no evidence names an owner, which is not proof that nobody owns the image,
// and the reason says which evidence was looked for and what was not read.
function OwnerCell({ image }: { image: InstalledImage }) {
  if (!image.owner_known) {
    return (
      <span className="flex flex-col gap-0.5">
        <span className="text-text-3">unknown</span>
        {image.owner_reason && <span className="max-w-[24rem] text-[11px] text-text-3">{image.owner_reason}</span>}
      </span>
    );
  }
  return (
    <span className="flex flex-col gap-0.5">
      {image.owners.map((o) => (
        <Link key={o.id} to="/investigate/assets/$id" params={{ id: o.id }}
          title={`${provenanceLabel(o)}${o.confidence ? `, ${o.confidence} confidence` : ""}`}
          className="truncate text-teal hover:underline">
          {o.name}
        </Link>
      ))}
    </span>
  );
}

function RunningCell({ image, runningTruncated }: { image: InstalledImage; runningTruncated: boolean }) {
  return (
    <span className="flex flex-col gap-0.5">
      <span className={image.running_count > 0 ? "text-text" : "text-text-3"}>{runningLabel(image, runningTruncated)}</span>
      {image.running.map((w) => (
        <Link key={w.id} to="/investigate/assets/$id" params={{ id: w.id }}
          title={[w.cluster, w.namespace].filter(Boolean).join(" / ")}
          className="truncate text-[11px] text-teal hover:underline">
          {w.name || w.id}
        </Link>
      ))}
      {image.running_count > image.running.length && (
        <span className="text-[11px] text-text-3">+{image.running_count - image.running.length} more</span>
      )}
    </span>
  );
}

// InstalledIn is the package page's table of the images that ship it.
export function InstalledIn({ assetId }: { assetId: string }) {
  const q = useAssetLocations(assetId);
  if (q.isLoading) return <Loading />;
  if (q.isError) {
    return <ErrorNote message={`Unknown where this package is installed: ${(q.error as Error).message}. This is not evidence it is installed nowhere.`} />;
  }
  const loc = q.data;
  if (!loc) return null;
  return (
    <div>
      {loc.truncated && (
        <p className="mb-2 text-[11px] text-text-3">Showing {loc.image_count} images; more may ship this package, so the counts are lower bounds.</p>
      )}
      {loc.running_truncated && (
        <p className="mb-2 text-[11px] text-text-3">Unknown — the workload read was cut short: running counts are lower bounds and “unknown” images were not measured.</p>
      )}
      {loc.images.length === 0 && <p className="text-[12px] text-text-3">{loc.truncated ? "Unknown — no image was found in the part of the list that was read; more may exist." : "No container image is recorded for this package."}</p>}
      {loc.images.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="text-text-3">
              <tr>
                <th className="py-1 pr-3 font-normal">Image</th>
                <th className="py-1 pr-3 font-normal">Digest</th>
                <th className="py-1 pr-3 font-normal">Account</th>
                <th className="py-1 pr-3 font-normal">Region</th>
                <th className="py-1 pr-3 font-normal">Running</th>
                <th className="py-1 font-normal">Source repository</th>
              </tr>
            </thead>
            <tbody>
              {loc.images.map((im) => (
                <tr key={im.id} className="border-t border-border-subtle/50 align-top">
                  <td className="max-w-[18rem] py-1.5 pr-3">
                    <Link to="/investigate/assets/$id" params={{ id: im.id }} title={imageLabel(im)}
                      className="block truncate font-mono text-teal hover:underline">
                      {imageLabel(im)}
                    </Link>
                  </td>
                  <td className="py-1.5 pr-3 font-mono text-text-2" title={im.digest}>{digest12(im.digest)}</td>
                  <td className="py-1.5 pr-3 font-mono text-text-2">{im.account_id || "—"}</td>
                  <td className="py-1.5 pr-3 text-text-2">{im.region || "—"}</td>
                  <td className="py-1.5 pr-3"><RunningCell image={im} runningTruncated={loc.running_truncated} /></td>
                  <td className="py-1.5"><OwnerCell image={im} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// PackageInstallSummary is the finding page's short form: where the package a
// finding is on is installed, the first images, and a link to the package page.
// An unread answer is "unknown", never an empty list.
export function PackageInstallSummary({ packageId }: { packageId: string }) {
  const q = useAssetLocations(packageId);
  return (
    <div className="mb-4 rounded-lg border border-border-subtle bg-surface p-3" data-testid="package-install-summary">
      <div className="mb-1 flex items-center justify-between gap-3">
        <span className="text-[11px] uppercase tracking-wide text-text-3">Installed in</span>
        <Link to="/investigate/assets/$id" params={{ id: packageId }} className="text-[11px] text-teal hover:underline">
          Package page →
        </Link>
      </div>
      {q.isLoading && <Loading />}
      {q.isError && (
        <p className="text-[12px] text-amber">Unknown where this package is installed — the read failed, which is not evidence it is installed nowhere.</p>
      )}
      {q.data && (
        <>
          <p className="text-[12px] text-text-2">{installedSummary(q.data)}</p>
          <ul className="mt-1.5 space-y-1">
            {q.data.images.slice(0, 3).map((im) => (
              <li key={im.id} className="flex flex-wrap items-baseline gap-x-3 text-[11px]">
                <Link to="/investigate/assets/$id" params={{ id: im.id }} className="max-w-[24rem] truncate font-mono text-teal hover:underline">
                  {imageLabel(im)}
                </Link>
                <span className="text-text-3">{runningLabel(im, q.data.running_truncated)}</span>
                <span className="text-text-3" title={im.owner_known ? undefined : im.owner_reason}>
                  repo: {im.owner_known ? im.owners.map((o) => o.name).join(", ") : "unknown"}
                </span>
              </li>
            ))}
          </ul>
          {q.data.images.length > 3 && (
            <p className="mt-1 text-[11px] text-text-3">+{q.data.images.length - 3} more images on the package page.</p>
          )}
        </>
      )}
    </div>
  );
}
