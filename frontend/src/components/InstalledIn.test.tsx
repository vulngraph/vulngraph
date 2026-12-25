import { expect, test } from "vitest";
import { provenanceLabel } from "./InstalledIn";

type Owner = Parameters<typeof provenanceLabel>[0];

// An image a workflow built with a plain version tag is linked by its own
// revision annotation, verified in the repository: the label says so.
test("a verified OCI revision link says where the commit came from", () => {
  const owner = { id: "example-org/app", name: "example-org/app", provenance: "oci_revision", commit: "e726b8a97b43aaaa", searched_repos: "12" } as Owner;
  expect(provenanceLabel(owner)).toMatch(/OCI revision annotation names commit e726b8a97b43, found in this repository among the 12/);
});

test("a tag commit link names the tag", () => {
  const owner = { id: "example-org/app", name: "example-org/app", provenance: "tag_commit", tag: "0.21.0-e726b8a" } as Owner;
  expect(provenanceLabel(owner)).toMatch(/image tag 0.21.0-e726b8a is a commit/);
});
