import { expect, test } from "vitest";
import { provenanceLabel } from "./InstalledIn";

type Owner = Parameters<typeof provenanceLabel>[0];

// An image a workflow built with a plain version tag is linked by its own
// revision annotation, verified in the repository: the label says so.
test("a verified OCI revision link says where the commit came from", () => {
  const owner = { id: "example-org/app", name: "example-org/app", provenance: "oci_revision", commit: "abc1234def56aaaa", searched_repos: "12" } as Owner;
  expect(provenanceLabel(owner)).toMatch(/OCI revision annotation names commit abc1234def56, found in this repository among the 12/);
});

test("a tag commit link names the tag", () => {
  const owner = { id: "example-org/app", name: "example-org/app", provenance: "tag_commit", tag: "2.0.0-c0ffee1" } as Owner;
  expect(provenanceLabel(owner)).toMatch(/image tag 2.0.0-c0ffee1 is a commit/);
});
