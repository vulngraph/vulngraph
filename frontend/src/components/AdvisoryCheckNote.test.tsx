import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { AdvisoryCheckNote } from "./AdvisoryCheckNote";

// A new SBOM package read 0 findings for hours with nothing saying the
// advisory match had not reached it.
test("a package not yet checked says so", () => {
  render(<AdvisoryCheckNote check={{ state: "not_checked" }} />);
  expect(screen.getByText(/Not yet checked against advisories/)).toBeInTheDocument();
  expect(screen.getByRole("note")).toHaveTextContent("not a clean result");
});

test("a repository counts its unchecked packages", () => {
  render(<AdvisoryCheckNote check={{ state: "not_checked", packages: 15, not_checked: 6 }} />);
  expect(screen.getByText(/6 of 15 packages have not been checked/)).toBeInTheDocument();
});

test("a checked package needs no note", () => {
  const { container } = render(<AdvisoryCheckNote check={{ state: "checked", checked_at: "2026-12-24T12:00:00Z" }} />);
  expect(container).toBeEmptyDOMElement();
});

// A repository read that stopped at its 2000-package bound is not a read that
// failed: the note gives the server's reason.
test("an unknown check gives the server's reason, not a failed read", () => {
  render(<AdvisoryCheckNote check={{ state: "unknown", reason: "the 2000 packages read were all checked against advisories, but the read stopped at that bound, so the rest of this repository's packages were not judged" }} />);
  expect(screen.getByText(/^The 2000 packages read were all checked against advisories, but the read stopped at that bound/)).toBeInTheDocument();
  expect(screen.queryByText(/could not be read/)).not.toBeInTheDocument();
});

test("an unknown check with no reason says it could not be read", () => {
  render(<AdvisoryCheckNote check={{ state: "unknown" }} />);
  expect(screen.getByText(/could not be read/)).toBeInTheDocument();
});
