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
