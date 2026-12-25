import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { AlertCoverageNote } from "./AlertCoverageNote";

test("a repository whose alerts were not read says so, with the reason", () => {
  render(
    <AlertCoverageNote
      metadata={{
        secret_scanning: "enabled",
        code_scanning_alerts: "unknown",
        code_scanning_alerts_reason: "the GitHub App lacks Code scanning alerts: read",
        secret_scanning_alerts: "unknown",
        secret_scanning_alerts_reason: "the GitHub App lacks Secret scanning alerts: read",
      }}
    />,
  );
  expect(screen.getByText(/Code-scanning alerts were not read/)).toBeInTheDocument();
  expect(screen.getByText(/Secret-scanning alerts were not read/)).toBeInTheDocument();
  expect(screen.getByRole("note")).toHaveTextContent("lacks Secret scanning alerts: read");
  expect(screen.getByRole("note")).toHaveTextContent("not a clean result");
});

test("read alerts need no note", () => {
  const { container } = render(
    <AlertCoverageNote metadata={{ code_scanning_alerts: "read", secret_scanning_alerts: "read" }} />,
  );
  expect(container).toBeEmptyDOMElement();
});

// A private repository GitHub Code Security is disabled on has no code-scanning
// alerts because nothing scans it: that must not read as clean.
test("a feature that is off says nothing scans the repository", () => {
  render(
    <AlertCoverageNote
      metadata={{
        code_scanning_alerts: "not_enabled",
        code_scanning_alerts_reason: "GitHub Code Security is disabled for this repository, so nothing scanned its code",
        secret_scanning_alerts: "read",
      }}
    />,
  );
  expect(screen.getByText(/Code scanning is not enabled/)).toBeInTheDocument();
  expect(screen.getByRole("note")).toHaveTextContent("GitHub Code Security is disabled");
  expect(screen.getByRole("note")).toHaveTextContent("not a clean result");
});
