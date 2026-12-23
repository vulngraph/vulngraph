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

test("read or not-enabled alerts need no note", () => {
  const { container } = render(
    <AlertCoverageNote metadata={{ code_scanning_alerts: "read", secret_scanning_alerts: "not_enabled" }} />,
  );
  expect(container).toBeEmptyDOMElement();
});
