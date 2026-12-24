import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { SafetyBadge } from "./SafetyBadge";

// An Observe decision only reads, so it has no fix to call safe: it was
// labelled "Safe to fix", which contradicts its read-only class.
test("an observe decision is labelled read-only, never safe to fix", () => {
  render(<SafetyBadge band="safe" actionClass="observe" />);
  expect(screen.getByText("Read-only")).toBeInTheDocument();
  expect(screen.queryByText("Safe to fix")).not.toBeInTheDocument();
});

test("a state-changing decision keeps its safety band", () => {
  render(<SafetyBadge band="safe" actionClass="remediate" />);
  expect(screen.getByText("Safe to fix")).toBeInTheDocument();
});
