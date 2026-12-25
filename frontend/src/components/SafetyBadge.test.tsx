import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { SafetyBadge, fixSafetyStatement } from "./SafetyBadge";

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

// A security group's members are only partly modelled: the dependents read is
// a floor, and the sentence says "at least", never an exact count.
test("a floor of dependents reads as at least that many", () => {
  const s = fixSafetyStatement({ band: "risky", actionClass: "modify", dependents: 3, dependentsKnown: true, dependentsLowerBound: true });
  expect(s).toContain("at least 3 assets depend on it");
  expect(s).toContain("at least 3 dependents");
  expect(fixSafetyStatement({ band: "risky", dependents: 3, dependentsKnown: true })).not.toContain("at least");
});
