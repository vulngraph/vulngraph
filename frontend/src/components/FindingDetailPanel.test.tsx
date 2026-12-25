import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import type { FindingContext } from "../lib/api";
import { SafeToFixSection, ScoreFactors } from "./FindingDetailPanel";

const withImpact = (impact: FindingContext["impact"], extra: Partial<FindingContext> = {}) =>
  ({ safety_class: "caution", impact, ...extra }) as unknown as FindingContext;

test("a failed dependents lookup reads as unknown, never as 0 dependents", () => {
  render(<SafeToFixSection finding={withImpact({ dependents: 0, dependents_known: false, dependents_lower_bound: false, unused: true })} />);
  expect(screen.getByText("dependents unknown")).toBeInTheDocument();
  expect(screen.queryByText(/^0$/)).not.toBeInTheDocument();
  expect(screen.getByText(/could not be read in full/)).toBeInTheDocument();
});

test("a measured zero still shows the count", () => {
  render(<SafeToFixSection finding={withImpact({ dependents: 0, dependents_known: true, dependents_lower_bound: false, unused: false })} />);
  expect(screen.getByText("0")).toBeInTheDocument();
  expect(screen.queryByText("dependents unknown")).not.toBeInTheDocument();
});

// The badge is the finding's safety_class, the value the Start-here list shows,
// never the decision's safety_band: list and detail cannot disagree.
test("the badge follows safety_class, not the decision's band", () => {
  render(
    <SafeToFixSection
      finding={withImpact(
        { dependents: 0, dependents_known: true, dependents_lower_bound: false, unused: false },
        { safety_class: "safe", reasoning: { action_class: "modify", safety_band: "caution" } } as Partial<FindingContext>,
      )}
    />,
  );
  expect(screen.getByText("Safe to fix")).toBeInTheDocument();
  expect(screen.queryByText("Verify first")).not.toBeInTheDocument();
});

// The heading never reads "Safe to fix" beside a Verify-first or Risky badge.
test("the heading is neutral beside a caution badge", () => {
  render(<SafeToFixSection finding={withImpact({ dependents: 0, dependents_known: true, dependents_lower_bound: false, unused: false })} />);
  expect(screen.getByText("Fix safety")).toBeInTheDocument();
  expect(screen.getByText("Verify first")).toBeInTheDocument();
  expect(screen.queryByText("Safe to fix")).not.toBeInTheDocument();
});

// Enabling root MFA is a configuration change: nothing is removed, so the
// statement must not say "removing it should not break other assets".
test("a configuration fix makes no removal claim", () => {
  render(
    <SafeToFixSection
      finding={withImpact(
        { dependents: 0, dependents_known: true, dependents_lower_bound: false, unused: false },
        { reasoning: { action_class: "modify" } } as Partial<FindingContext>,
      )}
    />,
  );
  const statement = screen.getByText(/changes the resource's configuration/);
  expect(statement.textContent).not.toMatch(/remov/i);
});

// A package with 24 dependents and no grade is never called safe to fix.
test("an ungraded resource with dependents is not called safe", () => {
  render(
    <SafeToFixSection finding={withImpact({ dependents: 24, dependents_known: true, dependents_lower_bound: false, unused: false }, { safety_class: "" })} />,
  );
  expect(screen.queryByText("Safe to fix")).not.toBeInTheDocument();
  expect(screen.getByText(/24 assets depend on it/)).toBeInTheDocument();
  expect(screen.getByText(/Not graded/)).toBeInTheDocument();
});

test("a failed factors read says so, and a known empty one shows nothing", () => {
  const { rerender, container } = render(<ScoreFactors finding={{ factors_known: false } as unknown as FindingContext} />);
  expect(screen.getByText(/Score breakdown unavailable/)).toBeInTheDocument();
  rerender(<ScoreFactors finding={{ factors_known: true } as unknown as FindingContext} />);
  expect(container).toBeEmptyDOMElement();
});
