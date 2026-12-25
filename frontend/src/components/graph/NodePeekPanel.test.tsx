import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { NodePeekPanel, nodeFacts } from "./NodePeekPanel";
import { SCORE_THRESHOLDS } from "../../lib/format";
import type { GraphViewNode } from "../GraphView";

function peek(node: GraphViewNode) {
  render(
    <NodePeekPanel
      node={node}
      degree={0}
      pathHighlighted={false}
      expanding={false}
      onClose={() => {}}
    />,
  );
}

function riskLine(risk: number) {
  peek({ id: "n1", label: "web-1", risk });
  return screen.getByText(`Worst finding: ${risk}`);
}

// The peek panel colours a node's risk at the same band boundaries the canvas
// uses for the same node (layout.ts), so one node never reads as two bands.
test.each([
  [SCORE_THRESHOLDS.page, "text-red"],
  [SCORE_THRESHOLDS.page - 1, "text-orange"],
  [SCORE_THRESHOLDS.high, "text-orange"],
  [SCORE_THRESHOLDS.high - 1, "text-amber"],
  [SCORE_THRESHOLDS.pipeline, "text-amber"],
  [SCORE_THRESHOLDS.pipeline - 1, "text-text-3"],
])("risk %i is coloured %s", (risk, tone) => {
  expect(riskLine(risk)).toHaveClass(tone);
});

// The library queries filter and sort on n.score (graph risk). The card used to
// show max_score (the worst finding) as "Risk score", so a node the query
// ranked at 80 read as 64.
test("the card shows the graph risk score and the worst finding, each named", () => {
  peek({ id: "n1", label: "lambda", risk: 64, graphScore: 80 });
  expect(screen.getByText("Graph risk score: 80")).toBeInTheDocument();
  expect(screen.getByText("Worst finding: 64")).toBeInTheDocument();
  expect(screen.queryByText(/^Risk score/)).not.toBeInTheDocument();
});

// A node with no graph score (a label with none, a package, a read that does
// not carry it) reads unknown, on the card and to the assistant, never 0.
test("an unknown graph risk score reads unknown, not 0", () => {
  peek({ id: "n1", label: "example-org/repo", risk: 0 });
  expect(screen.getByText("Graph risk score: unknown")).toBeInTheDocument();
  expect(screen.queryByText("Graph risk score: 0")).not.toBeInTheDocument();
  expect(nodeFacts({ id: "n1", label: "example-org/repo" })).toContain("Graph risk score: unknown (not measured for this node)");
});

test("Ask AI facts name both scores", () => {
  const facts = nodeFacts({ id: "n1", label: "lambda", risk: 64, graphScore: 80 });
  expect(facts).toContain("Graph risk score: 80");
  expect(facts).toContain("Worst finding score: 64");
  expect(facts.some((f) => f.startsWith("Risk score"))).toBe(false);
});
