import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { AttackPathPanel } from "./AttackPathPanel";
import type { AttackPath } from "./attackPaths";

function path(ids: string[]): AttackPath {
  return {
    id: ids.join(">"),
    hops: ids.map((id, i) => ({ id, label: id, via: i === 0 ? undefined : "executes_as" })),
    edgeKeys: new Set(),
    severity: "high",
    targetRisk: 70,
  };
}

// A hop is an edge: a path over one ExecutesAs edge (two nodes) said "2 hops".
test.each([
  [["lambda", "role"], "high · 1 hop"],
  [["internet", "lambda", "role"], "high · 2 hops"],
])("a path through %j reads %s", (ids, text) => {
  render(<AttackPathPanel paths={[path(ids)]} activePath={null} stepIdx={0}
    onSelect={() => {}} onClear={() => {}} onStep={() => {}} onClose={() => {}} />);
  expect(screen.getByText(text)).toBeInTheDocument();
});
