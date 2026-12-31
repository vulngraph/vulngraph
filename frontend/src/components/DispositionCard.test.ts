import { expect, test } from "vitest";
import { isDisposition } from "./DispositionCard";

test("rejects malformed optional title and applied fields", () => {
  const draft = { kind: "suppress", reason: "reason", days: 7, finding_id: "f" };
  expect(isDisposition(draft)).toBe(true);
  expect(isDisposition({ ...draft, title: "Title", applied: false })).toBe(true);
  expect(isDisposition({ ...draft, title: { bad: true } })).toBe(false);
  expect(isDisposition({ ...draft, applied: "yes" })).toBe(false);
});
