import { describe, expect, test } from "vitest";
import { factRepeatsClause, plainClause } from "./BeliefPanel";

describe("belief evidence wording", () => {
  test.each([
    ["97/page", 'enriched risk score 97 (band "page")', true],
    ["97/page", "risk score 1997 on pages", false],
    ["contained", "reachable only via SSO", false],
    ["", "anything", true],
  ])("fact %j repeats clause %j: %s", (fact, clause, want) => {
    expect(factRepeatsClause(fact, clause)).toBe(want);
  });

  test("the band wording reads as the page says it", () => {
    expect(plainClause('enriched risk score 97 (band "page")')).toBe("risk score 97 (top band)");
  });
});
