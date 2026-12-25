import { expect, test } from "vitest";
import { countFromRows, countQueryFor, statementLimit } from "./cypherLimit";

test("statementLimit reads only a trailing LIMIT", () => {
  expect(statementLimit("MATCH (a) RETURN a\nORDER BY a.score DESC\nLIMIT 60")).toBe(60);
  expect(statementLimit("MATCH (a) WITH a LIMIT 10 RETURN a")).toBeUndefined();
  expect(statementLimit("MATCH (a) RETURN a")).toBeUndefined();
});

test("countQueryFor counts the rows before ORDER BY and LIMIT", () => {
  expect(countQueryFor("MATCH (src:Asset)-[r:ExecutesAs|HasRole]->(role:IamRole)\nRETURN src, r, role\nORDER BY role.score DESC\nLIMIT 60"))
    .toBe("MATCH (src:Asset)-[r:ExecutesAs|HasRole]->(role:IamRole)\nRETURN count(*) AS n");
  expect(countQueryFor("MATCH (w:Asset)-[r:FederatedAccessAsset]->(role:IamRole)\nWHERE w.type <> 'human_identity'\nRETURN w, r, role\nLIMIT 40"))
    .toBe("MATCH (w:Asset)-[r:FederatedAccessAsset]->(role:IamRole)\nWHERE w.type <> 'human_identity'\nRETURN count(*) AS n");
});

test("countQueryFor has no rewrite for a shape it cannot count", () => {
  expect(countQueryFor("MATCH (a) RETURN a")).toBeUndefined();
  expect(countQueryFor("MATCH (a) RETURN a UNION ALL MATCH (b) RETURN b LIMIT 5")).toBeUndefined();
  expect(countQueryFor("MATCH (a) CALL { RETURN 1 } RETURN a LIMIT 5")).toBeUndefined();
});

test("countFromRows reads n, and nothing else as a count", () => {
  expect(countFromRows([{ n: 2400 }])).toBe(2400);
  expect(countFromRows([])).toBeUndefined();
  expect(countFromRows(undefined)).toBeUndefined();
  expect(countFromRows([{ n: "2400" }])).toBeUndefined();
});
