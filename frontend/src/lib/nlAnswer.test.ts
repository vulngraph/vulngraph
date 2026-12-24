import { describe, expect, test } from "vitest";
import type { NLResult } from "./api";
import { describeCypher, readablePattern, summarizeResult, unappliedParts } from "./nlAnswer";

function nl(over: Partial<NLResult>): NLResult {
  return {
    nodes: [], edges: [], truncated: false, addresses_known: true, columns: [], rows: [],
    generated_cypher: "", interpretation: "", not_applied: [], unapplied_filters: [],
    ...over,
  };
}

describe("readablePattern", () => {
  test.each([
    ["(r:IamRole)-[e:CanEscalateTo]->(t:IamRole)", "IamRole —CanEscalateTo→ IamRole"],
    ["(a:Asset {exposed: 1})-[r:ExposedToInternet]->(:Asset {id: 'internet'})", "Asset {exposed: 1} —ExposedToInternet→ Asset {id: 'internet'}"],
    ["(w:Asset)-[r:ExecutesAs|HasRole]->(role:IamRole)", "Asset —ExecutesAs or HasRole→ IamRole"],
    ["(a:IamRole)-[:CanAssume*1..3]->(b:IamRole)", "IamRole —CanAssume (1..3 hops)→ IamRole"],
    ["(a)<-[:DeploysToService]-(r:Repo)", "any node ←DeploysToService— Repo"],
    ["(g:`Group`)-[:AssignedTo]->(ps:PermissionSet)", "Group —AssignedTo→ PermissionSet"],
    ["(a)--(b)", "any node —any→ any node"],
  ])("%s", (pattern, want) => {
    expect(readablePattern(pattern)).toBe(want);
  });
});

describe("describeCypher", () => {
  test("reads patterns, condition, order and limit", () => {
    const shape = describeCypher(`MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole)
WHERE t.score >= 70 AND r.account_id <> t.account_id
RETURN r,e,t ORDER BY t.score DESC LIMIT 50`);
    expect(shape).toEqual({
      patterns: ["IamRole —CanEscalateTo→ IamRole"],
      where: "t.score >= 70 AND r.account_id <> t.account_id",
      orderBy: "t.score DESC",
      limit: 50,
    });
  });

  test("several MATCH clauses and WHEREs are all kept", () => {
    const shape = describeCypher(
      "MATCH (a:Asset)-[:ExecutesAs]->(r:IamRole) MATCH (r)-[:CanAssume]->(t:IamRole) WHERE t.score >= 70 WITH a, t WHERE a.exposed = 1 RETURN a, t",
    );
    expect(shape.patterns).toEqual(["Asset —ExecutesAs→ IamRole", "any node —CanAssume→ IamRole"]);
    expect(shape.where).toBe("t.score >= 70 and a.exposed = 1");
    expect(shape.limit).toBeUndefined();
  });

  test("a keyword inside a string, after a dot or in STARTS WITH opens no clause", () => {
    const shape = describeCypher("MATCH (n:Asset) WHERE n.name STARTS WITH 'where limit 5' AND n.where = 1 RETURN n LIMIT 10");
    expect(shape.where).toBe("n.name STARTS WITH 'where limit 5' AND n.where = 1");
    expect(shape.limit).toBe(10);
  });

  test("a comment is not part of the query", () => {
    expect(describeCypher("MATCH (n:Asset) // WHERE n.exposed = 1\nRETURN n").where).toBe("");
  });
});

describe("summarizeResult", () => {
  const roles = [
    { id: "arn:aws:iam::111111111111:role/deployer", name: "deployer", type: "iam_role", provider: "aws", max_score: 82 },
    { id: "arn:aws:iam::111111111111:role/ci", name: "ci", type: "iam_role", provider: "aws", max_score: 40 },
    { id: "arn:aws:iam::111111111111:role/admin-ish", name: "admin-ish", type: "iam_role", provider: "aws" },
  ];
  const edges = [
    { src_id: roles[0].id, dst_id: roles[2].id, edge_type: "CanEscalateTo" },
    { src_id: roles[1].id, dst_id: roles[2].id, edge_type: "CanEscalateTo" },
  ];

  test("counts by type and relationship, names the riskiest and most connected", () => {
    const a = summarizeResult(nl({ nodes: roles, edges }), describeCypher("MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r,e,t LIMIT 50"));
    expect(a.headline).toBe("Found 3 items (IAM role: 3) linked by 2 relationships.");
    expect(a.details).toContain("2 CanEscalateTo relationships from 2 sources to 1 target.");
    expect(a.details).toContain("Highest risk: deployer (82), ci (40).");
    expect(a.details).toContain("Most connected: admin-ish (2).");
    expect(a.capNote).toBeUndefined();
  });

  test("says the answer may be partial when the LIMIT or the server cap was reached", () => {
    const shape = describeCypher("MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r,e,t LIMIT 2");
    expect(summarizeResult(nl({ nodes: roles, edges }), shape).capNote).toBe("This may not be everything: the query stops at LIMIT 2.");
    expect(summarizeResult(nl({ nodes: roles, edges, truncated: true }), describeCypher("MATCH (n) RETURN n")).capNote)
      .toBe("This may not be everything: the server's result cap was reached.");
  });

  test("a single aggregate is the answer itself", () => {
    const a = summarizeResult(nl({ columns: ["repo_count"], rows: [{ repo_count: 42 }] }), describeCypher("MATCH (r:Repo) RETURN count(r) AS repo_count"));
    expect(a.headline).toBe("repo_count: 42");
  });

  test("tabular rows are listed", () => {
    const a = summarizeResult(
      nl({ columns: ["provider", "n"], rows: [{ provider: "aws", n: 3 }, { provider: "gcp", n: 1 }] }),
      describeCypher("MATCH (a:Asset) RETURN a.provider AS provider, count(*) AS n"),
    );
    expect(a.headline).toBe("2 rows returned.");
    expect(a.details).toEqual(["provider: aws · n: 3", "provider: gcp · n: 1"]);
  });

  test("an empty result says nothing matched, not that all is well", () => {
    expect(summarizeResult(nl({}), describeCypher("MATCH (n:Asset) RETURN n")).headline).toBe("Nothing in the graph matches this query.");
  });

  test("nodes without relationships are named", () => {
    const a = summarizeResult(nl({ nodes: roles.slice(1) }), describeCypher("MATCH (n:IamRole) RETURN n"));
    expect(a.details).toContain("Includes ci, admin-ish.");
  });
});

describe("unappliedParts", () => {
  test("the AI's notes and the server's check are both listed, the check once", () => {
    const parts = unappliedParts(nl({
      not_applied: [{ term: "admin", reason: "no admin property on IamRole" }, { term: "production", reason: "" }],
      unapplied_filters: ["admin", "internet exposure"],
    }));
    expect(parts).toEqual([
      { term: "admin", reason: "no admin property on IamRole", source: "model" },
      { term: "production", reason: "the graph has no way to express it", source: "model" },
      { term: "internet exposure", reason: expect.stringContaining("does not filter on it"), source: "check" },
    ]);
  });

  test("nothing unapplied is an empty list", () => {
    expect(unappliedParts(nl({}))).toEqual([]);
  });
});
