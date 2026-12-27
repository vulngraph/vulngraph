import { describe, expect, test } from "vitest";
import type { NLResult } from "./api";
import { describeCypher, readablePattern, summarizeResult, unappliedParts } from "./nlAnswer";

function nl(over: Partial<NLResult>): NLResult {
  return {
    nodes: [], edges: [], truncated: false, addresses_known: true, columns: [], rows: [],
    generated_cypher: "", interpretation: "", not_applied: [], unapplied_filters: [], confirmed_only_exposure: false, warnings: [],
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
  const escalate = describeCypher("MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r,e,t LIMIT 50");

  test("counts nodes by type and relationship, names the riskiest and most connected", () => {
    const a = summarizeResult(nl({ nodes: roles, edges, result_rows: 2 }), escalate);
    expect(a.headline).toBe("Found 3 nodes (IAM role: 3) linked by 2 relationships.");
    expect(a.details).toContain("2 CanEscalateTo relationships from 2 sources to 1 target.");
    expect(a.details).toContain("Highest risk: deployer (82), ci (40).");
    expect(a.details).toContain("Most connected: admin-ish (2).");
    expect(a.capNote).toBeUndefined();
  });

  test("the internet sentinel is not counted as a node", () => {
    const nodes = [roles[0], { id: "internet", name: "internet", type: "internet", provider: "" }];
    const a = summarizeResult(
      nl({ nodes, edges: [{ src_id: roles[0].id, dst_id: "internet", edge_type: "ExposedToInternet" }] }),
      describeCypher("MATCH (a)-[r]->(i) RETURN a, r, i"),
    );
    expect(a.headline).toBe("Found 1 node (IAM role: 1) linked by 1 relationship.");
  });

  test("the LIMIT is judged from the engine's row count, not the deduplicated nodes", () => {
    // 50 rows, all over the same few roles: 3 nodes, 2 edges.
    expect(summarizeResult(nl({ nodes: roles, edges, result_rows: 50 }), escalate).capNote)
      .toBe("This may not be everything: the query returned its LIMIT of 50 rows.");
    expect(summarizeResult(nl({ nodes: roles, edges, result_rows: 49 }), escalate).capNote).toBeUndefined();
  });

  test("without a row count it can only say the LIMIT may have been reached", () => {
    const shape = describeCypher("MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r,e,t LIMIT 2");
    expect(summarizeResult(nl({ nodes: roles, edges }), shape).capNote).toBe("This may not be everything: the query may have stopped at LIMIT 2.");
    expect(summarizeResult(nl({ nodes: roles, edges, truncated: true }), describeCypher("MATCH (n) RETURN n")).capNote)
      .toBe("This may not be everything: the server's result cap was reached.");
  });

  test("relationships without their nodes are answered, not reported as nothing", () => {
    const a = summarizeResult(nl({ edges }), describeCypher("MATCH (r)-[e:CanEscalateTo]->(t) RETURN e"));
    expect(a.headline).toBe("Found 2 relationships; the query returned no nodes, only the relationships between them.");
    expect(a.details).toEqual(["2 CanEscalateTo relationships from 2 sources to 1 target.", "Between deployer, admin-ish, ci."]);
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
  test("every server check is listed, whatever the model said", () => {
    const parts = unappliedParts(nl({
      // "admin role" is not exactly the check's term, so both stay.
      not_applied: [{ term: "admin role", reason: "no admin property on IamRole" }, { term: "production", reason: "" }],
      unapplied_filters: [{ name: "admin", hint: "admin exists only on permission sets" }, { name: "internet exposure" }],
    }));
    expect(parts).toEqual([
      { term: "admin role", reason: "no admin property on IamRole", source: "model" },
      { term: "production", reason: "the graph has no way to express it", source: "model" },
      { term: "admin", reason: expect.stringContaining("admin exists only on permission sets"), source: "check" },
      { term: "internet exposure", reason: expect.stringContaining("does not filter on it"), source: "check" },
    ]);
  });

  test("a model note naming exactly a checked term is listed once, as the check", () => {
    const parts = unappliedParts(nl({ not_applied: [{ term: "Admin", reason: "x" }], unapplied_filters: [{ name: "admin" }] }));
    expect(parts.map((p) => p.source)).toEqual(["check"]);
  });

  test("an exposure question kept to the confirmed tier says so", () => {
    expect(unappliedParts(nl({ confirmed_only_exposure: true }))).toEqual([
      { term: "every exposure tier", reason: expect.stringContaining("confirmed exposure"), source: "check" },
    ]);
  });

  test("nothing unapplied is an empty list", () => {
    expect(unappliedParts(nl({}))).toEqual([]);
  });
});

