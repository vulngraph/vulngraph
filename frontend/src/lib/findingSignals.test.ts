import { expect, test } from "vitest";
import { emptyBlastText, escalationAnswers, factorsAsOfLabel } from "./findingSignals";

test("no assumable high-risk roles is an answer only for an Asset-labelled resource", () => {
  const cases: [string | undefined, string, boolean][] = [
    ["ec2_instance", "i-0abc", true],
    ["lambda_function", "arn:aws:lambda:eu-west-1:1:function:f", true],
    ["package", "pkg:pypi/brotli@1.0.9", false],
    [undefined, "pkg:pypi/brotli@1.0.9", false],
    ["github_repo", "org/repo", false],
    ["iam_role", "arn:aws:iam::1:role/r", false],
    ["k8s_pod", "pod/1", false],
    [undefined, "i-0abc", false],
  ];
  for (const [type, id, want] of cases) expect(escalationAnswers(type, id), `${type} ${id}`).toBe(want);
});

test("an empty blast radius is isolated only when measured and nothing points at it", () => {
  const cases: [Parameters<typeof emptyBlastText>[0], string][] = [
    [{ known: false }, "Blast radius unmeasured"],
    [{}, "Blast radius unmeasured"],
    [{ known: false, unmeasuredReason: "the graph does not walk package", installs: 10 }, "Blast radius unmeasured: the graph does not walk package"],
    [{ known: true, dependents: 1, installs: 1 }, "Nothing reachable from it, but not isolated: 1 dependent, installed in 1 image"],
    [{ known: true, dependents: 0, installs: 10 }, "Nothing reachable from it, but not isolated: installed in 10 images"],
    [{ known: true, dependents: 3 }, "Nothing reachable from it, but not isolated: 3 dependents"],
    [{ known: true, dependentsKnown: false }, "Nothing reachable from it; what depends on it is unknown"],
    [{ known: true, dependents: 0, dependentsKnown: true }, "Isolated — no reachable assets"],
    // An AWS identity's walk is a floor: its zero is never "isolated".
    [{ known: true, dependentsKnown: true, lowerBoundReason: "assume grants are not modelled" },
      "Nothing modelled is reachable from it, but that is a lower bound: assume grants are not modelled"],
  ];
  for (const [input, want] of cases) expect(emptyBlastText(input).text, JSON.stringify(input)).toBe(want);
  expect(emptyBlastText({ known: false }).tone).toBe("amber");
});

test("score factors are labelled with when they were recorded", () => {
  expect(factorsAsOfLabel(undefined)).toBe("scored at an unrecorded time");
  expect(factorsAsOfLabel(new Date(Date.now() - 2 * 3600 * 1000).toISOString())).toBe("as scored 2h ago");
});
