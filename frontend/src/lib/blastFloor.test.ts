// A zero blast radius that is only a lower bound read "blast radius at least 0
// (a lower bound)" on the Decisions trail and the review queue after #411 had
// reworded it as unmeasured elsewhere. Every surface now uses BLAST_ZERO_FLOOR,
// and no source line outside a comment may render "at least 0" again.
import { describe, expect, it } from "vitest";
import { BLAST_ZERO_FLOOR, blastHeadingCount, isZeroFloor } from "./blastFloor";
import { blastHeading } from "./locations";
import { blastStepDetail } from "../components/ReasoningTrace";
import { fixSafetyStatement } from "../components/SafetyBadge";

const sources = import.meta.glob(["../**/*.{ts,tsx}", "!../**/*.test.{ts,tsx}", "!../lib/*.gen.ts"], {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const isComment = (line: string) => /^\s*(\/\/|\*|\/\*|\{\/\*)/.test(line);

describe("blast radius zero floor", () => {
  it("scans the source tree", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(20);
  });

  it("never renders 'at least 0'", () => {
    const hits: string[] = [];
    for (const [file, src] of Object.entries(sources)) {
      src.split("\n").forEach((line, i) => {
        if (!isComment(line) && /at least 0\b/.test(line)) hits.push(`${file}:${i + 1}: ${line.trim()}`);
      });
    }
    expect(hits).toEqual([]);
  });

  it("words a zero floor as unmeasured, matching the score factor", () => {
    expect(BLAST_ZERO_FLOOR).toBe("unmeasured: nothing modelled is reachable from it, but that is a lower bound");
  });

  // The composition helpers, not only source literals: the asset page's
  // in-walk and connections read "at least 0 assets reach it" and "at least 0
  // connected" from a template no literal search finds.
  it.each(["attack", "in", "both"] as const)("the %s heading never reads at least 0", (dir) => {
    for (const isPackage of [false, true]) {
      const zero = blastHeadingCount(dir, { reachable: 0, lower_bound: true }, blastHeading(dir, isPackage, 0).count);
      expect(zero).toMatch(/^unmeasured: nothing modelled/);
      expect(zero).not.toMatch(/at least 0/);
    }
    expect(blastHeadingCount(dir, { reachable: 2, lower_bound: true }, blastHeading(dir, false, 2).count)).toMatch(/^at least 2/);
    expect(blastHeadingCount(dir, { reachable: 0 }, blastHeading(dir, false, 0).count)).not.toMatch(/at least|unmeasured/);
  });

  it("names the internet when it reaches a zero floor", () => {
    expect(blastHeadingCount("in", { reachable: 0, lower_bound: true }, blastHeading("in", false, 0, true).count, true)).toBe(
      "at least the internet reaches it",
    );
  });

  it("the decision trail and fix statement never read a zero floor as at least 0 or as clean", () => {
    const step = blastStepDetail({ blast_radius: 0, blast_radius_known: true, blast_radius_lower_bound_reason: "grants not modelled" });
    expect(step).not.toMatch(/at least 0/);
    const fix = fixSafetyStatement({ actionClass: "destroy", band: "safe", dependents: 0, dependentsKnown: true, dependentsLowerBound: true });
    expect(fix).not.toMatch(/at least 0|nothing in the graph depends/);
    expect(fix).toMatch(/lower bound/);
  });

  it.each([
    [0, true, true],
    [undefined, true, true],
    [0, false, false],
    [0, undefined, false],
    [3, true, false],
  ] as const)("isZeroFloor(%s, %s) is %s", (count, lowerBound, want) => {
    expect(isZeroFloor(count, lowerBound)).toBe(want);
  });
});
