// A zero blast radius that is only a lower bound read "blast radius at least 0
// (a lower bound)" on the Decisions trail and the review queue after #411 had
// reworded it as unmeasured elsewhere. Every surface now uses BLAST_ZERO_FLOOR,
// and no source line outside a comment may render "at least 0" again.
import { describe, expect, it } from "vitest";
import { BLAST_ZERO_FLOOR, isZeroFloor } from "./blastFloor";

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
