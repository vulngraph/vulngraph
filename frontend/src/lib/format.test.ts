import { describe, expect, test } from "vitest";
import scoreBands from "../generated/score-bands.json";
import { SCORE_THRESHOLDS, bandAtLeast, bandLabel, bandTone, scoreToBand, shortenId, distinctResourceLabels } from "./format";

describe("score bands", () => {
  test("every server band has a label and a tone, and nothing else does", () => {
    const server = scoreBands.bands.map((b) => b.band).sort();
    expect(server).toEqual(["high", "monitor", "page", "pipeline"]);
    for (const band of server) {
      expect(bandLabel(band)).not.toBe("");
    }
    expect(bandLabel("auto")).toBe("");
    // Not "low": that word is a scanner severity, a different scale.
    expect(bandLabel("monitor")).toBe("monitor");
    // A score band is never labelled with a bare severity word: a "Critical"
    // chip was read as critical severity.
    for (const band of server) {
      expect(["critical", "high", "medium", "low", "info"]).not.toContain(bandLabel(band));
    }
    expect(bandTone("high")).toBe("text-orange");
  });

  test("scoreToBand agrees with the server at every boundary", () => {
    for (const { band, min_score } of scoreBands.bands) {
      expect(scoreToBand(min_score)).toBe(band);
      if (min_score > 0) expect(scoreToBand(min_score - 1)).not.toBe(band);
    }
  });

  test("the thresholds are the server's, not a local copy", () => {
    const min = Object.fromEntries(scoreBands.bands.map((b) => [b.band, b.min_score]));
    expect(SCORE_THRESHOLDS).toEqual({ page: min.page, high: min.high, pipeline: min.pipeline });
    // A suppressed finding is capped one below the pipeline threshold; it must
    // read as low, not medium.
    expect(scoreToBand(SCORE_THRESHOLDS.pipeline - 1)).toBe("monitor");
  });

  test("bandAtLeast ranks bands and puts an unenriched band below all", () => {
    expect(bandAtLeast("page", "high")).toBe(true);
    expect(bandAtLeast("high", "high")).toBe(true);
    expect(bandAtLeast("pipeline", "high")).toBe(false);
    expect(bandAtLeast("", "pipeline")).toBe(false);
    expect(bandAtLeast(undefined, "pipeline")).toBe(false);
    expect(bandAtLeast("monitor", "pipeline")).toBe(false);
  });
});

describe("distinctResourceLabels", () => {
  test("rows that would read the same get the id that tells them apart", () => {
    const labels = distinctResourceLabels([
      "arn:aws:iam::111122223333:root",
      "arn:aws:iam::444455556666:root",
      "arn:aws:iam::111122223333:role/deploy",
      undefined,
    ]);
    expect(labels.get("arn:aws:iam::111122223333:root")).toBe("arn:aws:iam::111122223333:root");
    expect(labels.get("arn:aws:iam::444455556666:root")).toBe("arn:aws:iam::444455556666:root");
    expect(labels.get("arn:aws:iam::111122223333:role/deploy")).toBe("deploy");
  });

  test("a leaf shared by two resource types keeps the type", () => {
    const labels = distinctResourceLabels(["arn:aws:iam::1:role/app", "arn:aws:iam::1:user/app"]);
    expect(labels.get("arn:aws:iam::1:role/app")).toBe("role/app");
    expect(labels.get("arn:aws:iam::1:user/app")).toBe("user/app");
  });

  test("the same resource twice is one resource", () => {
    const labels = distinctResourceLabels(["arn:aws:iam::1:role/app", "arn:aws:iam::1:role/app"]);
    expect(labels.get("arn:aws:iam::1:role/app")).toBe("app");
  });
});

describe("shortenId", () => {
  test("a GitHub workflow id reads as its repo and path", () => {
    expect(shortenId("github:https://api.github.com:workflow:ClickHouse/-shabroo:.github/workflows/master.yml:b6ddef8256ad3d6984116a4d"))
      .toBe("ClickHouse/-shabroo/.github/workflows/master.yml");
  });
  test("other GitHub visibility ids name their kind and key", () => {
    expect(shortenId("github:https://ghe.example.com/api/v3:org:acme")).toBe("org acme");
  });
  test("ARNs and long ids keep their rules", () => {
    expect(shortenId("arn:aws:iam::1:role/MyRole")).toBe("MyRole");
    expect(shortenId("x".repeat(60))).toBe(`${"x".repeat(22)}…${"x".repeat(16)}`);
  });
});
