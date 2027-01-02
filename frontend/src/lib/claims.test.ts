import { expect, test } from "vitest";
import { checkText, valueParts } from "./claims";
import type { Note } from "./api";

test("an unobserved check is described as a declaration", () => {
  expect(checkText({ check: { state: "unobserved", checked_at: "2026-01-01T00:00:00Z", changed_at: null } }, () => "now"))
    .toBe("Declared (not independently observed)");
});

test("formats environment claims with their risk tier only when different", () => {
  const env = (label: string, tier: string) => valueParts({ relation: "environment" as Note["relation"], value: { label, tier } });
  expect(env("customer-dedicated", "prod")).toEqual([{ label: "environment", text: "customer-dedicated (→ prod)" }]);
  expect(env("prod", "prod")).toEqual([{ label: "environment", text: "prod" }]);
});
