import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { FixLocationLine, repoCaveat } from "./SafetyBadge";

test("only a high-confidence repo link carries no caveat", () => {
  expect(repoCaveat("high")).toBeNull();
  expect(repoCaveat("medium")).toBe("verify repo");
  expect(repoCaveat("low")).toBe("weak match — verify repo");
  expect(repoCaveat(undefined)).toBe("unverified — verify repo");
  expect(repoCaveat("")).toBe("unverified — verify repo");
  expect(repoCaveat("declared")).toBe("unverified — verify repo");
});

test("a low-confidence deploying repo is flagged, with the server's reason as the tooltip", () => {
  const hint =
    "Change the configuration in org/api and redeploy (link is low-confidence: name-only match — verify it is the right repo)";
  render(<FixLocationLine fix={{ kind: "source_repo", repo: "org/api", confidence: "low", hint }} />);
  expect(screen.getByText("(weak match — verify repo)")).toBeInTheDocument();
  expect(screen.getByText("org/api").closest("[title]")).toHaveAttribute("title", hint);
});

test("a repo link with no confidence is flagged, not shown as certain", () => {
  render(<FixLocationLine fix={{ kind: "source_repo", repo: "org/api" }} />);
  expect(screen.getByText("(unverified — verify repo)")).toBeInTheDocument();
});

test("a high-confidence deploying repo carries no caveat", () => {
  render(<FixLocationLine fix={{ kind: "source_repo", repo: "org/api", confidence: "high" }} />);
  expect(screen.getByText("org/api")).toBeInTheDocument();
  expect(screen.queryByText(/verify repo/)).not.toBeInTheDocument();
});
