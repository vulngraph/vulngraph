import { http, HttpResponse } from "msw";
import { screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { renderWithClient } from "../test/render";
import { CodeFixLinks } from "./CodeFixLinks";

const link = {
  id: "l1",
  repo: "acme-corp/infra",
  path: "modules/net/main.tf",
  pr_number: 7,
  pr_url: "https://github.com/acme-corp/infra/pull/7",
  gate: "pr_review",
  linked_by: "ops@example.com",
  linked_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
  state: "open",
  merged_at: null,
  outcome: "",
  outcome_at: null,
  flagged: false,
  outside_files: 0,
  last_polled_at: null,
};

function serve(links: unknown[]) {
  server.use(http.get("/api/findings/f1/code-fix", () => HttpResponse.json({ links })));
  renderWithClient(<CodeFixLinks findingId="f1" />);
}

test("shows nothing when no pull request is linked", async () => {
  serve([]);
  await new Promise((r) => setTimeout(r, 50));
  expect(screen.queryByRole("region", { name: "Code fix pull requests" })).not.toBeInTheDocument();
});

test("an open pull request shows its state and who approved it", async () => {
  serve([link]);
  const section = await screen.findByRole("region", { name: "Code fix pull requests" });
  const anchor = within(section).getByRole("link", { name: "acme-corp/infra #7" });
  expect(anchor).toHaveAttribute("href", "https://github.com/acme-corp/infra/pull/7");
  expect(within(section).getByText("Open")).toBeInTheDocument();
  expect(within(section).getByText("approved by GitHub's required review")).toBeInTheDocument();
  expect(within(section).queryByText(/Fixed by/)).not.toBeInTheDocument();
});

test("a merged pull request that fixed the finding reads as fixed by the PR", async () => {
  serve([{ ...link, state: "merged", merged_at: new Date().toISOString(), outcome: "fixed", gate: "vulngraph_approval" }]);
  expect(await screen.findByText("Fixed by PR #7")).toBeInTheDocument();
  expect(screen.getByText("Merged")).toBeInTheDocument();
  expect(screen.getByText("plan approved in Vulngraph")).toBeInTheDocument();
});

test("a merge that changed nothing is flagged, and a merge not yet synced says it is waiting", async () => {
  serve([
    { ...link, id: "l1", state: "merged", merged_at: new Date().toISOString(), outcome: "merged_unchanged", flagged: true, outside_files: 2 },
    { ...link, id: "l2", pr_number: 8, pr_url: "https://github.com/acme-corp/infra/pull/8", state: "merged", merged_at: new Date().toISOString() },
  ]);
  expect(await screen.findByText(/Merged, but the resource is unchanged/)).toBeInTheDocument();
  expect(screen.getByText(/also changes 2 other files/)).toBeInTheDocument();
  expect(screen.getByText(/Waiting for the next sync of the resource/)).toBeInTheDocument();
});

test("a closed pull request is not called merged, and a non-https address is not a link", async () => {
  serve([{ ...link, state: "closed", pr_url: "javascript:alert(1)", poll_error: "rate limited" }]);
  expect(await screen.findByText("Closed, not merged")).toBeInTheDocument();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
  expect(screen.getByText(/Could not be refreshed: rate limited/)).toBeInTheDocument();
});
