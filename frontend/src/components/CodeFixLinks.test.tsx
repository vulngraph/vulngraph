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
  linked_by: "ops",
  linked_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
  state: "open",
  merged_at: null,
  outcome: "",
  outcome_at: null,
  flagged: false,
  outside_files: 0,
  outside_files_incomplete: false,
  last_polled_at: null,
};

function serve(links: unknown[]) {
  server.use(
    http.get("/api/findings/f1/code-fix", () => HttpResponse.json({ links })),
  );
  renderWithClient(<CodeFixLinks findingId="f1" />);
}

test("a refused code-fix read is not presented as an empty list", async () => {
  server.use(http.get("/api/findings/f1/code-fix", () => HttpResponse.json({ detail: "code fixes unavailable for scoped credentials" }, { status: 403 })));
  renderWithClient(<CodeFixLinks findingId="f1" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("code fixes unavailable for scoped credentials");
});

test("shows nothing when no pull request is linked", async () => {
  serve([]);
  await new Promise((r) => setTimeout(r, 50));
  expect(
    screen.queryByRole("region", { name: "Code fix pull requests" }),
  ).not.toBeInTheDocument();
});

test("an open pull request shows its state and who approved it", async () => {
  serve([link]);
  const section = await screen.findByRole("region", {
    name: "Code fix pull requests",
  });
  const anchor = within(section).getByRole("link", {
    name: "acme-corp/infra #7",
  });
  expect(anchor).toHaveAttribute(
    "href",
    "https://github.com/acme-corp/infra/pull/7",
  );
  expect(within(section).getByText("Open")).toBeInTheDocument();
  expect(
    within(section).getByText("approved by GitHub's required review"),
  ).toBeInTheDocument();
  expect(within(section).queryByText(/Fixed by/)).not.toBeInTheDocument();
});

test("a merged pull request followed by a resolved finding reads as resolved after the merge, not as fixed by the PR", async () => {
  serve([
    {
      ...link,
      state: "merged",
      merged_at: new Date().toISOString(),
      outcome: "fixed",
      gate: "vulngraph_approval",
    },
  ]);
  expect(
    await screen.findByText("Resolved after PR #7 merged"),
  ).toBeInTheDocument();
  expect(screen.queryByText(/Fixed by/)).not.toBeInTheDocument();
  expect(screen.getByText("Merged")).toBeInTheDocument();
  expect(screen.getByText("plan approved in Vulngraph")).toBeInTheDocument();
});

test("a merge that changed nothing is flagged, and a merge not yet synced says it is waiting", async () => {
  serve([
    {
      ...link,
      id: "l1",
      state: "merged",
      merged_at: new Date().toISOString(),
      outcome: "merged_unchanged",
      flagged: true,
      outside_files: 2,
    },
    {
      ...link,
      id: "l2",
      pr_number: 8,
      pr_url: "https://github.com/acme-corp/infra/pull/8",
      state: "merged",
      merged_at: new Date().toISOString(),
    },
  ]);
  expect(
    await screen.findByText(/Merged, but the resource is unchanged/),
  ).toBeInTheDocument();
  expect(screen.getByText(/also changes 2 other files/)).toBeInTheDocument();
  expect(
    screen.getByText(/Waiting for the next sync of the resource/),
  ).toBeInTheDocument();
});

test("a closed pull request is not called merged, and a non-https address is not a link", async () => {
  serve([
    {
      ...link,
      state: "closed",
      pr_url: "javascript:alert(1)",
      poll_error:
        "the pull request could not be refreshed from GitHub on the last check",
    },
  ]);
  expect(await screen.findByText("Closed, not merged")).toBeInTheDocument();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
  expect(
    screen.getByText(/could not be refreshed from GitHub/),
  ).toBeInTheDocument();
  expect(screen.queryByText(/ops@/)).not.toBeInTheDocument();
});

test("a file count that is a lower bound says more were not read", async () => {
  serve([{ ...link, outside_files: 3, outside_files_incomplete: true }]);
  expect(
    await screen.findByText(
      /also changes 3\+ other files \(more were not read\)/,
    ),
  ).toBeInTheDocument();
});

test("a link that stopped being tracked says so", async () => {
  serve([
    {
      ...link,
      poll_error:
        "tracking stopped: no final result within the tracking window",
    },
  ]);
  expect(await screen.findByText(/tracking stopped/)).toBeInTheDocument();
});
