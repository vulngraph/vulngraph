import { http, HttpResponse } from "msw";
import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const base = {
  source: "cspm", type: "exposure", severity: "high", score: 92, score_band: "page",
  resource_id: "arn:aws:ec2:eu-west-1:111122223333:instance/i-0abc", detected_at: "2026-06-10T00:00:00Z",
  enrichment_state: "enriched",
};

// On a phone the worklist drops the Resource column, but never the evidence:
// a row whose reason was not recorded must still say so, under its title.
test("the must-fix evidence column is kept at phone width; only Resource drops", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", () =>
      HttpResponse.json({
        items: [
          { ...base, id: "f1", title: "SSH open to the internet", must_fix_reason: "reachable from the internet, exploited in the wild" },
          { ...base, id: "f2", title: "Bucket readable by anyone" },
        ],
        next_cursor: "",
      }),
    ),
  );
  renderApp("/investigate/findings");

  const missing = await screen.findByText("evidence reason not recorded");
  const evidenced = screen.getByText("reachable from the internet, exploited in the wild");
  for (const el of [missing, evidenced]) {
    const cell = el.closest("td")!;
    expect(cell).toHaveAttribute("data-cell", "why");
    // Not hidden on phones (vg-col-optional is display:none under 768px)…
    expect(cell).not.toHaveClass("vg-col-optional");
    // …but stacked as a full-width line under the title.
    expect(cell).toHaveClass("max-md:basis-full");
  }
  const resource = screen.getAllByTitle(base.resource_id)[0].closest("td")!;
  expect(resource).toHaveClass("vg-col-optional");
});

// A routine finding on an exposed resource reads what enrichment stored for it,
// as the finding page does, never "Not urgent".
test("a list row's urgency badge carries the stored public-access verdict", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", () =>
      HttpResponse.json({
        items: [
          { ...base, id: "f1", title: "ALB is internet-facing", must_fix_class: "routine", public_access: "possible" },
          { ...base, id: "f2", title: "Lambda URL is public", must_fix_class: "routine", public_access: "observed" },
          { ...base, id: "f3", title: "Bucket versioning off", must_fix_class: "routine" },
        ],
        next_cursor: "",
      }),
    ),
  );
  renderApp("/investigate/findings");

  expect(await screen.findByText(/Possibly exposed · no exploit evidence/)).toBeInTheDocument();
  expect(screen.getByText(/^Exposed · no exploit evidence/)).toBeInTheDocument();
  expect(screen.getAllByText(/Not urgent/)).toHaveLength(1);
});

test("urgent titles open the full finding and Preview opens the panel", async () => {
  server.use(meHandler("viewer"), http.get("/api/findings", () => HttpResponse.json({ items: [{ ...base, id: "f1", title: "A finding", must_fix_class: "must_fix", must_fix_reason: "active compromise detected · blast radius unmeasured" }], next_cursor: "" })));
  renderApp("/investigate/findings?view=urgent");
  expect(await screen.findByRole("link", { name: "A finding" })).toHaveAttribute("href", "/investigate/findings/f1");
  expect(screen.getByRole("button", { name: "Preview A finding" })).toBeInTheDocument();
  expect(screen.getByText("blast radius unmeasured")).toBeInTheDocument();
  expect(screen.getByText("Details").closest("details")).not.toHaveAttribute("open");
});
