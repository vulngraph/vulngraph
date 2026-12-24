import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { PREVIEW_PREFETCH_ROWS } from "../lib/queries";

const ROWS = PREVIEW_PREFETCH_ROWS + 2;

// GET /api/findings/{id} runs a blast walk, so the worklist warms it for its
// first rows and for a focused link, never for every link a pointer crosses,
// and a warmed read is not repeated while it is fresh.
test("the worklist prefetches a finding for its first rows and focused links only", async () => {
  const detailReads: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", () =>
      HttpResponse.json({
        items: Array.from({ length: ROWS }, (_, i) => ({
          id: `f${i}`, title: `Finding ${i}`, source: "cspm", type: "exposure", severity: "high",
          score: 90, score_band: "page", resource_id: `r${i}`, detected_at: "2026-06-10T00:00:00Z", enrichment_state: "enriched",
        })),
        next_cursor: "",
      })),
    http.get("/api/findings/:id", ({ params }) => {
      // Only finding ids; the page's own /api/findings/summary also matches.
      if (/^f\d+$/.test(String(params.id))) detailReads.push(String(params.id));
      return HttpResponse.json({ id: params.id });
    }),
  );
  renderApp("/investigate/findings?view=urgent");
  const last = await screen.findByText(`Finding ${ROWS - 1}`);
  const lastRow = last.closest("tr")!;
  const lastOpen = lastRow.querySelector("a")!;

  // A row past the preview, and its link under the pointer: chunk only.
  fireEvent.mouseEnter(lastRow);
  fireEvent.mouseEnter(lastOpen);
  await new Promise((r) => setTimeout(r, 150));
  expect(detailReads).toEqual([]);

  // A first row under the pointer, twice: one read.
  const firstRow = screen.getByText("Finding 0").closest("tr")!;
  fireEvent.mouseEnter(firstRow);
  await waitFor(() => expect(detailReads).toEqual(["f0"]));
  fireEvent.mouseEnter(firstRow);
  await new Promise((r) => setTimeout(r, 50));
  expect(detailReads).toEqual(["f0"]);

  // Keyboard focus on any row's link warms it.
  fireEvent.focus(lastOpen);
  await waitFor(() => expect(detailReads).toEqual(["f0", `f${ROWS - 1}`]));
});
