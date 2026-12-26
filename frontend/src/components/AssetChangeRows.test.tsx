import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { AssetChangeRows } from "./AssetChangeRows";

// A role's newest admin rows read "not admin, verdict known" while its live
// metadata said otherwise: the sweep that changed it changed more assets than
// it diffed. Its gap row says the changes were not recorded, never ∅ → reason.
test("a history gap row says the sweep's changes were not recorded", () => {
  render(
    <AssetChangeRows
      changes={[
        { field: "history_gap", old_value: "", new_value: "6000 assets changed in this sweep and only 5000 were diffed.", changed_at: "2026-12-25T10:00:00Z", first_recorded: false },
        { field: "meta:admin_known", old_value: "", new_value: "true", changed_at: "2026-12-24T18:21:46Z", first_recorded: true },
      ]}
    />,
  );
  expect(screen.getByText("changes not recorded")).toBeInTheDocument();
  expect(screen.getByText(/Older rows may no longer be current/)).toBeInTheDocument();
  expect(screen.queryByText("History gap")).not.toBeInTheDocument();
});

// A tag read for the first time by a new collector call is first recorded,
// not a change from ∅.
test("a first-recorded tag reads as first recorded", () => {
  render(
    <AssetChangeRows
      changes={[{ field: "tag:Environment", old_value: "", new_value: "prod", changed_at: "2026-12-25T21:32:51Z", first_recorded: true }]}
    />,
  );
  expect(screen.getByText("first recorded")).toBeInTheDocument();
  expect(screen.queryByText("∅")).not.toBeInTheDocument();
});
