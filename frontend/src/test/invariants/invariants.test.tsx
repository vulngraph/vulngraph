import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { server } from "../setup";
import { renderApp } from "../render";
import { scenarioFixtures, scenarioHandlers } from "./fixtures";

// Render invariants: what the UI says must follow from what the API
// returned. Each check renders real routes from one scenario's recorded GET
// responses (fixtures/<scenario>/, see fixtures.ts).
//
// A check that fails because of a known bug whose fix is on another branch
// is written it.fails (expected_fail: <fix>); once the fix merges it starts
// failing, and it.fails becomes it.

function use(scenario: string, opts?: Parameters<typeof scenarioHandlers>[1]) {
  const s = scenarioHandlers(scenario, opts);
  server.use(...s.handlers);
  return s;
}

function pageText(): string {
  return document.body.textContent ?? "";
}

describe("a floor never reads as a count", () => {
  // The queue-floor scan read 2,000 of 5,000 pending decisions and found no
  // proposal among them: zero is "none among those read".
  async function renderQueueFloor() {
    use("queue-floor");
    renderApp("/");
    // The card has read the queue once it shows either of its states.
    await waitFor(() => expect(pageText()).toMatch(/Review count incomplete|decisions checked|pending decisions were read|No verdicts waiting/));
    return pageText();
  }

  // audit9-b: a cut queue scan no longer shows the quiet zero state.
  it("Home does not say 'No verdicts waiting' when the verdict queue is a lower bound", async () => {
    expect(await renderQueueFloor()).not.toContain("No verdicts waiting");
  });

  // A zero floor is worded without the number: "at least 0" says nothing.
  it("Home does not say 'at least 0' when the verdict queue is a lower bound", async () => {
    expect(await renderQueueFloor()).not.toMatch(/at least 0\b/);
  });

  it("Drift marks counts over a window it could not count in full", async () => {
    use("drift-partial");
    renderApp("/investigate/drift");
    expect(await screen.findByText(/counts cover the newest of them/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^All ≥ 48$/ })).toBeInTheDocument();
  });
});

// sumExposed adds every count Home's drift line gives for newly exposed
// assets (newly exposed, and first seen with a public IP).
function sumExposed(text: string): number | undefined {
  if (/nothing newly exposed/.test(text)) return 0;
  const counts = [...text.matchAll(/([\d,]+)\+? (?:newly exposed|first seen with a public IP)/g)];
  if (counts.length === 0) return undefined;
  return counts.reduce((n, m) => n + Number(m[1].replace(/,/g, "")), 0);
}

describe("Home and Drift agree", () => {
  // audit9-c: Home reads its newly-exposed count from the Drift view's
  // Exposure only filter, which also lists first sightings with a public
  // address (5), not from /api/drift/events?kind=new_exposure (3).
  it("Home's newly-exposed count equals Drift's exposed total for the same window", async () => {
    use("exposure-24h");
    const home = renderApp("/");
    await waitFor(() => expect(sumExposed(pageText())).toBeDefined());
    const homeCount = sumExposed(pageText());
    home.unmount();

    renderApp("/investigate/drift?exposed=true");
    const total = await screen.findByText(/matching the filters/);
    const driftCount = Number((total.textContent ?? "").replace(/[^\d].*$/s, "").replace(/,/g, "") || NaN);
    expect(driftCount).toBe(5);
    expect(homeCount).toBe(driftCount);
  });
});

describe("a loading view never shows the previous view's numbers as current", () => {
  // audit9-c: while a new Drift window loads, the previous window's counts
  // are withheld and the view says it is updating.
  it("a stale indicator shows while a Drift window switch is loading", async () => {
    const s = use("drift-window", { hold: (f) => f.query.since === "72h" });
    renderApp("/investigate/drift");
    expect(await screen.findByRole("button", { name: /^All 48$/ })).toBeInTheDocument();

    fireEvent.click(within(screen.getByRole("group", { name: "Window" })).getByRole("button", { name: "3d" }));
    await waitFor(() => {
      const busy = document.querySelector('[aria-busy="true"]');
      const status = screen.queryByRole("status");
      expect(busy ?? status).not.toBeNull();
    });
    expect(screen.queryByRole("button", { name: /^All 48$/ })).not.toBeInTheDocument();
    expect(pageText()).not.toMatch(/\b48 changes\b/);

    s.release();
    expect(await screen.findByRole("button", { name: /^All 120$/ })).toBeInTheDocument();
  });
});

describe("an unread number renders as unknown, never as 0", () => {
  it("a Drift change whose findings and score were not read says unknown", async () => {
    use("unknown-counts");
    renderApp("/investigate/drift?view=flat");
    const view = scenarioFixtures("unknown-counts").find((f) => f.path === "/api/drift/view")!;
    const events = (view.body as { events: Record<string, unknown>[] }).events;
    const unread = events.filter((e) => Object.entries(e).some(([k, v]) => k.endsWith("_known") && v === false));
    expect(unread.length).toBeGreaterThan(0);
    for (const e of unread) {
      const row = (await screen.findByText(String(e.asset_name))).closest("tr");
      expect(row).not.toBeNull();
      const text = row!.textContent ?? "";
      if (e.findings_known === false) {
        expect(text).toContain("Findings unknown");
        expect(text).not.toMatch(/\bNo findings\b|\b0\+? findings?\b/);
      }
      if (e.score_known === false) {
        expect(text).toContain("risk ?");
        expect(text).not.toMatch(/risk 0\b/);
      }
    }
  });

  it("a Findings page whose source packages were not read says so", async () => {
    use("unknown-counts");
    renderApp("/investigate/findings?view=all&grouped=false");
    expect(await screen.findByText(/Source packages could not be read/)).toBeInTheDocument();
  });
});
