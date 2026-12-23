import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, test } from "vitest";
import { server } from "../../test/setup";
import { meHandler } from "../../test/handlers";
import { renderApp } from "../../test/render";
import { SETTINGS_SECTION_IDS } from "../../routes/Settings";

// A page that needs nothing from the API beyond the session, so these tests
// exercise the shell alone.
const QUIET_PAGE = "/settings?sub=appearance";

beforeEach(() => {
  localStorage.clear();
});

async function mainNav() {
  return screen.findByRole("navigation", { name: "Main" });
}

describe("mobile drawer", () => {
  test("the menu button opens the drawer; the close button, Escape and navigating close it", async () => {
    server.use(meHandler("viewer"));
    const { router } = renderApp(QUIET_PAGE);
    const nav = await mainNav();
    const open = screen.getByRole("button", { name: "Open navigation" });
    expect(nav).toHaveAttribute("data-open", "false");
    expect(open).toHaveAttribute("aria-expanded", "false");

    fireEvent.click(open);
    expect(nav).toHaveAttribute("data-open", "true");
    expect(open).toHaveAttribute("aria-expanded", "true");
    // Focus moves into the drawer.
    expect(within(nav).getByRole("button", { name: "Close navigation" })).toHaveFocus();

    fireEvent.click(within(nav).getByRole("button", { name: "Close navigation" }));
    expect(nav).toHaveAttribute("data-open", "false");

    fireEvent.click(open);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(nav).toHaveAttribute("data-open", "false");

    fireEvent.click(open);
    fireEvent.click(within(nav).getByRole("link", { name: "Alerts" }));
    await waitFor(() => expect(router.state.location.search).toMatchObject({ sub: "alerts" }));
    expect(nav).toHaveAttribute("data-open", "false");
  });
});

describe("desktop sidebar", () => {
  test("collapses to an icon rail and remembers it", async () => {
    server.use(meHandler("viewer"));
    const first = renderApp(QUIET_PAGE);
    const nav = await mainNav();
    fireEvent.click(within(nav).getByRole("button", { name: "Collapse sidebar" }));
    expect(nav).toHaveAttribute("data-rail", "true");
    // Labels stay in the accessibility tree, and each icon gets a tooltip.
    expect(within(nav).getByRole("link", { name: "Findings" })).toHaveAttribute("title", "Findings");
    first.unmount();

    renderApp(QUIET_PAGE);
    expect(await mainNav()).toHaveAttribute("data-rail", "true");
    act(() => {
      fireEvent.keyDown(window, { key: "[" });
    });
    expect(await mainNav()).toHaveAttribute("data-rail", "false");
  });

  test("a group folds away and stays folded, but the current page's group can't be folded", async () => {
    server.use(meHandler("viewer"));
    const first = renderApp(QUIET_PAGE);
    const nav = await mainNav();
    const inventory = within(nav).getByRole("button", { name: "Inventory" });
    expect(inventory).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(inventory);
    expect(inventory).toHaveAttribute("aria-expanded", "false");
    expect(within(nav).queryByRole("link", { name: "Assets" })).not.toBeInTheDocument();
    first.unmount();

    renderApp(QUIET_PAGE);
    const again = await mainNav();
    expect(within(again).queryByRole("link", { name: "Assets" })).not.toBeInTheDocument();
    // Appearance lives in System, the group of the page we are on.
    expect(within(again).getByRole("button", { name: "System" })).toBeDisabled();
    expect(within(again).getByRole("link", { name: "Appearance" })).toHaveAttribute("aria-current", "page");
  });
});

describe("theme switcher", () => {
  test("the top bar switcher applies and stores the theme, and Settings → Appearance shows the same choice", async () => {
    server.use(meHandler("viewer"));
    renderApp(QUIET_PAGE);
    const topBar = await screen.findByRole("banner");
    fireEvent.click(within(topBar).getByRole("button", { name: "Light · Neutral theme" }));
    expect(document.documentElement.dataset).toMatchObject({ theme: "light", light: "neutral" });
    expect(localStorage.getItem("graph-theme")).toBe("light-neutral");

    const appearance = screen.getByRole("region", { name: "Appearance" });
    expect(within(appearance).getByRole("button", { name: "Light · Neutral" })).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(within(appearance).getByRole("button", { name: "Dark" }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(within(topBar).getByRole("button", { name: "Dark theme" })).toHaveAttribute("aria-pressed", "true");
  });
});

describe("every page is reachable from the sidebar", () => {
  // Pages that are reached from outside the app, never from navigation.
  const NOT_IN_NAV: Record<string, string> = {
    "/oauth/consent": "the MCP OAuth consent step, opened by an MCP client's authorize redirect",
  };

  test("each routed page has a sidebar link, and each Settings section has one", async () => {
    server.use(meHandler("admin"));
    const { router } = renderApp(QUIET_PAGE);
    const nav = await mainNav();
    const hrefs = within(nav).getAllByRole("link").map((a) => a.getAttribute("href"));

    const pages = Object.values(router.routesById)
      .filter((r) => r.options.component && !r.children)
      .map((r) => r.fullPath as string)
      .filter((p) => !p.includes("$") && !(p in NOT_IN_NAV) && p !== "/settings");
    expect(pages.length).toBeGreaterThan(10);
    for (const p of pages) expect(hrefs, `no sidebar link to ${p}`).toContain(p);

    for (const id of SETTINGS_SECTION_IDS) {
      expect(hrefs, `no sidebar link to settings section ${id}`).toContain(`/settings?sub=${id}`);
    }
  });
});
