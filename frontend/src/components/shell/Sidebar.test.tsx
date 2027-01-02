import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, test } from "vitest";
import { server } from "../../test/setup";
import { meHandler } from "../../test/handlers";
import { renderApp } from "../../test/render";
import { SETTINGS_SECTION_IDS } from "../../routes/settingsSections";

// A page that needs nothing from the API beyond the session, so these tests
// exercise the shell alone.
const QUIET_PAGE = "/settings?sub=appearance";

beforeEach(() => {
  localStorage.clear();
});

// The shell draws before /api/auth/me answers; the signed-in email in the top
// bar marks the session (and so the role's sidebar entries) as loaded.
async function mainNav() {
  await screen.findByTitle(/@example\.com$/);
  return screen.getByRole("navigation", { name: "Main" });
}

// Wait for QUIET_PAGE and return the sidebar (drawer on a phone, column on desktop).
async function quietSidebar() {
  await mainNav();
  // The shell can render before the lazy Appearance route finishes loading.
  await screen.findByRole("region", { name: "Appearance" });
  return document.getElementById("app-sidebar")!;
}

describe("mobile drawer", () => {
  test("the menu button opens the drawer; the close button, Escape and navigating close it", async () => {
    server.use(meHandler("viewer"));
    const { router } = renderApp(QUIET_PAGE);
    const drawer = await quietSidebar();
    const open = screen.getByRole("button", { name: "Open navigation" });
    expect(drawer).toHaveAttribute("data-open", "false");
    expect(open).toHaveAttribute("aria-expanded", "false");
    // Closed, it is plain navigation, not a dialog.
    expect(screen.queryByRole("dialog", { name: "Navigation" })).not.toBeInTheDocument();

    open.focus();
    fireEvent.click(open);
    expect(drawer).toHaveAttribute("data-open", "true");
    expect(open).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("dialog", { name: "Navigation" })).toBe(drawer);
    expect(drawer).toHaveAttribute("aria-modal", "true");
    // Focus moves into the drawer, and goes back to the menu button on close.
    const close = within(drawer).getByRole("button", { name: "Close navigation" });
    expect(close).toHaveFocus();
    fireEvent.click(close);
    expect(drawer).toHaveAttribute("data-open", "false");
    expect(open).toHaveFocus();

    fireEvent.click(open);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(drawer).toHaveAttribute("data-open", "false");
    expect(open).toHaveFocus();

    fireEvent.click(open);
    fireEvent.click(within(drawer).getByRole("button", { name: "System" }));
    fireEvent.click(within(drawer).getByRole("link", { name: "Alerts" }));
    await waitFor(() => expect(router.state.location.search).toMatchObject({ sub: "alerts" }));
    expect(drawer).toHaveAttribute("data-open", "false");
  });

  test("Tab stays inside the open drawer", async () => {
    server.use(meHandler("viewer"));
    renderApp(QUIET_PAGE);
    const drawer = await quietSidebar();
    // jsdom has no layout, so give every control an offsetParent.
    Object.defineProperty(HTMLElement.prototype, "offsetParent", { configurable: true, get() { return document.body; } });
    try {
      fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
      const focusable = Array.from(drawer.querySelectorAll<HTMLElement>("a[href], button:not([disabled])"));
      const [first, last] = [focusable[0], focusable[focusable.length - 1]];
      last.focus();
      fireEvent.keyDown(last, { key: "Tab" });
      expect(first).toHaveFocus();
      fireEvent.keyDown(first, { key: "Tab", shiftKey: true });
      expect(last).toHaveFocus();
    } finally {
      delete (HTMLElement.prototype as { offsetParent?: unknown }).offsetParent;
    }
  });
});

describe("desktop sidebar", () => {
  test("collapses to an icon rail and remembers it", async () => {
    server.use(meHandler("viewer"));
    const first = renderApp(QUIET_PAGE);
    const side = await quietSidebar();
    fireEvent.click(within(side).getByRole("button", { name: "Collapse sidebar" }));
    expect(side).toHaveAttribute("data-rail", "true");
    // Labels stay in the accessibility tree, and each icon gets a tooltip.
    expect(within(side).getByRole("link", { name: "Findings" })).toHaveAttribute("title", "Findings");
    first.unmount();

    renderApp(QUIET_PAGE);
    expect(await quietSidebar()).toHaveAttribute("data-rail", "true");
    act(() => {
      fireEvent.keyDown(window, { key: "[" });
    });
    expect(await quietSidebar()).toHaveAttribute("data-rail", "false");
  });

  test("a group folds away and stays folded, but the current page's group can't be folded", async () => {
    server.use(meHandler("viewer"));
    const first = renderApp(QUIET_PAGE);
    await quietSidebar();
    const nav = await mainNav();
    const inventory = within(nav).getByRole("button", { name: "Inventory" });
    expect(inventory).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(inventory);
    expect(inventory).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(inventory);
    expect(inventory).toHaveAttribute("aria-expanded", "false");
    expect(within(nav).queryByRole("link", { name: "Assets" })).not.toBeInTheDocument();
    first.unmount();

    renderApp(QUIET_PAGE);
    await quietSidebar();
    const again = await mainNav();
    expect(within(again).queryByRole("link", { name: "Assets" })).not.toBeInTheDocument();
    // Appearance belongs to System, the group of the page we are on.
    expect(within(again).getByRole("button", { name: "System" })).toBeDisabled();
    expect(within(again).getByRole("link", { name: "Ownership" })).toBeInTheDocument();
  });
});

describe("theme switcher", () => {
  test("the top bar switcher applies and stores the theme, and Settings → Appearance shows the same choice", async () => {
    server.use(meHandler("viewer"));
    renderApp(QUIET_PAGE);
    const appearance = await screen.findByRole("region", { name: "Appearance" });
    const topBar = await screen.findByRole("banner");
    fireEvent.click(within(topBar).getByRole("button", { name: "Light · Neutral theme" }));
    expect(document.documentElement.dataset).toMatchObject({ theme: "light", light: "neutral" });
    expect(localStorage.getItem("graph-theme")).toBe("light-neutral");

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
    for (const name of ["Inventory", "Agent", "System"]) fireEvent.click(within(nav).getByRole("button", { name }));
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

// Every sidebar icon is monochrome: drawn in currentColor at one stroke width
// and size, with no fixed colour class or fill of its own, so only the active
// entry's icon turns teal, through CSS (.vg-nav-item[aria-current="page"] svg).
test("every sidebar icon is monochrome; only CSS colours the active one", async () => {
  server.use(meHandler("admin"));
  renderApp(QUIET_PAGE);
  const nav = await mainNav();
  for (const name of ["Inventory", "Agent"]) fireEvent.click(within(nav).getByRole("button", { name }));
  const icons = Array.from(nav.querySelectorAll("a.vg-nav-item svg"));
  expect(icons.length).toBeGreaterThan(10);
  const widths = new Set<string | null>();
  const sizes = new Set<string>();
  for (const svg of icons) {
    const label = svg.closest("a")?.textContent ?? "";
    expect(svg.getAttribute("stroke"), label).toBe("currentColor");
    widths.add(svg.getAttribute("stroke-width"));
    sizes.add(`${svg.getAttribute("width")}x${svg.getAttribute("height")} ${svg.getAttribute("class")?.match(/h-\d+ w-\d+/)?.[0]}`);
    expect(svg.getAttribute("class") ?? "", label).not.toMatch(/\btext-(?!text)\w+/);
    for (const el of [svg, ...Array.from(svg.querySelectorAll("*"))]) {
      for (const attr of ["fill", "stroke", "color"]) {
        const v = el.getAttribute(attr);
        if (v !== null) expect(["none", "currentColor"], `${label}: ${el.tagName} ${attr}=${v}`).toContain(v);
      }
      expect(el.getAttribute("style") ?? "", label).not.toMatch(/color|fill|stroke/);
    }
  }
  expect(widths.size, "one stroke width").toBe(1);
  expect(sizes.size, "one size").toBe(1);
});

test("defaults to triage open and expands the active group", async () => {
  server.use(meHandler("viewer"));
  renderApp("/settings?sub=appearance");
  const nav = await mainNav();
  expect(within(nav).getByRole("button", { name: "Triage" })).toHaveAttribute("aria-expanded", "true");
  expect(within(nav).getByRole("button", { name: "Inventory" })).toHaveAttribute("aria-expanded", "false");
  expect(within(nav).getByRole("button", { name: "Agent" })).toHaveAttribute("aria-expanded", "false");
  expect(within(nav).getByRole("button", { name: "System" })).toHaveAttribute("aria-expanded", "true");
  expect(within(nav).getByRole("button", { name: "System" })).toBeDisabled();
});
