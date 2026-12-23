import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

// The theme store caches its snapshot per module, so each test imports a
// fresh copy after arranging storage and the OS preference.
async function freshTheme() {
  vi.resetModules();
  return import("./theme");
}

type Listener = (e: { matches: boolean }) => void;

function stubSystem(prefersDark: boolean) {
  const listeners = new Set<Listener>();
  const mql = {
    matches: prefersDark,
    addEventListener: (_: string, l: Listener) => listeners.add(l),
    removeEventListener: (_: string, l: Listener) => listeners.delete(l),
  };
  window.matchMedia = vi.fn(() => mql) as unknown as typeof window.matchMedia;
  return {
    change(dark: boolean) {
      mql.matches = dark;
      listeners.forEach((l) => l({ matches: dark }));
    },
  };
}

beforeEach(() => {
  localStorage.clear();
});
afterEach(() => {
  vi.restoreAllMocks();
  (window as { matchMedia?: unknown }).matchMedia = undefined;
  document.documentElement.removeAttribute("data-theme");
  document.documentElement.removeAttribute("data-light");
});

describe("system default", () => {
  test("with nothing stored, a dark OS gets Dark and a light OS gets Light · Neutral", async () => {
    stubSystem(true);
    let t = await freshTheme();
    expect(renderHook(() => t.useTheme()).result.current).toMatchObject({ mode: "system", resolved: "dark" });

    stubSystem(false);
    t = await freshTheme();
    expect(renderHook(() => t.useTheme()).result.current).toMatchObject({ mode: "system", resolved: "light-neutral" });
  });

  test("a browser that can't report a preference gets the dark-first default", async () => {
    const t = await freshTheme();
    expect(t.resolveTheme(t.readThemeMode(), true)).toBe("dark");
    expect(renderHook(() => t.useTheme()).result.current.resolved).toBe("dark");
  });

  test("System follows the OS when it changes while the page is open", async () => {
    const os = stubSystem(true);
    const t = await freshTheme();
    const { result } = renderHook(() => t.useTheme());
    expect(result.current.resolved).toBe("dark");
    act(() => os.change(false));
    expect(result.current.resolved).toBe("light-neutral");
  });

  test("an explicit choice ignores OS changes", async () => {
    const os = stubSystem(true);
    localStorage.setItem("graph-theme", "light");
    const t = await freshTheme();
    const { result } = renderHook(() => t.useTheme());
    act(() => os.change(false));
    act(() => os.change(true));
    expect(result.current).toMatchObject({ mode: "light", resolved: "light" });
  });
});

describe("persistence", () => {
  test("a chosen theme is stored and read back on the next load", async () => {
    stubSystem(true);
    let t = await freshTheme();
    const { result } = renderHook(() => t.useTheme());
    act(() => result.current.setMode("light-neutral"));
    expect(result.current).toMatchObject({ mode: "light-neutral", resolved: "light-neutral" });
    expect(localStorage.getItem("graph-theme")).toBe("light-neutral");

    t = await freshTheme();
    expect(renderHook(() => t.useTheme()).result.current.mode).toBe("light-neutral");
  });

  test("the old light/dark values keep working (light is Light · Vulngraph)", async () => {
    localStorage.setItem("graph-theme", "light");
    const t = await freshTheme();
    expect(t.readThemeMode()).toBe("light");
    expect(t.resolveTheme("light", true)).toBe("light");
  });

  test("an unknown stored value falls back to System", async () => {
    localStorage.setItem("graph-theme", "sepia");
    const t = await freshTheme();
    expect(t.readThemeMode()).toBe("system");
  });

  test("storage that throws never breaks the theme", async () => {
    stubSystem(false);
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("blocked"); });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("blocked"); });
    const t = await freshTheme();
    const { result } = renderHook(() => t.useTheme());
    expect(result.current.resolved).toBe("light-neutral");
    act(() => result.current.setMode("dark"));
    expect(result.current.resolved).toBe("dark");
  });
});

test("applyTheme sets the attributes the stylesheet keys on", async () => {
  const t = await freshTheme();
  const root = document.documentElement;
  t.applyTheme("light");
  expect(root.dataset).toMatchObject({ theme: "light", light: "vulngraph" });
  t.applyTheme("light-neutral");
  expect(root.dataset).toMatchObject({ theme: "light", light: "neutral" });
  t.applyTheme("dark");
  expect(root.dataset.theme).toBe("dark");
  expect(root.dataset.light).toBeUndefined();
});
