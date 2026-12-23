import { useSyncExternalStore } from "react";

// Theme choice for this browser. "system" follows the OS: dark when it prefers
// dark, Light · Neutral otherwise. The choice is stored per viewer in
// localStorage; public/theme-boot.js applies the same rules before first paint
// so the page never flashes the wrong theme, and must stay in step with this.

export type ThemeMode = "system" | "dark" | "light" | "light-neutral";
export type ResolvedTheme = "dark" | "light" | "light-neutral";

export const THEME_STORAGE_KEY = "graph-theme";

export const THEME_OPTIONS: { mode: ThemeMode; label: string }[] = [
  { mode: "light", label: "Light · Vulngraph" },
  { mode: "light-neutral", label: "Light · Neutral" },
  { mode: "dark", label: "Dark" },
  { mode: "system", label: "System" },
];

function isThemeMode(v: unknown): v is ThemeMode {
  return v === "system" || v === "dark" || v === "light" || v === "light-neutral";
}

// Storage can throw (private windows, blocked site data) or hold a value from
// an older build; either way the viewer gets the system default.
export function readThemeMode(): ThemeMode {
  try {
    const v = localStorage.getItem(THEME_STORAGE_KEY);
    return isThemeMode(v) ? v : "system";
  } catch {
    return "system";
  }
}

function writeThemeMode(mode: ThemeMode) {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, mode);
  } catch {
    // The choice still applies for this page view; it just won't persist.
  }
}

function darkQuery(): MediaQueryList | null {
  return typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-color-scheme: dark)")
    : null;
}

// systemPrefersDark defaults to dark when the browser can't say, matching the
// app's dark-first design.
function systemPrefersDark(): boolean {
  const q = darkQuery();
  return q ? q.matches : true;
}

export function resolveTheme(mode: ThemeMode, prefersDark: boolean): ResolvedTheme {
  if (mode === "system") return prefersDark ? "dark" : "light-neutral";
  return mode;
}

export function applyTheme(theme: ResolvedTheme) {
  const root = document.documentElement;
  root.setAttribute("data-theme", theme === "dark" ? "dark" : "light");
  if (theme === "dark") root.removeAttribute("data-light");
  else root.setAttribute("data-light", theme === "light-neutral" ? "neutral" : "vulngraph");
}

// A tiny external store so the top bar, Settings → Appearance and the graph
// canvas all see the same theme without a provider. AppShell applies the
// resolved theme to <html>.
type Snapshot = { mode: ThemeMode; resolved: ResolvedTheme };

let snapshot: Snapshot | null = null;
const listeners = new Set<() => void>();
let watched: MediaQueryList | null = null;

function compute(mode: ThemeMode): Snapshot {
  return { mode, resolved: resolveTheme(mode, systemPrefersDark()) };
}

function current(): Snapshot {
  if (!snapshot) snapshot = compute(readThemeMode());
  return snapshot;
}

function publish(next: Snapshot) {
  snapshot = next;
  listeners.forEach((l) => l());
}

export function setThemeMode(mode: ThemeMode) {
  writeThemeMode(mode);
  publish(compute(mode));
}

function onSystemChange() {
  const s = current();
  if (s.mode === "system") publish(compute("system"));
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (listeners.size === 1) {
    watched = darkQuery();
    watched?.addEventListener?.("change", onSystemChange);
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      watched?.removeEventListener?.("change", onSystemChange);
      watched = null;
    }
  };
}

export function useTheme(): Snapshot & { setMode: (m: ThemeMode) => void } {
  const s = useSyncExternalStore(subscribe, current, current);
  return { ...s, setMode: setThemeMode };
}
