// Per-viewer UI preferences (sidebar layout and the like) in localStorage.
// Storage can be unavailable or throw — private windows, blocked site data — so
// every read falls back to the default and every write is best-effort.

export function readPref(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function writePref(key: string, value: string | null) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    // Best-effort: the preference applies for this page view only.
  }
}
