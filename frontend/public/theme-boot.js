// Applies the stored theme before first paint so the page never flashes the
// wrong one. Mirrors resolveTheme/applyTheme in src/lib/theme.ts; keep in step.
(function () {
  var mode = "system";
  try {
    mode = localStorage.getItem("graph-theme") || "system";
  } catch (e) {
    // Storage blocked: fall back to the system preference.
  }
  if (mode !== "dark" && mode !== "light" && mode !== "light-neutral") {
    var dark = !window.matchMedia || window.matchMedia("(prefers-color-scheme: dark)").matches;
    mode = dark ? "dark" : "light-neutral";
  }
  var root = document.documentElement;
  if (mode === "dark") {
    root.setAttribute("data-theme", "dark");
  } else {
    root.setAttribute("data-theme", "light");
    root.setAttribute("data-light", mode === "light" ? "vulngraph" : "neutral");
  }
})();
