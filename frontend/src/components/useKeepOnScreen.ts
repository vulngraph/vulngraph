import { useLayoutEffect, type RefObject } from "react";

const MARGIN = 8;

// useKeepOnScreen nudges an open popover sideways so it stays inside the
// viewport, while staying anchored next to its trigger. Its width is already
// capped to the viewport in CSS (.vg-popover), so a shift is always enough.
// It uses the `translate` property, which composes with any transform the
// popover or its ancestors carry.
export function useKeepOnScreen(ref: RefObject<HTMLElement | null>, open: boolean) {
  useLayoutEffect(() => {
    const el = ref.current;
    if (!open || !el) return;
    function place() {
      if (!el) return;
      el.style.translate = "";
      const r = el.getBoundingClientRect();
      let dx = 0;
      if (r.right > window.innerWidth - MARGIN) dx = window.innerWidth - MARGIN - r.right;
      if (r.left + dx < MARGIN) dx = MARGIN - r.left;
      if (dx !== 0) el.style.translate = `${Math.round(dx)}px`;
    }
    place();
    window.addEventListener("resize", place);
    return () => window.removeEventListener("resize", place);
  }, [ref, open]);
}
