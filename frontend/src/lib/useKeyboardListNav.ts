import { useEffect, useRef, useState } from "react";

// Tracks an id, not an index, so a reordered or filtered list cannot open a
// different row under an existing selection.
export function useKeyboardListNav(ids: string[], onOpen: (id: string) => void, enabled = true) {
  const [activeId, setActiveId] = useState<string | null>(null);
  const rowRef = useRef<HTMLTableRowElement>(null);
  const current = activeId && ids.includes(activeId) ? activeId : null;
  const idsRef = useRef(ids);
  const onOpenRef = useRef(onOpen);
  const currentRef = useRef(current);
  idsRef.current = ids;
  onOpenRef.current = onOpen;
  currentRef.current = current;

  useEffect(() => {
    if (activeId && !current) setActiveId(null);
  }, [activeId, current]);

  useEffect(() => {
    if (current) rowRef.current?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
  }, [current]);

  useEffect(() => {
    function keydown(e: KeyboardEvent) {
      if (!enabled || e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey || e.isComposing || document.querySelector('[role="dialog"], [role="menu"], [role="listbox"]')) return;
      if (!["j", "k", "Enter", "Escape"].includes(e.key)) return;
      const target = e.target instanceof Element ? e.target : document.activeElement;
      if (target?.closest('input, textarea, select, [contenteditable]')) return;
      // Keep native Enter behavior on controls instead of opening a row.
      if (target?.closest('button, a, [role="button"]') && e.key === "Enter") return;
      const ids = idsRef.current;
      const current = currentRef.current;
      const i = current ? ids.indexOf(current) : -1;
      if (e.key === "j" && ids.length) {
        e.preventDefault();
        setActiveId(ids[Math.min(i + 1, ids.length - 1)]);
      } else if (e.key === "k" && ids.length) {
        e.preventDefault();
        setActiveId(ids[i < 0 ? ids.length - 1 : Math.max(0, i - 1)]);
      } else if (e.key === "Enter" && current) {
        e.preventDefault();
        onOpenRef.current(current);
      } else if (e.key === "Escape" && current) {
        e.preventDefault();
        setActiveId(null);
      }
    }
    window.addEventListener("keydown", keydown);
    return () => window.removeEventListener("keydown", keydown);
  }, [enabled]);

  return { activeId: current, rowRef };
}
