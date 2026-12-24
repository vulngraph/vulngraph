import { useEffect, useRef } from "react";
import { NAV_GROUPS } from "./navItems";

// The app-wide keys. The page shortcuts come from the sidebar's own entries,
// so a new one shows up here without a second list.
const GLOBAL_KEYS: Array<{ keys: string[]; label: string }> = [
  { keys: ["⌘", "K"], label: "Search findings, assets, repositories and pages (Ctrl K elsewhere)" },
  { keys: ["/"], label: "Search" },
  { keys: ["["], label: "Collapse or expand the sidebar" },
  { keys: ["?"], label: "Show these shortcuts" },
  { keys: ["Esc"], label: "Close a dialog or panel" },
];

// ShortcutHelp is the "?" dialog listing every keyboard shortcut.
export function ShortcutHelp({ onClose }: { onClose: () => void }) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    return () => {
      if (opener && opener.isConnected) opener.focus();
    };
  }, []);
  const pages = NAV_GROUPS.flatMap((g) => g.items).filter((i) => i.shortcut);

  return (
    <>
      <div aria-hidden="true" onClick={onClose} className="vg-scrim fixed inset-0 z-50" />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="vg-shortcuts-title"
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.preventDefault();
            onClose();
          }
        }}
        className="vg-popover vg-overlay-text fixed left-1/2 top-[12vh] z-50 w-[min(480px,calc(100vw-32px))] -translate-x-1/2 p-4"
      >
        <div className="mb-3 flex items-center justify-between">
          <h2 id="vg-shortcuts-title" className="text-[15px] font-semibold text-text">Keyboard shortcuts</h2>
          <button ref={closeRef} type="button" onClick={onClose} aria-label="Close" className="text-[12px] text-text-3 hover:text-text">✕</button>
        </div>
        <ShortcutList title="Anywhere" rows={GLOBAL_KEYS} />
        <ShortcutList
          title="Go to a page"
          rows={pages.map((i) => ({ keys: [i.shortcut!], label: i.label }))}
        />
        <p className="mt-3 text-[11px] text-text-3">Single keys work when you are not typing in a field.</p>
      </div>
    </>
  );
}

function ShortcutList({ title, rows }: { title: string; rows: Array<{ keys: string[]; label: string }> }) {
  return (
    <section className="mb-3">
      <h3 className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-text-3">{title}</h3>
      <dl className="space-y-1">
        {rows.map((r) => (
          <div key={r.label} className="flex items-center justify-between gap-3 text-[13px]">
            <dt className="text-text-2">{r.label}</dt>
            <dd className="flex shrink-0 gap-1">
              {r.keys.map((k) => <kbd key={k} className="vg-kbd">{k}</kbd>)}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
