import { useEffect, useRef, useState } from "react";
import type { DriftFacet } from "../lib/api";

// NO_VALUE is the filter value that selects the changes with no value for a
// facet (a GitHub change has no account): the server reports that facet value
// as "", which a comma-separated URL list cannot carry.
export const NO_VALUE = "(none)";

// FilterMenu is a multi-select over one facet: each value with how many
// changes choosing it would show (the server counts it with every other
// filter applied). selected and onChange speak filter values, so the empty
// facet value is NO_VALUE there.
export function FilterMenu({
  label,
  facets,
  selected,
  onChange,
  format = (v) => v,
}: {
  label: string;
  facets: DriftFacet[];
  selected: string[];
  onChange: (next: string[]) => void;
  format?: (v: string) => string;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  // A selected value the current filters no longer match still shows, at 0,
  // so it can be cleared.
  const values = facets.map((f) => ({ ...f, value: f.value || NO_VALUE }));
  for (const s of selected) {
    if (!values.some((f) => f.value === s)) values.push({ value: s, count: 0 });
  }
  const toggle = (v: string) =>
    onChange(selected.includes(v) ? selected.filter((s) => s !== v) : [...selected, v]);
  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className={`rounded border px-2 py-1 text-[12px] transition-colors ${
          selected.length > 0 ? "border-teal/50 bg-teal/10 text-text" : "border-border text-text-2 hover:text-text"
        }`}
      >
        {label}
        {selected.length > 0 && <span className="ml-1 font-medium">· {selected.length !== 1 ? selected.length : selected[0] === NO_VALUE ? NO_VALUE : format(selected[0])}</span>}
        <span className="ml-1 text-text-3">▾</span>
      </button>
      {open && (
        <div role="listbox" aria-label={label} aria-multiselectable="true" className="vg-popover absolute left-0 z-20 mt-1 max-h-72 w-72 overflow-auto p-1">
          {values.length === 0 && <div className="px-2 py-1.5 text-[12px] text-text-3">No values in this window</div>}
          {values.map((f) => (
            <label key={f.value} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-[12px] hover:bg-surface-2">
              <input type="checkbox" checked={selected.includes(f.value)} onChange={() => toggle(f.value)} />
              <span className="min-w-0 flex-1 truncate font-mono text-text-2" title={f.value}>{f.value === NO_VALUE ? NO_VALUE : format(f.value)}</span>
              <span className="tabular-nums text-text-3">{f.count.toLocaleString()}</span>
            </label>
          ))}
          {selected.length > 0 && (
            <button type="button" onClick={() => onChange([])} className="mt-1 w-full rounded px-2 py-1 text-left text-[11px] text-text-3 hover:bg-surface-2 hover:text-text">
              Clear {label.toLowerCase()}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

// SearchBox commits its text after a pause, so typing does not refetch on
// every keystroke.
export function SearchBox({ value, onCommit }: { value: string; onCommit: (v: string) => void }) {
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  useEffect(() => {
    if (text === value) return;
    const t = setTimeout(() => onCommit(text.trim()), 300);
    return () => clearTimeout(t);
  }, [text, value, onCommit]);
  return (
    <input
      type="search"
      value={text}
      onChange={(e) => setText(e.target.value)}
      placeholder="Search name, id, IP…"
      aria-label="Search changes"
      className="graph-input w-56 py-1 text-[12px]"
    />
  );
}

export function Toggle({ checked, onChange, children }: { checked: boolean; onChange: (v: boolean) => void; children: React.ReactNode }) {
  return (
    <label className="flex cursor-pointer items-center gap-1.5 text-[12px] text-text-2">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      {children}
    </label>
  );
}
