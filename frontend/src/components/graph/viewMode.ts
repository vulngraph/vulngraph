import { useCallback, useState } from "react";

// GraphViewMode is how a graph result is shown: the canvas, or a table of its
// nodes and relationships.
export type GraphViewMode = "graph" | "table";

// TABLE_DEFAULT_MIN_NODES is where the canvas stops being readable at a glance:
// fitting this many nodes zooms out past the point where node names render, so
// the person sees an unlabelled cloud of dots until they click each one.
export const TABLE_DEFAULT_MIN_NODES = 40;

// defaultViewMode picks the view for a result the person has not chosen one
// for. A table when the canvas would show no names — a large result renders as
// dots, and nodes without a name would show raw ids — and the graph otherwise,
// where the shape of a small result is the point.
export function defaultViewMode(nodes: { id: string; label: string }[]): GraphViewMode {
  if (nodes.length >= TABLE_DEFAULT_MIN_NODES) return "table";
  const unnamed = nodes.filter((n) => !n.label || n.label === n.id).length;
  return nodes.length > 0 && unnamed * 2 > nodes.length ? "table" : "graph";
}

const STORAGE_PREFIX = "vg.graphView.";

function readStored(key: string | undefined): GraphViewMode | null {
  if (!key) return null;
  try {
    const v = window.localStorage.getItem(STORAGE_PREFIX + key);
    return v === "graph" || v === "table" ? v : null;
  } catch {
    return null;
  }
}

function writeStored(key: string | undefined, mode: GraphViewMode) {
  if (!key) return;
  try {
    window.localStorage.setItem(STORAGE_PREFIX + key, mode);
  } catch {
    // Storage blocked (private window, quota): the choice lasts this page only.
  }
}

// useGraphViewMode remembers the person's graph/table choice per page (viewKey)
// and falls back to defaultViewMode until they make one. With no viewKey the
// choice is kept for the component's lifetime only.
export function useGraphViewMode(
  viewKey: string | undefined,
  nodes: { id: string; label: string }[],
): [GraphViewMode, (m: GraphViewMode) => void] {
  const [chosen, setChosen] = useState<GraphViewMode | null>(() => readStored(viewKey));
  const choose = useCallback(
    (m: GraphViewMode) => {
      setChosen(m);
      writeStored(viewKey, m);
    },
    [viewKey],
  );
  return [chosen ?? defaultViewMode(nodes), choose];
}
