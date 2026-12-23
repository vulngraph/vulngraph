import { useTheme, type ResolvedTheme } from "../../lib/theme";

// Edge hues for the graph canvas, per theme. These are literal colours, not
// CSS variables, because React Flow keys its arrowhead markers by colour
// string. Node colours are CSS variables (--g-* in index.css). On white the
// dark theme's 400-weight hues wash out, so light themes use stronger ones.
export type EdgePalette = {
  exposed: string;
  privilege: string;
  protects: string;
  other: string;
  path: string;
};

const DARK: EdgePalette = {
  exposed: "#f87171",
  privilege: "#2dd4bf",
  protects: "#fbbf24",
  other: "#3f3f46",
  path: "#f0abfc",
};

const LIGHT: EdgePalette = {
  exposed: "#dc2626",
  privilege: "#0d9488",
  protects: "#c27803",
  other: "#a3afbd",
  path: "#a21caf",
};

export const EDGE_PALETTES: Record<ResolvedTheme, EdgePalette> = {
  dark: DARK,
  light: LIGHT,
  "light-neutral": { ...LIGHT, other: "#a1a1a1" },
};

export function useEdgePalette(): EdgePalette {
  return EDGE_PALETTES[useTheme().resolved];
}
