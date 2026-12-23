import type { LucideIcon } from "lucide-react";
import { Monitor, Moon, Sun, SunDim } from "lucide-react";
import { THEME_OPTIONS, useTheme, type ThemeMode } from "../lib/theme";

const ICONS: Record<ThemeMode, LucideIcon> = {
  light: Sun,
  "light-neutral": SunDim,
  dark: Moon,
  system: Monitor,
};

// ThemeSwitcher is the segmented theme control. Icon-only in the top bar;
// with labels in Settings → Appearance.
export function ThemeSwitcher({ labels = false }: { labels?: boolean }) {
  const { mode, setMode } = useTheme();
  return (
    <div className="vg-seg" role="group" aria-label="Theme">
      {THEME_OPTIONS.map((o) => {
        const Icon = ICONS[o.mode];
        return (
          <button
            key={o.mode}
            type="button"
            aria-pressed={mode === o.mode}
            aria-label={labels ? undefined : `${o.label} theme`}
            title={`${o.label} theme`}
            onClick={() => setMode(o.mode)}
          >
            <Icon className="h-[15px] w-[15px]" aria-hidden="true" />
            {labels && <span>{o.label}</span>}
          </button>
        );
      })}
    </div>
  );
}
