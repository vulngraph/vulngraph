import { useRouterState } from "@tanstack/react-router";
import { Menu } from "lucide-react";
import { LogOut } from "../icons";
import { ThemeSwitcher } from "../ThemeSwitcher";
import { activeEntry } from "./navItems";

// TopBar is the compact strip above every page: the phone menu button, where
// you are, who you are signed in as, the theme and sign-out. The assistant
// keeps its floating button (ChatPanel).
export function TopBar({
  email,
  onSignOut,
  mobileNavOpen,
  onOpenMobileNav,
}: {
  email: string;
  onSignOut: () => void;
  mobileNavOpen: boolean;
  onOpenMobileNav: () => void;
}) {
  const { location } = useRouterState();
  const current = activeEntry(location.pathname, location.search as Record<string, unknown>);

  return (
    <header className="vg-topbar sticky top-0 z-30 flex shrink-0 items-center gap-2 px-2 sm:gap-3 sm:px-5">
      <button
        type="button"
        onClick={onOpenMobileNav}
        aria-label="Open navigation"
        aria-expanded={mobileNavOpen}
        aria-controls="app-sidebar"
        className="rounded-btn p-2 text-text-2 hover:bg-surface-3 hover:text-text md:hidden"
      >
        <Menu className="h-5 w-5" />
      </button>

      <div className="min-w-0 flex-1 truncate text-[13px] text-text-3">
        {current && (
          <>
            {current.group.label !== "Overview" && (
              <span className="hidden sm:inline">{current.group.label} / </span>
            )}
            <span className="font-semibold text-text">{current.item.label}</span>
          </>
        )}
      </div>

      <span className="hidden max-w-[220px] truncate text-[12px] text-text-3 lg:block" title={email}>
        {email}
      </span>
      <div className="hidden md:block">
        <ThemeSwitcher />
      </div>
      <button
        type="button"
        onClick={onSignOut}
        aria-label="Sign out"
        title="Sign out"
        className="rounded-btn border border-border-strong p-2 text-text-3 transition-colors hover:bg-surface-3 hover:text-text"
      >
        <LogOut className="h-3.5 w-3.5" />
      </button>
    </header>
  );
}
