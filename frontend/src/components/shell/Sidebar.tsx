import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { Link, useRouterState } from "@tanstack/react-router";
import { ChevronDown, PanelLeft, X } from "lucide-react";
import { VLogomark } from "../VLogomark";
import { ThemeSwitcher } from "../ThemeSwitcher";
import { readPref, writePref } from "../../lib/prefs";
import { NAV_GROUPS, activeEntry, isActive, type NavGroup } from "./navItems";

const CLOSED_GROUPS_KEY = "graph-nav-closed-groups";

function readClosedGroups(): Set<string> {
  try {
    const v: unknown = JSON.parse(readPref(CLOSED_GROUPS_KEY) ?? '["Inventory","Agent","System"]');
    return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
  } catch {
    return new Set();
  }
}

// Sidebar is the app's main navigation. On desktop it is a column that can
// shrink to an icon rail; under 768px it is a drawer that slides in over the
// page from the top bar's menu button.
export function Sidebar({
  isAdmin,
  rail,
  onToggleRail,
  mobileOpen,
  onCloseMobile,
}: {
  isAdmin: boolean;
  rail: boolean;
  onToggleRail: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}) {
  const { location } = useRouterState();
  const search = location.search as Record<string, unknown>;
  const current = activeEntry(location.pathname, search);
  const [closed, setClosed] = useState(readClosedGroups);
  const closeRef = useRef<HTMLButtonElement>(null);
  const drawerRef = useRef<HTMLDivElement>(null);

  // The open phone drawer is a modal dialog: it closes on navigation and on
  // Escape, takes focus, keeps Tab inside, and hands focus back to whatever
  // opened it (the top bar's menu button) when it closes.
  useEffect(() => {
    onCloseMobile();
  }, [location.pathname, location.searchStr, onCloseMobile]);
  useEffect(() => {
    if (!mobileOpen) return;
    const opener = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onCloseMobile();
    }
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      if (opener && opener.isConnected) opener.focus();
    };
  }, [mobileOpen, onCloseMobile]);

  function trapTab(e: ReactKeyboardEvent<HTMLDivElement>) {
    if (!mobileOpen || e.key !== "Tab" || !drawerRef.current) return;
    const items = Array.from(
      drawerRef.current.querySelectorAll<HTMLElement>("a[href], button:not([disabled])"),
    ).filter((el) => el.offsetParent !== null || el === document.activeElement);
    if (items.length === 0) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }

  function toggleGroup(label: string) {
    setClosed((prev) => {
      const next = new Set(prev);
      if (next.has(label)) next.delete(label);
      else next.add(label);
      writePref(CLOSED_GROUPS_KEY, JSON.stringify([...next]));
      return next;
    });
  }

  const visibleItems = (g: NavGroup) => g.items.filter((i) => isAdmin || !i.adminOnly);
  const hideText = rail ? "md:sr-only" : "";

  return (
    <>
      {mobileOpen && (
        <div aria-hidden="true" onClick={onCloseMobile} className="vg-scrim fixed inset-0 z-40 md:hidden" />
      )}
      <div
        ref={drawerRef}
        id="app-sidebar"
        role={mobileOpen ? "dialog" : undefined}
        aria-modal={mobileOpen ? true : undefined}
        aria-label={mobileOpen ? "Navigation" : undefined}
        onKeyDown={trapTab}
        data-open={mobileOpen ? "true" : "false"}
        data-rail={rail ? "true" : "false"}
        className={[
          "vg-sidebar flex flex-col",
          "max-md:fixed max-md:inset-y-0 max-md:left-0 max-md:z-50 max-md:w-[min(280px,86vw)] max-md:shadow-pop",
          "max-md:transition-transform max-md:duration-200",
          mobileOpen ? "" : "max-md:invisible max-md:-translate-x-full",
          "md:sticky md:top-0 md:h-screen md:shrink-0",
          rail ? "md:w-[var(--sidebar-w-rail)]" : "md:w-[var(--sidebar-w)]",
        ].join(" ")}
      >
        <div className={`flex h-[var(--topbar-h)] shrink-0 items-center gap-2.5 px-4 ${rail ? "md:justify-center md:px-0" : ""}`}>
          <VLogomark size={24} className="shrink-0" />
          <span className={`grow font-display text-[15px] font-semibold tracking-tight text-text ${hideText}`}>
            Vuln<span className="vg-wordmark-accent">graph</span>
          </span>
          <button
            ref={closeRef}
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className="rounded-btn p-1.5 text-text-3 hover:bg-surface-3 hover:text-text md:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav aria-label="Main" className={`min-h-0 flex-1 overflow-y-auto px-3 py-2 ${rail ? "md:px-2.5" : ""}`}>
          {NAV_GROUPS.map((group) => {
            const items = visibleItems(group);
            if (items.length === 0) return null;
            const holdsActive = current?.group.label === group.label ||
              (group.label === "System" && location.pathname === "/settings" && !current);
            // The group holding the current page always stays open, and the
            // icon rail always lists every entry.
            const open = rail || holdsActive || !closed.has(group.label);
            const listId = `nav-group-${group.label.toLowerCase()}`;
            return (
              <div key={group.label} className="mb-2.5">
                {group.label !== "Overview" && rail && (
                  <div className="mx-1.5 mt-1 mb-1 hidden border-t border-border-subtle md:block" aria-hidden="true" />
                )}
                {group.label !== "Overview" && (
                  <button
                    type="button"
                    onClick={() => toggleGroup(group.label)}
                    aria-expanded={open}
                    aria-controls={listId}
                    disabled={holdsActive}
                    className={`flex h-6 w-full items-center gap-1 rounded px-2.5 text-[11px] font-medium uppercase tracking-[0.08em] text-text-3 hover:text-text-2 disabled:cursor-default disabled:hover:text-text-3 ${rail ? "md:hidden" : ""}`}
                  >
                    <span className="grow text-left">{group.label}</span>
                    {!holdsActive && (
                      <ChevronDown
                        aria-hidden="true"
                        className={`h-3 w-3 transition-transform ${open ? "" : "-rotate-90"}`}
                      />
                    )}
                  </button>
                )}
                {open && (
                  <ul id={listId} className="space-y-0.5">
                    {items.map((item) => {
                      const active = isActive(item, location.pathname, search);
                      const Icon = item.icon;
                      return (
                        <li key={item.id}>
                          <Link
                            to={item.to}
                            search={item.sub ? ({ sub: item.sub } as Record<string, string>) : undefined}
                            aria-current={active ? "page" : undefined}
                            title={rail ? item.label : undefined}
                            className={`vg-nav-item flex h-10 items-center gap-2.5 rounded-btn px-2.5 text-[13px] font-medium transition-colors md:h-8 ${rail ? "md:justify-center md:px-0" : ""}`}
                          >
                            <Icon className="h-4 w-4 shrink-0" />
                            <span className={`truncate ${hideText}`}>{item.label}</span>
                          </Link>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            );
          })}
        </nav>

        <div className="shrink-0 border-t border-border-subtle px-3 py-2">
          <div className="py-1 md:hidden">
            <div className="mb-1.5 px-1 text-[11px] font-medium uppercase tracking-[0.08em] text-text-3">Theme</div>
            <ThemeSwitcher />
          </div>
          <button
            type="button"
            onClick={onToggleRail}
            aria-expanded={!rail}
            aria-controls="app-sidebar"
            title={rail ? "Expand sidebar ([)" : "Collapse sidebar ([)"}
            className={`vg-nav-item hidden h-8 w-full items-center gap-2.5 rounded-btn px-2.5 text-[13px] font-medium md:flex ${rail ? "md:justify-center md:px-0" : ""}`}
          >
            <PanelLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className={hideText}>{rail ? "Expand sidebar" : "Collapse sidebar"}</span>
          </button>
        </div>
      </div>
    </>
  );
}
