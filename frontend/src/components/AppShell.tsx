import { lazy, Suspense, useCallback, useEffect, useState, type ReactNode } from "react";
import { useNavigate, useRouter } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useLogout, useMe } from "../lib/queries";
import { onUnauthorized } from "../lib/api";
import { handleUnauthorized } from "../lib/queryClient";
import { takeReturnPath } from "../lib/returnTo";
import { applyTheme, useTheme } from "../lib/theme";
import { readPref, writePref } from "../lib/prefs";
import { Login } from "../routes/Login";
import { Loading } from "./ui";
import { Sidebar } from "./shell/Sidebar";
import { TopBar } from "./shell/TopBar";
import { NAV_GROUPS } from "./shell/navItems";

const ChatPanel = lazy(() =>
  import("./ChatPanel").then((m) => ({ default: m.ChatPanel }))
);

const RAIL_KEY = "graph-sidebar";

const SHORTCUTS = NAV_GROUPS.flatMap((g) => g.items).filter((i) => i.shortcut);

export function AppShell({ children }: { children: ReactNode }) {
  const me = useMe();
  const logout = useLogout();
  const navigate = useNavigate();
  const router = useRouter();
  const qc = useQueryClient();
  const signedIn = !!me.data;
  const { resolved } = useTheme();
  const [rail, setRail] = useState(() => readPref(RAIL_KEY) === "rail");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  // Raw (non-Query) fetches report 401s through notifyUnauthorized; route
  // them through the same session-expiry path as queries and mutations.
  useEffect(() => onUnauthorized(() => handleUnauthorized(qc)), [qc]);

  // After an OAuth round trip the backend lands us on "/" — go back to the
  // page the user was on when they were asked to sign in.
  useEffect(() => {
    if (!signedIn) return;
    const back = takeReturnPath();
    if (back) router.history.push(back);
  }, [signedIn, router]);

  useEffect(() => applyTheme(resolved), [resolved]);

  const toggleRail = useCallback(() => {
    setRail((r) => {
      writePref(RAIL_KEY, r ? null : "rail");
      return !r;
    });
  }, []);
  const closeMobileNav = useCallback(() => setMobileNavOpen(false), []);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement;
      if (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable) return;
      if (e.key === "[") {
        toggleRail();
        return;
      }
      const item = SHORTCUTS.find((i) => i.shortcut === e.key);
      if (item) void navigate({ to: item.to });
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate, toggleRail]);

  if (me.isLoading) return <Loading />;
  if (me.isError || !me.data) return <Login />;

  return (
    <div className="flex min-h-full">
      <Sidebar
        isAdmin={me.data.role === "admin"}
        rail={rail}
        onToggleRail={toggleRail}
        mobileOpen={mobileNavOpen}
        onCloseMobile={closeMobileNav}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          email={me.data.email}
          onSignOut={() => logout.mutate()}
          mobileNavOpen={mobileNavOpen}
          onOpenMobileNav={() => setMobileNavOpen(true)}
        />
        {/* Bottom padding keeps the assistant's floating button off content. */}
        <main className="mx-auto w-full min-w-0 max-w-[1600px] px-3 pt-4 pb-[var(--fab-clearance)] sm:px-5 sm:pt-6">
          {children}
        </main>
      </div>
      <Suspense fallback={null}>
        <ChatPanel key={me.data.id} userId={me.data.id} />
      </Suspense>
    </div>
  );
}
