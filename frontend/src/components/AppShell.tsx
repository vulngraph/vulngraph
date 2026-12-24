import { lazy, Suspense, useCallback, useEffect, useState, type ReactNode } from "react";
import { useNavigate, useRouter } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useLogout, useMe } from "../lib/queries";
import { isUnauthorized, onUnauthorized } from "../lib/api";
import { handleUnauthorized } from "../lib/queryClient";
import { takeReturnPath } from "../lib/returnTo";
import { applyTheme, useTheme } from "../lib/theme";
import { readPref, writePref } from "../lib/prefs";
import { Login } from "../routes/Login";
import { Button, ErrorNote, PageSkeleton } from "./ui";
import { CommandPalette } from "./shell/CommandPalette";
import { ShortcutHelp } from "./shell/ShortcutHelp";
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
  // The two app-wide dialogs: the global search and the shortcut list.
  const [overlay, setOverlay] = useState<"search" | "help" | null>(null);
  const closeOverlay = useCallback(() => setOverlay(null), []);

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
      // Cmd-K / Ctrl-K opens the search from anywhere, a text field included.
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOverlay((o) => (o === "search" ? null : "search"));
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement;
      if (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable) return;
      // An open dialog owns the keyboard; single keys must not act behind it.
      if (document.querySelector('[aria-modal="true"]')) return;
      if (e.key === "/") {
        e.preventDefault();
        setOverlay("search");
        return;
      }
      if (e.key === "?") {
        setOverlay("help");
        return;
      }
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

  // The shell draws at once: the sidebar, top bar and the page start while
  // /api/auth/me is still in flight, so the page's own reads run alongside
  // it. Only a 401 from /me swaps in the sign-in screen; any other failure
  // keeps the shell and says so.
  if (me.isError && isUnauthorized(me.error)) return <Login />;
  const user = me.data;

  return (
    <div className="flex min-h-full">
      <Sidebar
        isAdmin={user?.role === "admin"}
        rail={rail}
        onToggleRail={toggleRail}
        mobileOpen={mobileNavOpen}
        onCloseMobile={closeMobileNav}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          email={user?.email ?? ""}
          onSignOut={() => logout.mutate()}
          mobileNavOpen={mobileNavOpen}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onOpenSearch={() => setOverlay("search")}
          onOpenHelp={() => setOverlay("help")}
        />
        {/* Bottom padding keeps the assistant's floating button off content. */}
        <main className="mx-auto w-full min-w-0 max-w-[1600px] px-3 pt-4 pb-[var(--fab-clearance)] sm:px-5 sm:pt-6">
          {/* Only a /me that never answered blocks the page: a background
              refetch that fails keeps the session it had and the open page. */}
          {me.isError && !user ? (
            <div className="space-y-3">
              <ErrorNote message="Could not check your session. The server may be restarting, or the sign-in in front of Vulngraph has expired." />
              <div className="flex gap-2">
                <Button onClick={() => void me.refetch()}>Try again</Button>
                {/* Behind an auth proxy an expired sign-in fails /me as a
                    network error, not a 401; only a full page load reaches
                    the proxy's sign-in. */}
                <Button variant="primary" onClick={() => window.location.reload()}>Sign in again</Button>
              </div>
            </div>
          ) : (
            <Suspense fallback={<PageSkeleton />}>{children}</Suspense>
          )}
        </main>
      </div>
      {overlay === "search" && <CommandPalette isAdmin={user?.role === "admin"} onClose={closeOverlay} />}
      {overlay === "help" && <ShortcutHelp onClose={closeOverlay} />}
      {user && (
        <Suspense fallback={null}>
          <ChatPanel key={user.id} userId={user.id} />
        </Suspense>
      )}
    </div>
  );
}
