import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  redirect,
  type RouteComponent,
} from "@tanstack/react-router";
import { AppShell } from "./components/AppShell";
import { prefetchAsset, prefetchFinding } from "./lib/queries";
import { api, type AssetPage } from "./lib/api";
import { assetViewQuery, parseAssetView } from "./lib/assetListParams";
import { graphReadRetry } from "./lib/queryClient";
import { NotFound } from "./routes/NotFound";

// Every page is its own chunk, so the first load fetches the shell and the
// page it lands on, not the whole app.
const Home = lazyRouteComponent(() => import("./routes/Home"), "Home");
const Findings = lazyRouteComponent(() => import("./routes/Findings"), "Findings");
const FindingDetail = lazyRouteComponent(() => import("./routes/FindingDetail"), "FindingDetail");
const Assets = lazyRouteComponent(() => import("./routes/Assets"), "Assets");
const AssetDetail = lazyRouteComponent(() => import("./routes/AssetDetail"), "AssetDetail");
const Decisions = lazyRouteComponent(() => import("./routes/Decisions"), "Decisions");
const Compliance = lazyRouteComponent(() => import("./routes/Compliance"), "Compliance");
const Explore = lazyRouteComponent(() => import("./routes/Explore"), "Explore");
const Settings = lazyRouteComponent(() => import("./routes/Settings"), "Settings");
const Cost = lazyRouteComponent(() => import("./routes/Cost"), "Cost");
const Identity = lazyRouteComponent(() => import("./routes/Identity"), "Identity");
const DSPM = lazyRouteComponent(() => import("./routes/DSPM"), "DSPM");
const DomainMonitor = lazyRouteComponent(() => import("./routes/DomainMonitor"), "DomainMonitor");
const Drift = lazyRouteComponent(() => import("./routes/Drift"), "Drift");
const OAuthConsent = lazyRouteComponent(() => import("./routes/OAuthConsent"), "OAuthConsent");

// The router carries the app's QueryClient so a route can warm the queries
// its page reads.
export type RouterContext = { queryClient: QueryClient };

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: () => (
    <AppShell>
      <Outlet />
    </AppShell>
  ),
  // Rendered inside the root component, so the sidebar stays on screen.
  notFoundComponent: NotFound,
});

function route<const P extends string>(
  path: P,
  component: RouteComponent,
  parent: { id: string } = rootRoute,
) {
  return createRoute({ getParentRoute: () => parent as typeof rootRoute, path, component, loader: ({ context, location, preload }) => {
    if (!preload) return;
    warmRoute(context.queryClient, path, location.search as Record<string, unknown>);
  } });
}

// These keys and endpoints mirror the page hooks. Warm only the default read;
// filtered pages retain their own cache keys and fetch their own data.
const ROUTE_READS: Record<string, { key: unknown[]; url: string; staleTime?: number }> = {
  "/home": { key: ["finding-summary"], url: "/api/findings/summary" },
  "/findings": { key: ["finding-summary"], url: "/api/findings/summary" },
  "/decisions": { key: ["queue", "list", "", ""], url: "/api/queue" },
  "/compliance": { key: ["compliance"], url: "/api/compliance", staleTime: 120_000 },
  "/drift": { key: ["drift-view", "/api/drift/view?since=24h&limit=50"], url: "/api/drift/view?since=24h&limit=50", staleTime: 60_000 },
  "/identity": { key: ["identity-census"], url: "/api/identity/summary" },
  "/dspm": { key: ["dspm-summary"], url: "/api/dspm/summary", staleTime: 120_000 },
  "/cost": { key: ["cost-summary"], url: "/api/cost/summary", staleTime: 300_000 },
};

function warmRoute(client: QueryClient, path: string, search: Record<string, unknown>) {
  if (path === "/drift" && Object.keys(search).length) return;
  const view = path === "/assets" ? parseAssetView(search) : undefined;
  const read = view ? {
    key: ["asset-facets", view.kind],
    url: view.kind ? `/api/assets/facets?kind=${encodeURIComponent(view.kind)}` : "/api/assets/facets",
    staleTime: 60_000,
  } : ROUTE_READS[path];
  if (!read) return;
  const staleTime = read.staleTime ?? 30_000;
  client.setQueryDefaults(read.key, { staleTime });
  void client.prefetchQuery({ queryKey: read.key, queryFn: () => api.get(read.url), staleTime, ...(path === "/dspm" ? graphReadRetry : {}) });
  if (view) {
    const base = assetViewQuery(view).toString();
    client.setQueryDefaults(["asset-list", base], { staleTime: 30_000 });
    void client.prefetchInfiniteQuery({
      queryKey: ["asset-list", base], initialPageParam: "", staleTime: 30_000,
      queryFn: ({ pageParam }) => {
        const params = new URLSearchParams(base);
        if (pageParam) params.set("cursor", pageParam);
        return api.get<AssetPage>(`/api/assets?${params}`);
      },
      getNextPageParam: (last) => last.next_cursor || undefined,
    });
  }
}

// Redirect bare "/" to "/home".
const rootRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: () => { throw redirect({ to: "/home" }); },
});

// /investigate/home is not a real route — redirect to the top-level Home page.
const investigateHomeRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/investigate/home",
  beforeLoad: () => { throw redirect({ to: "/home" }); },
});

// Short top-level aliases for pages that live under /investigate.
const findingsRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/findings",
  beforeLoad: ({ location }) => { throw redirect({ to: "/investigate/findings", search: location.search as Record<string, string> }); },
});
const assetsRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/assets",
  beforeLoad: ({ location }) => { throw redirect({ to: "/investigate/assets", search: location.search as Record<string, string> }); },
});
const exploreRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/explore",
  beforeLoad: () => { throw redirect({ to: "/investigate/graph" }); },
});
const connectorsRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/connectors",
  beforeLoad: () => { throw redirect({ to: "/settings" }); },
});
// Top-level paths of pages that live under /investigate: the sidebar's
// grouping put every inventory page under one prefix, so a bookmarked or
// shared /identity must land on its page, not on Not Found.
export const MOVED_PAGES: Record<string, string> = {
  "/identity": "/investigate/identity",
  "/graph": "/investigate/graph",
  "/drift": "/investigate/drift",
  "/dspm": "/investigate/dspm",
  "/domains": "/investigate/domains",
  "/cost": "/investigate/cost",
};
const movedPageRedirects = Object.entries(MOVED_PAGES).map(([from, to]) =>
  createRoute({
    getParentRoute: () => rootRoute,
    path: from,
    beforeLoad: ({ location }) => {
      throw redirect({ to, search: location.search as Record<string, string> });
    },
  }),
);
// Detail pages keep their id.
const findingDetailRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/findings/$id",
  beforeLoad: ({ params }) => { throw redirect({ to: "/investigate/findings/$id", params: { id: params.id } }); },
});
const assetDetailRedirect = createRoute({
  getParentRoute: () => rootRoute,
  path: "/assets/$id",
  beforeLoad: ({ params }) => { throw redirect({ to: "/investigate/assets/$id", params: { id: params.id } }); },
});

// Investigate sub-paths that alias a Findings view — carry the view along so
// the link lands on the matching tab, not the default.
function findingsViewRedirect(oldPath: string, view: string) {
  return createRoute({
    getParentRoute: () => rootRoute,
    path: oldPath,
    beforeLoad: () => {
      throw redirect({ to: "/investigate/findings", search: { view } as Record<string, string> });
    },
  });
}
const signalsRedirect = findingsViewRedirect("/investigate/signals", "signals");
const hygieneRedirect = findingsViewRedirect("/investigate/hygiene", "hygiene");
const timelineRedirect = findingsViewRedirect("/investigate/timeline", "timeline");

// Investigate layout route — groups the inventory and triage pages under one
// URL prefix; the sidebar links each child directly.
const investigateRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/investigate",
  component: Outlet,
  beforeLoad: ({ location }) => {
    if (location.pathname === "/investigate" || location.pathname === "/investigate/") {
      throw redirect({ to: "/investigate/graph" });
    }
  },
});

function investigateChild<const P extends string>(path: P, component: RouteComponent) {
  return createRoute({ getParentRoute: () => investigateRoute, path, component, loader: ({ context, location, preload }) => {
    if (!preload) return;
    warmRoute(context.queryClient, path, location.search as Record<string, unknown>);
  } });
}

// Hovering or focusing a link to a detail page (defaultPreload "intent")
// loads the page's chunk. The asset page's record, a plain row read, is warmed
// then too. The finding page's read runs the blast walk, so the route warms it
// on navigation only; the lists warm it for their first rows and focused
// links (prefetchFinding). Never awaited: the page renders its skeleton at once.
const findingDetailRoute = createRoute({
  getParentRoute: () => investigateRoute,
  path: "/findings/$id",
  component: FindingDetail,
  loader: ({ context, params, preload }) => {
    if (!preload) void prefetchFinding(context.queryClient, params.id);
  },
});
const assetDetailRoute = createRoute({
  getParentRoute: () => investigateRoute,
  path: "/assets/$id",
  component: AssetDetail,
  loader: ({ context, params }) => {
    void prefetchAsset(context.queryClient, params.id);
  },
});


export const routeTree = rootRoute.addChildren([
  rootRedirect,
  investigateHomeRedirect,
  findingsRedirect,
  assetsRedirect,
  exploreRedirect,
  connectorsRedirect,
  signalsRedirect,
  hygieneRedirect,
  timelineRedirect,
  ...movedPageRedirects,
  findingDetailRedirect,
  assetDetailRedirect,

  route("/home", Home),
  route("/decisions", Decisions),
  route("/compliance", Compliance),
  route("/settings", Settings),
  route("/oauth/consent", OAuthConsent),


  investigateRoute.addChildren([
    investigateChild("/graph", Explore),
    investigateChild("/findings", Findings),
    findingDetailRoute,
    investigateChild("/drift", Drift),
    investigateChild("/assets", Assets),
    assetDetailRoute,
    investigateChild("/identity", Identity),
    investigateChild("/dspm", DSPM),
    investigateChild("/domains", DomainMonitor),
    investigateChild("/cost", Cost),
  ]),
]);

// routerOptions is shared with the test harness. Links preload on intent: the
// target page's code chunk, and for detail pages their main read. The query
// cache, not the router, decides freshness (defaultPreloadStaleTime 0).
export const routerOptions = {
  defaultPreload: "intent",
  defaultPreloadStaleTime: 0,
} as const;

// context.queryClient is set by RouterProvider in main.tsx.
export const router = createRouter({
  routeTree,
  ...routerOptions,
  context: { queryClient: undefined as unknown as QueryClient },
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
