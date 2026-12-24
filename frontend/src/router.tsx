import {
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  redirect,
  type RouteComponent,
} from "@tanstack/react-router";
import { AppShell } from "./components/AppShell";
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

const rootRoute = createRootRoute({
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
  return createRoute({ getParentRoute: () => parent as typeof rootRoute, path, component });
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
  return createRoute({ getParentRoute: () => investigateRoute, path, component });
}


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
    investigateChild("/findings/$id", FindingDetail),
    investigateChild("/drift", Drift),
    investigateChild("/assets", Assets),
    investigateChild("/assets/$id", AssetDetail),
    investigateChild("/identity", Identity),
    investigateChild("/dspm", DSPM),
    investigateChild("/domains", DomainMonitor),
    investigateChild("/cost", Cost),
  ]),
]);

export const router = createRouter({ routeTree });

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
