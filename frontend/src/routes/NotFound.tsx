import { Link, useLocation } from "@tanstack/react-router";

// NotFound renders inside the app shell, so the sidebar stays available; it
// names the path that did not match and offers the way home.
export function NotFound() {
  const location = useLocation();
  return (
    <div className="mx-auto max-w-lg py-16 text-center">
      <h1 className="font-display text-xl font-semibold text-text">Page not found</h1>
      <p className="mt-2 text-sm text-text-2">
        Nothing lives at <span className="font-mono">{location.pathname}</span>. Pages may have moved when the
        navigation changed; the sidebar lists every page.
      </p>
      <Link to="/home" className="mt-4 inline-block text-sm text-teal hover:underline">
        Go to Home →
      </Link>
    </div>
  );
}
