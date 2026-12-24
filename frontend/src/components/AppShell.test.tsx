import { delay, http, HttpResponse } from "msw";
import { fireEvent, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { renderApp } from "../test/render";

const QUIET_PAGE = "/settings?sub=appearance";
const providers = http.get("/api/auth/providers", () => HttpResponse.json([{ id: "password", name: "Email + password" }]));

test("the shell draws before /api/auth/me answers, then fills in the session", async () => {
  let answer: () => void = () => {};
  const answered = new Promise<void>((r) => (answer = r));
  server.use(
    http.get("/api/auth/me", async () => {
      await answered;
      return HttpResponse.json({ id: "u1", email: "admin@example.com", role: "admin" });
    }),
  );
  renderApp(QUIET_PAGE);

  // Sidebar, top bar and the page are up with /me still in flight.
  expect(await screen.findByRole("navigation", { name: "Main" })).toBeInTheDocument();
  expect(screen.getByRole("banner")).toBeInTheDocument();
  expect(await screen.findByRole("region", { name: "Appearance" })).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Users" })).not.toBeInTheDocument();

  answer();
  expect(await screen.findByTitle("admin@example.com")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Users" })).toBeInTheDocument();
});

test("a 401 from /me shows the sign-in screen", async () => {
  server.use(
    http.get("/api/auth/me", () => HttpResponse.json({ detail: "unauthorized" }, { status: 401 })),
    providers,
  );
  renderApp(QUIET_PAGE);
  expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
  expect(screen.queryByRole("navigation", { name: "Main" })).not.toBeInTheDocument();
});

test("any other /me failure keeps the shell, says so, and can retry", async () => {
  let fail = true;
  server.use(
    http.get("/api/auth/me", async () => {
      await delay(5);
      return fail
        ? HttpResponse.json({ detail: "boom" }, { status: 503 })
        : HttpResponse.json({ id: "u1", email: "viewer@example.com", role: "viewer" });
    }),
    providers,
  );
  renderApp(QUIET_PAGE);
  expect(await screen.findByText(/Could not check your session/)).toBeInTheDocument();
  expect(screen.getByRole("navigation", { name: "Main" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument();

  fail = false;
  fireEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("region", { name: "Appearance" })).toBeInTheDocument();
});
