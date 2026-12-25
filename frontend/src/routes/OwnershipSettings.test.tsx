import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const settings = {
  tag_keys: ["squad"],
  env_tag_keys: ["owner", "Owner", "team", "Team", "app.kubernetes.io/part-of"],
  aliases: [{ canonical: "product-security", aliases: ["prodsec", "security"] }],
};
const suggestions = { items: [{ key: "owned_by", assets: 54 }, { key: "cost-reporter-team", assets: 23 }], truncated: false };

function routes(saved: unknown[]) {
  return [
    http.get("/api/settings/ownership", () => HttpResponse.json(settings)),
    http.get("/api/settings/ownership/suggestions", () => HttpResponse.json(suggestions)),
    http.put("/api/settings/ownership", async ({ request }) => {
      const body = (await request.json()) as typeof settings;
      saved.push(body);
      return HttpResponse.json({ ...settings, ...body, updated_by: "admin@example.com", updated_at: "2026-12-01T00:00:00Z" });
    }),
  ];
}

test("an admin adds a suggested owner-like key, which saves it after the existing keys", async () => {
  const saved: unknown[] = [];
  server.use(meHandler("admin"), ...routes(saved));
  renderApp("/settings?sub=ownership");

  expect(await screen.findByText("owned_by")).toBeInTheDocument();
  expect(screen.getByText("on 54 assets")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Add owned_by to owner tag keys" }));

  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]).toEqual({
    tag_keys: ["squad", "owned_by"],
    aliases: [{ canonical: "product-security", aliases: ["prodsec", "security"] }],
  });
});

test("an admin edits an alias group and saves it", async () => {
  const saved: unknown[] = [];
  server.use(meHandler("admin"), ...routes(saved));
  renderApp("/settings?sub=ownership");

  const aliases = await screen.findByLabelText("Aliases 1");
  fireEvent.change(aliases, { target: { value: "prodsec, security, appsec " } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));

  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]).toEqual({
    tag_keys: ["squad"],
    aliases: [{ canonical: "product-security", aliases: ["prodsec", "security", "appsec"] }],
  });
});

test("a viewer reads the configuration with no controls", async () => {
  server.use(meHandler("viewer"), ...routes([]));
  renderApp("/settings?sub=ownership");

  expect(await screen.findByDisplayValue("product-security")).toBeDisabled();
  expect(await screen.findByText("owned_by")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Save" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Add owned_by/ })).not.toBeInTheDocument();
  expect(screen.getByText(/Admin access required/)).toBeInTheDocument();
});
