import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const digestA = "a".repeat(64);
const digestB = "b1c2d3e4" + "f".repeat(56);

const skills = [
  {
    name: "find-fix-location", description: "Find where to fix an asset.", version: "1.0.0", digest: digestA, source: "builtin",
    enabled: true, required: false, revision: 0, installed_by: "", installed_at: null,
    applies_to: { check_ids: [], asset_types: [], relations: [] }, requires_tools: ["get_asset_context"],
  },
  {
    name: "triage-bucket", description: "Triage a public bucket.", version: "2.1.0", digest: digestB, source: "estate",
    enabled: false, required: true, revision: 2, installed_by: "admin@example.com", installed_at: "2026-12-01T00:00:00Z",
    applies_to: { check_ids: ["s3-public-*"], asset_types: ["s3_bucket"], relations: [] }, requires_tools: [],
  },
];

const detail = (name: string) => {
  const s = skills.find((x) => x.name === name)!;
  return { ...s, body: "Step one <b>bold</b>\n\nhttps://evil.example/run", versions: [] };
};

const list = http.get("/api/skills", () => HttpResponse.json(skills));
const one = http.get("/api/skills/:name", ({ params }) => HttpResponse.json(detail(params.name as string)));

async function openPage(role: "admin" | "viewer" = "admin") {
  server.use(meHandler(role), list, one);
  renderApp("/settings?sub=skills");
  await screen.findByText("triage-bucket");
}

test("lists source, version, short digest, required and enabled", async () => {
  await openPage();
  expect(screen.getByText("builtin")).toBeInTheDocument();
  expect(screen.getByText("estate")).toBeInTheDocument();
  expect(screen.getByText("v2.1.0")).toBeInTheDocument();
  expect(screen.getByText(digestB.slice(0, 12))).toBeInTheDocument();
  expect(screen.getByText("required")).toBeInTheDocument();
  expect(screen.getByText("enabled")).toBeInTheDocument();
  expect(screen.getByText("disabled")).toBeInTheDocument();
});

test("a viewer reads the list but gets no install form or controls", async () => {
  await openPage("viewer");
  expect(screen.queryByText("Install a skill")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Enable" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "delete" })).not.toBeInTheDocument();
});

test("a built-in skill has no controls, an installed one can be enabled", async () => {
  const patches: unknown[] = [];
  server.use(
    http.patch("/api/skills/:name", async ({ request }) => {
      patches.push(await request.json());
      return HttpResponse.json({ ...skills[1], enabled: true });
    }),
  );
  await openPage();
  expect(screen.getAllByRole("button", { name: "delete" })).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Enable" }));
  await waitFor(() => expect(patches).toEqual([{ if_digest: digestB, enabled: true }]));
});

test("the body is shown as text, never as HTML", async () => {
  await openPage();
  fireEvent.click(screen.getAllByRole("button", { name: "Show procedure" })[1]);
  const pre = await screen.findByText(/Step one/);
  expect(pre.tagName).toBe("PRE");
  expect(pre.textContent).toContain("<b>bold</b>");
  expect(pre.querySelector("b")).toBeNull();
  expect(screen.queryByRole("link", { name: /evil\.example/ })).not.toBeInTheDocument();
});

const text = "---\nname: new-skill\ndescription: d\nversion: 1\n---\nbody";
const preview = (change: string, current = "") => ({
  ...detail("triage-bucket"), name: "new-skill", digest: digestB, body: "body", version: "1", change, current_digest: current,
});

test("installing a new skill previews it, then sends the confirmed digest", async () => {
  const installs: unknown[] = [];
  server.use(
    http.post("/api/skills/preview", () => HttpResponse.json(preview("new"))),
    http.post("/api/skills", async ({ request }) => {
      installs.push(await request.json());
      return HttpResponse.json({ ...preview("new"), change: "new" }, { status: 201 });
    }),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("SKILL.md"), { target: { value: text } });
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
  expect(await screen.findByText(`sha256 ${digestB}`)).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("Enable now"));
  fireEvent.click(screen.getByRole("button", { name: "Install" }));
  await waitFor(() => expect(installs).toEqual([{ content: text, if_digest: digestB, expected_digest: "", enabled: true, required: false }]));
  expect(await screen.findByText("Installed: new-skill v1.")).toBeInTheDocument();
});

test("an update needs the digest prefix typed before it can be installed", async () => {
  const installs: unknown[] = [];
  server.use(
    http.post("/api/skills/preview", () => HttpResponse.json(preview("update", digestA))),
    http.post("/api/skills", async ({ request }) => {
      installs.push(await request.json());
      return HttpResponse.json({ ...preview("update"), change: "update" });
    }),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("SKILL.md"), { target: { value: text } });
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
  const confirm = await screen.findByLabelText(/Confirm the new digest/);
  const button = screen.getByRole("button", { name: "Install update" });
  expect(button).toBeDisabled();
  fireEvent.change(confirm, { target: { value: "deadbeef" } });
  expect(button).toBeDisabled();
  fireEvent.change(confirm, { target: { value: digestB.slice(0, 8) } });
  expect(button).toBeEnabled();
  fireEvent.click(button);
  await waitFor(() => expect(installs).toHaveLength(1));
  expect(installs[0]).toMatchObject({ if_digest: digestB, expected_digest: digestA });
});

test("a refused SKILL.md shows the reason", async () => {
  server.use(
    http.post("/api/skills/preview", () =>
      HttpResponse.json({ type: "about:blank", title: "Bad Request", status: 400, detail: "name must be lowercase" }, { status: 400, headers: { "Content-Type": "application/problem+json" } }),
    ),
  );
  await openPage();
  fireEvent.change(screen.getByLabelText("SKILL.md"), { target: { value: "x" } });
  fireEvent.click(screen.getByRole("button", { name: "Review" }));
  expect(await screen.findByText(/name must be lowercase/)).toBeInTheDocument();
});
