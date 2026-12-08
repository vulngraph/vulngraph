import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderWithClient } from "../test/render";
import { Notes } from "./Notes";

const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();

const confirmed = {
  id: "n1",
  subject_kind: "asset",
  subject_id: "a-1",
  body: "Public on purpose: marketing site",
  author: "alice@example.com",
  author_kind: "person",
  status: "confirmed",
  created_at: "2026-08-01T00:00:00Z",
  expires_at: inDays(60),
  confirmed_by: "",
  confirmed_at: null,
};
const proposed = {
  ...confirmed,
  id: "n2",
  body: "Looks like a staging bucket",
  author: "mcp:alice@example.com",
  author_kind: "agent",
  status: "proposed",
};

const listNotes = (rows: unknown[]) => http.get("/api/notes", () => HttpResponse.json(rows));

function renderNotes() {
  return renderWithClient(<Notes subjectKind="asset" subjectId="a-1" />);
}

test("renders each note with its author and the context-only line", async () => {
  server.use(meHandler("viewer"), listNotes([confirmed]));
  renderNotes();

  expect(await screen.findByText("Public on purpose: marketing site")).toBeInTheDocument();
  expect(screen.getByText("alice@example.com")).toBeInTheDocument();
  expect(screen.getByText(/do not change scores or silence findings/)).toBeInTheDocument();
});

test("asks for the subject's notes", async () => {
  let query = "";
  server.use(
    meHandler("viewer"),
    http.get("/api/notes", ({ request }) => {
      query = new URL(request.url).search;
      return HttpResponse.json([]);
    }),
  );
  renderNotes();

  expect(await screen.findByText("No notes yet.")).toBeInTheDocument();
  expect(query).toBe("?subject_kind=asset&subject_id=a-1");
});

test("marks a proposed note as not confirmed", async () => {
  server.use(meHandler("viewer"), listNotes([confirmed, proposed]));
  renderNotes();

  expect(await screen.findByText("Proposed by an agent — not confirmed")).toBeInTheDocument();
  expect(screen.getAllByText(/not confirmed/)).toHaveLength(1);
});

test("a viewer sees the list only", async () => {
  server.use(meHandler("viewer"), listNotes([proposed]));
  renderNotes();

  await screen.findByText("Looks like a staging bucket");
  expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Add note" })).not.toBeInTheDocument();
});

test("an admin can confirm a proposed note", async () => {
  let confirmedId = "";
  server.use(
    meHandler("admin"),
    listNotes([confirmed, proposed]),
    http.post("/api/notes/:id/confirm", ({ params }) => {
      confirmedId = String(params.id);
      return HttpResponse.json({ ...proposed, status: "confirmed" });
    }),
  );
  renderNotes();

  const buttons = await screen.findAllByRole("button", { name: "Confirm" });
  expect(buttons).toHaveLength(1);
  fireEvent.click(buttons[0]);
  await waitFor(() => expect(confirmedId).toBe("n2"));
});

test("delete needs a second click", async () => {
  let deleted = false;
  server.use(
    meHandler("admin"),
    listNotes([confirmed]),
    http.delete("/api/notes/n1", () => {
      deleted = true;
      return new HttpResponse(null, { status: 204 });
    }),
  );
  renderNotes();

  fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
  expect(deleted).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Confirm delete?" }));
  await waitFor(() => expect(deleted).toBe(true));
});

test("an admin adds a note with a body and an expiry", async () => {
  let sent: Record<string, string> = {};
  server.use(
    meHandler("admin"),
    listNotes([]),
    http.post("/api/notes", async ({ request }) => {
      sent = (await request.json()) as Record<string, string>;
      return HttpResponse.json({ ...confirmed, body: sent.body }, { status: 201 });
    }),
  );
  renderNotes();

  fireEvent.change(await screen.findByLabelText("note"), { target: { value: "  owned by payments  " } });
  fireEvent.click(screen.getByRole("button", { name: "Add note" }));

  await waitFor(() => expect(sent.body).toBe("owned by payments"));
  expect(sent.subject_kind).toBe("asset");
  expect(sent.subject_id).toBe("a-1");
  expect(new Date(sent.expires_at).getTime()).toBeGreaterThan(Date.now() + 80 * 86_400_000);
});

test("an empty body cannot be added", async () => {
  server.use(meHandler("admin"), listNotes([]));
  renderNotes();

  const add = await screen.findByRole("button", { name: "Add note" });
  expect(add).toBeDisabled();
  fireEvent.change(screen.getByLabelText("note"), { target: { value: "   " } });
  expect(add).toBeDisabled();
});

test("a body over 2000 characters is refused with a message", async () => {
  server.use(meHandler("admin"), listNotes([]));
  renderNotes();

  const area = await screen.findByLabelText("note");
  fireEvent.change(area, { target: { value: "x".repeat(2000) } });
  expect(screen.getByText("2000/2000")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Add note" })).toBeEnabled();

  fireEvent.change(area, { target: { value: "x".repeat(2001) } });
  expect(screen.getByText("2001/2000")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("at most 2000 characters");
  expect(screen.getByRole("button", { name: "Add note" })).toBeDisabled();
});

test("a failed fetch renders an error, not an empty list", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/notes", () => new HttpResponse(null, { status: 500 })),
  );
  renderNotes();

  expect(await screen.findByRole("alert")).toHaveTextContent(/Could not load notes/);
  expect(screen.queryByText("No notes yet.")).not.toBeInTheDocument();
});

test("a failed add shows why", async () => {
  server.use(
    meHandler("admin"),
    listNotes([]),
    http.post("/api/notes", () =>
      HttpResponse.json({ title: "Conflict", detail: "too many notes on this subject" }, { status: 409 }),
    ),
  );
  renderNotes();

  fireEvent.change(await screen.findByLabelText("note"), { target: { value: "hello" } });
  fireEvent.click(screen.getByRole("button", { name: "Add note" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/too many notes/);
});
