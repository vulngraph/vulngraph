import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { CYPHER_EXAMPLES } from "../../lib/queryLibrary";
import { server } from "../../test/setup";
import { meHandler } from "../../test/handlers";
import { renderApp } from "../../test/render";

const QUIET_PAGE = "/settings?sub=appearance";

function searchHandlers(seen: string[]) {
  return [
    meHandler("viewer"),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).search);
      return HttpResponse.json({
        items: [{ id: "f-ssh", title: "SSH open to the internet", resource_id: "i-0abc", score: 91, score_band: "page" }],
        next_cursor: "",
      });
    }),
    http.get("/api/assets", ({ request }) => {
      const kind = new URL(request.url).searchParams.get("kind");
      seen.push(new URL(request.url).search);
      return HttpResponse.json({
        items: kind === "code"
          ? [{ id: "acme/ssh-tools", name: "acme/ssh-tools", type: "github_repo", provider: "github", region: "global" }]
          : [{ id: "i-0abc", name: "ssh-bastion", type: "ec2_instance", provider: "aws", region: "eu-west-1", account_id: "1111" }],
        next_cursor: "",
      });
    }),
  ];
}

async function signedIn() {
  await screen.findByTitle(/@example\.com$/);
}

test("Cmd-K searches findings, assets and repositories, and Enter opens the selection", async () => {
  const seen: string[] = [];
  server.use(...searchHandlers(seen));
  const { router } = renderApp(QUIET_PAGE);
  await signedIn();

  fireEvent.keyDown(window, { key: "k", metaKey: true });
  const dialog = await screen.findByRole("dialog", { name: "Search" });
  const input = within(dialog).getByRole("textbox", { name: "Search" });
  expect(input).toHaveFocus();

  fireEvent.change(input, { target: { value: "ssh" } });
  expect(await within(dialog).findByText("SSH open to the internet")).toBeInTheDocument();
  expect(await within(dialog).findByText("ssh-bastion")).toBeInTheDocument();
  expect(await within(dialog).findByText("acme/ssh-tools")).toBeInTheDocument();
  expect(seen).toContain("?q=ssh&limit=5");
  expect(seen).toContain("?q=ssh&kind=resource&limit=5");
  expect(seen).toContain("?q=ssh&kind=code&limit=5");

  // No page is named "ssh", so the first option is the finding.
  const options = within(dialog).getAllByRole("option");
  expect(options[0]).toHaveTextContent("SSH open to the internet");
  expect(options[0]).toHaveAttribute("aria-selected", "true");
  fireEvent.keyDown(input, { key: "ArrowDown" });
  expect(options[1]).toHaveAttribute("aria-selected", "true");
  fireEvent.keyDown(input, { key: "ArrowUp" });
  fireEvent.keyDown(input, { key: "Enter" });

  await waitFor(() => expect(router.state.location.pathname).toBe("/investigate/findings/f-ssh"));
  expect(screen.queryByRole("dialog", { name: "Search" })).not.toBeInTheDocument();
});

test("the search matches pages by name before typing two characters, and Escape closes it", async () => {
  server.use(...searchHandlers([]));
  const { router } = renderApp(QUIET_PAGE);
  await signedIn();

  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  const dialog = await screen.findByRole("dialog", { name: "Search" });
  const input = within(dialog).getByRole("textbox", { name: "Search" });
  fireEvent.change(input, { target: { value: "dec" } });
  const page = await within(dialog).findByRole("option", { name: /Decisions/ });
  fireEvent.click(page);
  await waitFor(() => expect(router.state.location.pathname).toBe("/decisions"));

  fireEvent.keyDown(window, { key: "/" });
  const again = await screen.findByRole("dialog", { name: "Search" });
  fireEvent.keyDown(within(again).getByRole("textbox"), { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: "Search" })).not.toBeInTheDocument();
});

test("? lists the shortcuts, and page keys do nothing while it is open", async () => {
  server.use(meHandler("viewer"));
  const { router } = renderApp(QUIET_PAGE);
  await signedIn();

  fireEvent.keyDown(window, { key: "?" });
  const help = await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
  expect(within(help).getByText("Home")).toBeInTheDocument();
  expect(within(help).getByText("h")).toBeInTheDocument();

  fireEvent.keyDown(document.body, { key: "h" });
  expect(router.state.location.pathname).toBe("/settings");

  fireEvent.keyDown(within(help).getByRole("button", { name: "Close" }), { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).not.toBeInTheDocument();
  fireEvent.keyDown(document.body, { key: "h" });
  await waitFor(() => expect(router.state.location.pathname).toBe("/home"));
});

test("asks the assistant with the trimmed text", async () => {
  server.use(...searchHandlers([]));
  renderApp(QUIET_PAGE);
  await signedIn();
  const listener = vi.fn();
  window.addEventListener("graph:chat-open", listener);
  fireEvent.keyDown(window, { key: "k", metaKey: true });
  const dialog = await screen.findByRole("dialog", { name: "Search" });
  fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "  investigate this  " } });
  fireEvent.click(within(dialog).getByRole("option", { name: "Ask Vulngraph AI: investigate this" }));
  expect(screen.queryByRole("dialog", { name: "Search" })).not.toBeInTheDocument();
  expect(listener).toHaveBeenCalledOnce();
  expect((listener.mock.calls[0][0] as CustomEvent).detail).toEqual({ message: "investigate this", wide: true });
  window.removeEventListener("graph:chat-open", listener);
});

test("opens a matching built-in graph query with autorun", async () => {
  server.use(...searchHandlers([]));
  const { router } = renderApp(QUIET_PAGE);
  await signedIn();
  fireEvent.keyDown(window, { key: "k", metaKey: true });
  const dialog = await screen.findByRole("dialog", { name: "Search" });
  const example = CYPHER_EXAMPLES.find((q) => q.id === "privesc-chains")!;
  fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "privesc" } });
  const group = within(dialog).getByRole("group", { name: "Graph Queries" });
  expect((await within(group).findAllByRole("option")).length).toBeLessThanOrEqual(4);
  fireEvent.click(within(group).getByRole("option", { name: new RegExp(example.label) }));
  await waitFor(() => expect(router.state.location.pathname).toBe("/investigate/graph"));
  expect(router.state.location.search).toMatchObject({ q: example.cypher, autorun: "1" });
});
