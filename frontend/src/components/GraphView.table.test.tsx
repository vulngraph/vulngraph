import { fireEvent, screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, expect, test, vi } from "vitest";
import { GraphView, type GraphViewEdge, type GraphViewNode } from "./GraphView";
import { TABLE_PAGE_SIZE } from "./graph/GraphTable";
import { renderWithClient } from "../test/render";
import { server } from "../test/setup";

afterEach(() => window.localStorage.clear());

const roles: GraphViewNode[] = [
  { id: "role-deployer", label: "deployer", sub: "iam_role", account: "111111111111", region: "us-east-1", risk: 82 },
  { id: "role-ci", label: "ci", sub: "iam_role", account: "111111111111", region: "us-east-1", risk: 40, hasKev: true },
  { id: "role-target", label: "break-glass", sub: "iam_role", provider: "aws", account: "222222222222", region: "eu-west-1", risk: 0 },
];
const escalations: GraphViewEdge[] = [
  { source: "role-deployer", target: "role-target", label: "CanEscalateTo" },
  { source: "role-ci", target: "role-target", label: "CanEscalateTo" },
];

function renderTable(props: Partial<Parameters<typeof GraphView>[0]> = {}) {
  const onNodeClick = vi.fn();
  renderWithClient(<GraphView viewKey="test" nodes={roles} edges={escalations} onNodeClick={onNodeClick} {...props} />);
  fireEvent.click(screen.getByRole("button", { name: "Table" }));
  return { onNodeClick };
}

// rowFor is the table row whose Name cell names the node (a name also appears
// in other rows' relationship cells).
function rowFor(name: string): HTMLElement {
  const rows = within(screen.getByRole("table")).getAllByRole("row").slice(1);
  return rows.find((r) => within(r).getAllByRole("cell")[0].querySelector("a, span")?.textContent === name)!;
}

function nameLink(name: string): HTMLElement {
  return within(within(rowFor(name)).getAllByRole("cell")[0]).getByRole("link", { name });
}

function rowNames(): string[] {
  const table = screen.getByRole("table");
  return within(table).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("cell")[0].querySelector("a, span")?.textContent ?? "");
}

test("the table lists every node with its type, account, region, risk and relationships", async () => {
  renderTable();
  const deployer = nameLink("deployer");
  expect(deployer).toHaveAttribute("href", "/investigate/assets/role-deployer");
  const row = deployer.closest("tr")!;
  expect(within(row).getByText("IAM role")).toBeInTheDocument();
  expect(within(row).getByText("111111111111")).toBeInTheDocument();
  expect(within(row).getByText("us-east-1")).toBeInTheDocument();
  expect(within(row).getByText("82")).toBeInTheDocument();
  expect(within(row).getByText("CanEscalateTo")).toBeInTheDocument();
  expect(within(row).getByRole("link", { name: "break-glass" })).toBeInTheDocument();

  expect(within(rowFor("break-glass")).getAllByText(/^←/)).toHaveLength(2);
  // Finding counts come from the finding store (MSW default: none).
  expect(await within(row).findByText("0")).toBeInTheDocument();
});

test("a name opens the asset page through the caller", () => {
  const { onNodeClick } = renderTable();
  fireEvent.click(nameLink("deployer"));
  expect(onNodeClick).toHaveBeenCalledWith("role-deployer");
});

test("columns sort, and the graph's search box and chips filter the table", () => {
  renderTable();
  fireEvent.click(screen.getByRole("button", { name: /Worst finding/ }));
  expect(rowNames()).toEqual(["break-glass", "ci", "deployer"]);
  fireEvent.click(screen.getByRole("button", { name: /Worst finding/ }));
  expect(rowNames()).toEqual(["deployer", "ci", "break-glass"]);

  fireEvent.change(screen.getByPlaceholderText(/Filter nodes/), { target: { value: "dep" } });
  expect(rowNames()).toEqual(["deployer"]);
  fireEvent.change(screen.getByPlaceholderText(/Filter nodes/), { target: { value: "" } });

  fireEvent.click(screen.getByRole("button", { name: "KEV" }));
  expect(rowNames()).toEqual(["ci"]);
});

test("the relationships tab lists source, relationship and target", () => {
  renderTable();
  fireEvent.click(screen.getByRole("tab", { name: /Relationships \(2\)/ }));
  const rows = within(screen.getByRole("table")).getAllByRole("row").slice(1);
  expect(rows.map((r) => r.textContent)).toEqual(["deployerCanEscalateTobreak-glass", "ciCanEscalateTobreak-glass"]);
});

test("a large result is paged", () => {
  const many = Array.from({ length: TABLE_PAGE_SIZE + 5 }, (_, i) => ({ id: `n-${i}`, label: `node-${String(i).padStart(2, "0")}`, sub: "ec2_instance" }));
  renderWithClient(<GraphView viewKey="paged" nodes={many} edges={[]} />);
  // Too many nodes to label on the canvas: the table is the default.
  expect(screen.getByRole("button", { name: "Table" })).toHaveAttribute("aria-pressed", "true");
  expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(TABLE_PAGE_SIZE + 1);
  expect(screen.getByText(`1–${TABLE_PAGE_SIZE} of ${TABLE_PAGE_SIZE + 5}`)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(6);
});

test("an unreadable finding rollup shows unmeasured, never zero", async () => {
  server.use(http.post("/api/assets/finding-counts", () => HttpResponse.json({ known: false, counts: [] })));
  renderTable();
  expect(await screen.findByText(/Finding counts unmeasured/)).toBeInTheDocument();
  const row = rowFor("deployer");
  expect(within(row).getByTitle("Finding counts could not be read")).toHaveTextContent("?");
});

// A container image's own rollup counts none of the findings on the packages
// it ships; the table read "Findings 0" beside an image with 976 of them.
test("a count the server marks unknown shows ?, with its reason, never 0", async () => {
  const why = "an image's findings are keyed to the packages it ships, not to the image";
  server.use(
    http.post("/api/assets/finding-counts", async ({ request }) => {
      const { ids } = (await request.json()) as { ids: string[] };
      return HttpResponse.json({
        known: true,
        counts: ids.map((id) =>
          id === "role-deployer"
            ? { id, finding_count: 0, max_score: 0, risk_known: false, risk_unknown_reason: why }
            : { id, finding_count: 0, max_score: 0, risk_known: true },
        ),
      });
    }),
  );
  renderTable();
  expect(await within(rowFor("deployer")).findByTitle(why)).toHaveTextContent("?");
  expect(within(rowFor("break-glass")).queryByText("?")).not.toBeInTheDocument();
});

test("a sentinel has no asset link", () => {
  renderTable({ edges: [...escalations, { source: "role-ci", target: "", label: "ExposedToInternet" }] });
  expect(screen.queryByRole("link", { name: "Internet" })).not.toBeInTheDocument();
  expect(screen.getAllByText("Internet").length).toBeGreaterThan(0);
});

test("the choice is remembered for the page", () => {
  const { unmount } = renderWithClient(<GraphView viewKey="remember" nodes={roles} edges={escalations} />);
  fireEvent.click(screen.getByRole("button", { name: "Table" }));
  unmount();
  renderWithClient(<GraphView viewKey="remember" nodes={roles} edges={escalations} />);
  expect(screen.getByRole("button", { name: "Table" })).toHaveAttribute("aria-pressed", "true");
  fireEvent.click(screen.getByRole("button", { name: "Graph" }));
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

test("a node measured with no findings shows no risk, never unmeasured", () => {
  renderTable();
  const cells = within(rowFor("break-glass")).getAllByRole("cell");
  expect(cells[5]).toBeEmptyDOMElement();
  expect(within(rowFor("break-glass")).getByText("aws")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Provider" })).toBeInTheDocument();
});

test("a data class or the wildcard secret has no asset page", () => {
  renderTable({
    nodes: [...roles, { id: "dataclass:pii", label: "dataclass:pii", sub: "data_class" }, { id: "secret:*", label: "secret:*", sub: "secret_wildcard" }],
    edges: [...escalations, { source: "role-ci", target: "dataclass:pii", label: "ContainsData" }, { source: "role-ci", target: "secret:*", label: "AccessesSecret" }],
  });
  expect(screen.queryByRole("link", { name: "dataclass:pii" })).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "secret:*" })).not.toBeInTheDocument();
  expect(nameLink("deployer")).toBeInTheDocument();
});

test("the tabs follow the tabs pattern: panel wiring and arrow keys", () => {
  renderTable();
  const nodesTab = screen.getByRole("tab", { name: /Nodes/ });
  const panel = screen.getByRole("tabpanel");
  expect(nodesTab).toHaveAttribute("aria-controls", panel.id);
  expect(panel).toHaveAttribute("aria-labelledby", nodesTab.id);
  fireEvent.keyDown(nodesTab, { key: "ArrowRight" });
  const edgesTab = screen.getByRole("tab", { name: /Relationships/ });
  expect(edgesTab).toHaveAttribute("aria-selected", "true");
  expect(edgesTab).toHaveFocus();
  fireEvent.keyDown(edgesTab, { key: "ArrowLeft" });
  expect(screen.getByRole("tab", { name: /Nodes/ })).toHaveAttribute("aria-selected", "true");
  // The finding-count status is not inside the tab list.
  expect(within(screen.getByRole("tablist")).queryByText(/Finding counts/)).not.toBeInTheDocument();
});

test("switching to the table leaves fullscreen, so the graph comes back inline", () => {
  const { container } = renderWithClient(<GraphView viewKey="fs" nodes={roles} edges={escalations} />);
  fireEvent.click(screen.getByRole("button", { name: /Fullscreen/ }));
  expect(container.querySelector(".fixed.inset-0")).not.toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Table" }));
  fireEvent.click(screen.getByRole("button", { name: "Graph" }));
  expect(container.querySelector(".fixed.inset-0")).toBeNull();
});

// Fullscreen takes the canvas out of the page flow and the browser clamps the
// scroll; leaving it put the page under the top bar, the breadcrumb drawn over
// the Cypher editor. The scroll comes back to where it was.
test("leaving fullscreen restores the page's scroll position", () => {
  const scrollTo = vi.spyOn(window, "scrollTo").mockImplementation(() => {});
  Object.defineProperty(window, "scrollY", { value: 640, configurable: true });
  try {
    renderWithClient(<GraphView viewKey="fs-scroll" nodes={roles} edges={escalations} />);
    fireEvent.click(screen.getByRole("button", { name: /Fullscreen/ }));
    Object.defineProperty(window, "scrollY", { value: 0, configurable: true });
    fireEvent.click(screen.getByRole("button", { name: /Exit/ }));
    expect(scrollTo).toHaveBeenCalledWith({ top: 640 });
  } finally {
    scrollTo.mockRestore();
    Object.defineProperty(window, "scrollY", { value: 0, configurable: true });
  }
});

// The internet node an exposure edge points at showed "?" (risk not measured)
// for worst finding: it is not an asset and has no findings to measure.
test("the internet sentinel row shows no risk, not an unmeasured one", () => {
  renderTable({ nodes: [roles[0]], edges: [{ source: "role-deployer", target: "", label: "ExposedToInternet" }] });
  const row = rowFor("Internet");
  expect(within(within(row).getAllByRole("cell")[1]).getByText("Internet")).toBeInTheDocument();
  expect(within(row).queryByText("?")).not.toBeInTheDocument();
  expect(within(row).getByTitle("Not an asset: it has no findings")).toBeInTheDocument();
});
