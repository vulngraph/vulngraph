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
  { id: "role-target", label: "break-glass", sub: "iam_role", account: "222222222222", region: "eu-west-1" },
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
  expect(rowNames()).toEqual(["ci", "deployer", "break-glass"]);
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
