import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { renderMarkdown } from "./markdown";
import { copyText } from "./clipboard";

vi.mock("./clipboard", () => ({ copyText: vi.fn().mockResolvedValue(true) }));

test("renders tables, quotes, h4 and rules without creating external links", () => {
  const { container } = render(<>{renderMarkdown("#### Heading\n> Quoted\n---\n| A | B |\n| --- | --- |\n| one | **two** |\n[exfil](https://example.invalid)")}</>);
  expect(screen.getByRole("heading", { level: 4, name: "Heading" })).toBeInTheDocument();
  expect(container.querySelector("blockquote")).toHaveTextContent("Quoted");
  expect(container.querySelector("hr")).toBeInTheDocument();
  expect(within(screen.getByRole("table")).getByText("two")).toBeInTheDocument();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
});

test("every fenced block has a working copy button, including Cypher", () => {
  render(<>{renderMarkdown("```sql\nSELECT 1\n```\n```cypher\nMATCH (n) RETURN n\n```")}</>);
  const buttons = screen.getAllByRole("button", { name: "Copy code" });
  expect(buttons).toHaveLength(2);
  fireEvent.click(buttons[0]);
  fireEvent.click(buttons[1]);
  expect(copyText).toHaveBeenNthCalledWith(1, "SELECT 1");
  expect(copyText).toHaveBeenNthCalledWith(2, "MATCH (n) RETURN n");
  expect(screen.getByRole("button", { name: /Run in graph/ })).toBeInTheDocument();
});

test("table cells keep pipes in inline code and escaped edge pipes", () => {
  render(<>{renderMarkdown("| Pattern | Result |\n| --- | --- |\n| `foo | bar` | escaped \\| |\n| plain | tail \\|\n| a\\|b | end |")}</>);
  const rows = within(screen.getByRole("table")).getAllByRole("row");
  expect(within(rows[1]).getAllByRole("cell").map((c) => c.textContent)).toEqual(["foo | bar", "escaped |"]);
  expect(within(rows[2]).getAllByRole("cell").map((c) => c.textContent)).toEqual(["plain", "tail |"]);
  expect(within(rows[3]).getAllByRole("cell").map((c) => c.textContent)).toEqual(["a|b", "end"]);
});

test("unmatched backticks and escaped backslashes do not hide delimiters", () => {
  render(<>{renderMarkdown("| A | B |\n| --- | --- |\n| `open | value |\n| path \\\\ | next |")}</>);
  const rows = within(screen.getByRole("table")).getAllByRole("row");
  expect(within(rows[1]).getAllByRole("cell").map((c) => c.textContent)).toEqual(["`open", "value"]);
  expect(within(rows[2]).getAllByRole("cell").map((c) => c.textContent)).toEqual(["path \\\\", "next"]);
});

test("code copy shows feedback only after a successful copy", async () => {
  render(<>{renderMarkdown("```\nhello\n```")}</>);
  fireEvent.click(screen.getByRole("button", { name: "Copy code" }));
  expect(await screen.findByText("Copied ✓")).toBeInTheDocument();
});
