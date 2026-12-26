import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { MustFixBadge } from "./MustFixBadge";

test("an enriched finding with no class reads as unknown, never as not urgent", () => {
  render(<MustFixBadge cls="" state="enriched" />);
  expect(screen.getByText(/Urgency \?/)).toBeInTheDocument();
  expect(screen.queryByText(/Not urgent/)).toBeNull();
});

test("routine is the stated not-urgent verdict", () => {
  render(<MustFixBadge cls="routine" state="enriched" />);
  expect(screen.getByText(/Not urgent/)).toBeInTheDocument();
});

test("routine on an observed-exposed resource never reads not urgent", () => {
  render(<MustFixBadge cls="routine" state="enriched" access="observed" />);
  expect(screen.queryByText(/Not urgent/)).toBeNull();
  expect(screen.getByText(/no exploit evidence/).closest("span")).toHaveAttribute(
    "title",
    expect.stringMatching(/Public access was observed[^.]*not promoted/),
  );
});

test("routine on a possibly exposed resource says possibly exposed, never not urgent", () => {
  render(<MustFixBadge cls="routine" state="enriched" access="possible" />);
  expect(screen.queryByText(/Not urgent/)).toBeNull();
  expect(screen.getByText(/Possibly exposed/).closest("span")).toHaveAttribute("title", expect.stringMatching(/possible but not confirmed/));
});

test("must fix covers an observed active compromise on its own", () => {
  render(<MustFixBadge cls="must_fix" state="enriched" />);
  expect(screen.getByText(/Urgent/).closest("span")).toHaveAttribute(
    "title",
    expect.stringMatching(/observed active compromise[^;]*whatever its reach or blast radius/),
  );
});

test("contained claims a measured absence of reach, never an unknown one", () => {
  render(<MustFixBadge cls="contained" state="enriched" />);
  expect(screen.getByText(/Contained/).closest("span")).toHaveAttribute(
    "title",
    expect.stringMatching(/^A measured absence[^.]*never an unknown reach/),
  );
});

test("elevated names a known-exploited package whose deployment is unknown", () => {
  render(<MustFixBadge cls="elevated" state="enriched" />);
  expect(screen.getByText(/Elevated/).closest("span")).toHaveAttribute(
    "title",
    expect.stringMatching(/known-exploited package \(including one whose deployment is unknown/),
  );
});

test("an unenriched finding renders nothing", () => {
  const { container } = render(<MustFixBadge cls="" state="never_enriched" />);
  expect(container).toBeEmptyDOMElement();
});
