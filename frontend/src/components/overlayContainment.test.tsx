// Dialog, drawer and popover text must stay inside its box. jsdom has no
// layout, so this checks the two things that guarantee it in a browser: every
// overlay carries the containment class, and the stylesheet rules behind that
// class (wrap anywhere, viewport-capped size, scroll instead of spill).
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, test } from "vitest";
import css from "../index.css?raw";
import { SlideOver } from "./SlideOver";
import { DropdownMenu } from "./DropdownMenu";
import { ChatPanel } from "./ChatPanel";

const ARN = "arn:aws:iam::123456789012:role/acme-prod-eks-nodegroup-default-NodeInstanceRole-1A2B3C4D5E6F7G8H9I0J";

function rule(selector: string): string {
  const i = css.indexOf(`${selector} {`);
  if (i < 0) throw new Error(`no rule for ${selector}`);
  return css.slice(i, css.indexOf("}", i));
}

describe("stylesheet", () => {
  test("overlay text wraps anywhere, so an ARN breaks inside the box", () => {
    const r = rule(".vg-overlay-text,\n.vg-overlay-text *");
    expect(r).toContain("overflow-wrap: anywhere");
    expect(r).toContain("min-width: 0");
  });

  test("popovers are solid, capped to the viewport and scroll rather than spill", () => {
    const r = rule(".vg-popover");
    expect(r).toContain("background: var(--graph-panel-bg)");
    expect(r).toContain("max-width: calc(100vw - 16px)");
    expect(r).toMatch(/max-height: min\(70vh, \d+px\)/);
    expect(r).toContain("overflow-y: auto");
  });

  test("on a phone, popovers span the screen instead of hanging off an edge", () => {
    const phone = css.slice(css.indexOf("@media (max-width: 767px)"));
    const r = phone.slice(phone.indexOf(".vg-popover {"), phone.indexOf("}", phone.indexOf(".vg-popover {")));
    expect(r).toContain("position: fixed !important");
    expect(r).toContain("left: 8px !important");
    expect(r).toContain("right: 8px !important");
  });
});

describe("overlays carry the containment class", () => {
  test("the slide-over drawer, capped at the viewport width", () => {
    render(
      <SlideOver open onClose={() => {}} title="Asset" width="520px">
        <p>{ARN}</p>
      </SlideOver>,
    );
    const panel = screen.getByRole("dialog", { name: "Asset" });
    expect(panel).toHaveClass("vg-overlay-text", "max-w-full");
    expect(panel).toHaveStyle({ width: "520px" });
    expect(panel).toHaveTextContent(ARN);
  });

  test("the assistant panel, never wider than a phone screen", () => {
    render(<ChatPanel userId="u1" />);
    fireEvent.click(screen.getByRole("button", { name: "Open AI assistant" }));
    const panel = screen.getByRole("dialog", { name: "Ask Vulngraph AI" });
    expect(panel).toHaveClass("vg-overlay-text");
    expect(panel.style.width).toBe("min(460px, 100vw)");
  });

  test("dropdown menus", () => {
    render(
      <DropdownMenu
        label="Preset"
        items={[{ id: "a", label: ARN, desc: ARN }]}
        onSelect={() => {}}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Preset/ }));
    expect(screen.getByRole("menu")).toHaveClass("vg-popover", "vg-overlay-text");
  });
});
