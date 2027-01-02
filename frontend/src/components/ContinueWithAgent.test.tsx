import { fireEvent, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { renderWithClient } from "../test/render";
import { ContinueWithAgent } from "./ContinueWithAgent";

test("copies a fresh-context prompt and confirms it", async () => {
  const writeText = vi.fn().mockResolvedValue(undefined);
  const original = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  try {
    renderWithClient(<ContinueWithAgent findingId="f-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Continue with my agent" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Copied prompt");
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining("Vulngraph finding f-1"));
    expect(writeText.mock.calls[0][0]).toContain('"fix-finding"');
    expect(writeText.mock.calls[0][0]).toContain("approval gate");
    expect(writeText.mock.calls[0][0]).toContain("without merging");
    expect(writeText.mock.calls[0][0]).toContain("link_pull_request");
  } finally {
    if (original) Object.defineProperty(navigator, "clipboard", original);
    else delete (navigator as { clipboard?: Clipboard }).clipboard;
  }
});

test("reports clipboard failure instead of claiming success", async () => {
  const original = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: vi.fn().mockRejectedValue(new Error("denied")) } });
  try {
    renderWithClient(<ContinueWithAgent findingId="f-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Continue with my agent" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not copy prompt");
    expect(screen.queryByText("Copied prompt")).not.toBeInTheDocument();
    expect((screen.getByRole("textbox", { name: "Agent prompt" }) as HTMLTextAreaElement).value).toContain("Vulngraph finding f-1");
    expect(screen.getByRole("textbox", { name: "Agent prompt" })).toHaveAttribute("readonly");
  } finally {
    if (original) Object.defineProperty(navigator, "clipboard", original);
    else delete (navigator as { clipboard?: Clipboard }).clipboard;
  }
});

test("offers a selectable prompt when clipboard is unavailable", async () => {
  const original = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
  try {
    renderWithClient(<ContinueWithAgent findingId="f-2" />);
    fireEvent.click(screen.getByRole("button", { name: "Continue with my agent" }));
    const prompt = await screen.findByRole("textbox", { name: "Agent prompt" }) as HTMLTextAreaElement;
    fireEvent.focus(prompt);
    expect(prompt.selectionStart).toBe(0);
    expect(prompt.selectionEnd).toBe(prompt.value.length);
    expect(prompt.value).toContain("Vulngraph finding f-2");
  } finally {
    if (original) Object.defineProperty(navigator, "clipboard", original);
    else delete (navigator as { clipboard?: Clipboard }).clipboard;
  }
});
