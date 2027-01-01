import { act, fireEvent, renderHook } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { useKeyboardListNav } from "./useKeyboardListNav";

test("moves, opens and clears the active row", () => {
  const open = vi.fn();
  const { result } = renderHook(() => useKeyboardListNav(["first", "second"], open));
  fireEvent.keyDown(document.body, { key: "j" });
  expect(result.current.activeId).toBe("first");
  fireEvent.keyDown(document.body, { key: "j" });
  expect(result.current.activeId).toBe("second");
  fireEvent.keyDown(document.body, { key: "k" });
  fireEvent.keyDown(document.body, { key: "Enter" });
  expect(open).toHaveBeenCalledWith("first");
  fireEvent.keyDown(document.body, { key: "Escape" });
  expect(result.current.activeId).toBeNull();
});

test("ignores editable fields, modifiers and open overlays", () => {
  const open = vi.fn();
  const { result } = renderHook(() => useKeyboardListNav(["first"], open));
  const input = document.createElement("input");
  document.body.appendChild(input);
  input.focus();
  fireEvent.keyDown(input, { key: "j" });
  fireEvent.keyDown(input, { key: "Enter" });
  expect(result.current.activeId).toBeNull();
  input.remove();
  fireEvent.keyDown(document.body, { key: "j", metaKey: true });
  fireEvent.keyDown(document.body, { key: "j", shiftKey: true });
  for (const role of ["dialog", "menu", "listbox"]) {
    const overlay = document.createElement("div");
    overlay.setAttribute("role", role);
    document.body.appendChild(overlay);
    fireEvent.keyDown(document.body, { key: "j" });
    fireEvent.keyDown(document.body, { key: "k" });
    act(() => overlay.remove());
  }
  expect(result.current.activeId).toBeNull();
  expect(open).not.toHaveBeenCalled();
});

test("leaves arrow keys to the browser", () => {
  const { result } = renderHook(() => useKeyboardListNav(["first", "second"], vi.fn()));
  fireEvent.keyDown(document.body, { key: "j" });
  for (const key of ["ArrowDown", "ArrowUp"]) {
    const event = new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true });
    expect(document.body.dispatchEvent(event)).toBe(true);
    expect(event.defaultPrevented).toBe(false);
    expect(result.current.activeId).toBe("first");
  }
});

test("uses the latest rows and callback without replacing the listener", () => {
  const add = vi.spyOn(window, "addEventListener");
  const remove = vi.spyOn(window, "removeEventListener");
  const first = vi.fn();
  const second = vi.fn();
  const { rerender, unmount } = renderHook(({ ids, open }) => useKeyboardListNav(ids, open), {
    initialProps: { ids: ["first"], open: first },
  });
  const added = add.mock.calls.filter(([type]) => type === "keydown").length;
  rerender({ ids: ["second"], open: second });
  fireEvent.keyDown(document.body, { key: "j" });
  fireEvent.keyDown(document.body, { key: "Enter" });
  expect(second).toHaveBeenCalledWith("second");
  expect(first).not.toHaveBeenCalled();
  expect(add.mock.calls.filter(([type]) => type === "keydown")).toHaveLength(added);
  expect(remove.mock.calls.filter(([type]) => type === "keydown")).toHaveLength(0);
  unmount();
  add.mockRestore();
  remove.mockRestore();
});
