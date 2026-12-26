import "@testing-library/jest-dom/vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TimeRangePicker } from "./TimeRangePicker";
import type { TimeRange } from "./types";

const RANGE: TimeRange = { from: "now-24h", to: "now" };

class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", ResizeObserverStub);
  window.HTMLElement.prototype.scrollIntoView = vi.fn();
  window.HTMLElement.prototype.hasPointerCapture = vi.fn(() => false);
  window.HTMLElement.prototype.setPointerCapture = vi.fn();
  window.HTMLElement.prototype.releasePointerCapture = vi.fn();
  window.localStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function renderPicker(range: TimeRange = RANGE) {
  const onRangeChange = vi.fn();
  const onFieldChange = vi.fn();

  render(
    <TimeRangePicker
      range={range}
      field="lastEventAt"
      timeZone="utc"
      onRangeChange={onRangeChange}
      onFieldChange={onFieldChange}
    />,
  );

  return { onRangeChange, onFieldChange };
}

function openQuick(): void {
  fireEvent.click(screen.getByRole("button", { name: "Quick time ranges" }));
}

function openCustom(): void {
  fireEvent.click(screen.getByRole("button", { name: "Last 24 hours" }));
}

function selectEndpoint(label: "Start" | "End"): void {
  const endpoints = screen.getByRole("group", { name: "Endpoints" });
  fireEvent.click(within(endpoints).getByRole("button", { name: new RegExp(`^${label}`) }));
}

function activeEndpoint(label: "Start" | "End") {
  return screen.getByRole("group", { name: label });
}

function applyCommonlyUsed(label: string): void {
  openQuick();
  const commonlyUsed = screen.getByRole("group", {
    name: "Commonly used",
  });
  fireEvent.click(within(commonlyUsed).getByRole("button", { name: label }));
}

describe("TimeRangePicker quick selection", () => {
  it("has exactly one Apply button in quick select", () => {
    renderPicker();
    openQuick();

    expect(screen.getAllByRole("button", { name: "Apply" })).toHaveLength(1);
  });

  it("applies a quick select range with the one Apply", () => {
    const { onRangeChange } = renderPicker();
    openQuick();

    const quickSelect = screen.getByRole("group", { name: "Quick select" });
    const count = within(quickSelect).getByLabelText("Last");
    fireEvent.change(count, { target: { value: "4" } });
    expect(onRangeChange).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Apply" }));

    expect(onRangeChange).toHaveBeenCalledTimes(1);
    expect(onRangeChange).toHaveBeenCalledWith({
      from: "now-4h",
      to: "now",
    });
    expect(
      screen.queryByRole("group", { name: "Quick select" }),
    ).not.toBeInTheDocument();
  });

  it("applies the quick select range when Enter is pressed in the count", () => {
    const { onRangeChange } = renderPicker();
    openQuick();

    const quickSelect = screen.getByRole("group", { name: "Quick select" });
    const count = within(quickSelect).getByLabelText("Last");
    fireEvent.change(count, { target: { value: "4" } });
    fireEvent.keyDown(count, { key: "Enter" });

    expect(onRangeChange).toHaveBeenCalledWith({
      from: "now-4h",
      to: "now",
    });
  });

  it("disables the quick Apply button for a non-positive count", () => {
    const { onRangeChange } = renderPicker();
    openQuick();

    const count = within(
      screen.getByRole("group", { name: "Quick select" }),
    ).getByLabelText("Last");
    fireEvent.change(count, { target: { value: "0" } });
    fireEvent.keyDown(count, { key: "Enter" });

    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
    expect(onRangeChange).not.toHaveBeenCalled();
  });

  it("applies a commonly used range immediately and marks it current", () => {
    const { onRangeChange } = renderPicker();
    openQuick();

    const commonlyUsed = screen.getByRole("group", {
      name: "Commonly used",
    });
    expect(
      within(commonlyUsed).getByRole("button", { name: "Last 24 hours" }),
    ).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(
      within(commonlyUsed).getByRole("button", { name: "Last 7 days" }),
    );

    expect(onRangeChange).toHaveBeenCalledTimes(1);
    expect(onRangeChange).toHaveBeenCalledWith({
      from: "now-7d",
      to: "now",
    });
    expect(
      screen.queryByRole("group", { name: "Commonly used" }),
    ).not.toBeInTheDocument();
  });

  it("keeps the five most recent ranges, newest first, across a remount", () => {
    renderPicker();

    for (const label of [
      "Today",
      "This week",
      "Last 15 minutes",
      "Last 1 hour",
      "Last 4 hours",
      "Last 24 hours",
    ]) {
      applyCommonlyUsed(label);
    }

    openQuick();
    const recent = screen.getByRole("group", { name: "Recently used" });
    expect(
      within(recent)
        .getAllByRole("button")
        .map((button) => button.textContent),
    ).toEqual([
      "Last 24 hours",
      "Last 4 hours",
      "Last 1 hour",
      "Last 15 minutes",
      "This week",
    ]);

    cleanup();
    renderPicker();
    openQuick();
    const afterRemount = screen.getByRole("group", { name: "Recently used" });
    expect(
      within(afterRemount)
        .getAllByRole("button")
        .map((button) => button.textContent),
    ).toEqual([
      "Last 24 hours",
      "Last 4 hours",
      "Last 1 hour",
      "Last 15 minutes",
      "This week",
    ]);
  });

  it("applies ranges when storage throws and hides the recent list", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage unavailable");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("storage unavailable");
    });

    const { onRangeChange } = renderPicker();
    openQuick();

    expect(
      screen.queryByRole("group", { name: "Recently used" }),
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Last 1 hour" }));

    expect(onRangeChange).toHaveBeenCalledWith({
      from: "now-1h",
      to: "now",
    });
  });

  it("opens the custom editor from the quick menu footer", () => {
    renderPicker();
    openQuick();

    fireEvent.click(
      screen.getByRole("button", { name: "Custom time range" }),
    );

    expect(
      screen.queryByRole("group", { name: "Quick select" }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("group", { name: "Endpoints" }),
    ).toBeInTheDocument();
  });
});

describe("TimeRangePicker custom editor", () => {
  it("opens the endpoint editor directly from the range label", () => {
    renderPicker();
    openCustom();

    expect(screen.getByRole("group", { name: "Endpoints" })).toBeInTheDocument();
    expect(
      screen.queryByRole("group", { name: "Quick select" }),
    ).not.toBeInTheDocument();
  });

  it("keeps one draft across endpoints and applies once without editing queries", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { onRangeChange } = renderPicker();

    openCustom();
    selectEndpoint("Start");
    fireEvent.click(
      within(activeEndpoint("Start")).getByRole("radio", { name: "Absolute" }),
    );
    fireEvent.change(
      within(activeEndpoint("Start")).getByLabelText("Start time"),
      { target: { value: "2026-11-08T10:00:00" } },
    );

    selectEndpoint("End");
    expect(activeEndpoint("End")).toBeInTheDocument();
    fireEvent.click(
      within(activeEndpoint("End")).getByRole("radio", { name: "Absolute" }),
    );
    fireEvent.change(within(activeEndpoint("End")).getByLabelText("End time"), {
      target: { value: "2026-11-08T12:00:00" },
    });
    expect(onRangeChange).not.toHaveBeenCalled();

    selectEndpoint("Start");
    expect(
      within(activeEndpoint("Start")).getByLabelText("Start time"),
    ).toHaveValue("2026-11-08T10:00");
    expect(onRangeChange).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Apply" }));

    expect(onRangeChange).toHaveBeenCalledTimes(1);
    expect(onRangeChange).toHaveBeenCalledWith({
      from: "2026-11-08T10:00:00Z",
      to: "2026-11-08T12:00:00Z",
    });
    expect(
      screen.queryByRole("group", { name: "Endpoints" }),
    ).not.toBeInTheDocument();
  });

  it("commits a valid custom range when the form is submitted", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { onRangeChange } = renderPicker();
    openCustom();

    fireEvent.click(
      within(activeEndpoint("Start")).getByRole("radio", { name: "Absolute" }),
    );
    const startTime =
      within(activeEndpoint("Start")).getByLabelText("Start time");
    fireEvent.change(startTime, {
      target: { value: "2026-11-08T10:00:00" },
    });
    fireEvent.submit(startTime.closest("form")!);

    expect(onRangeChange).toHaveBeenCalledTimes(1);
  });

  it("selects dates from the calendar and times from the scrollable list", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { onRangeChange } = renderPicker();
    openCustom();

    fireEvent.click(
      within(activeEndpoint("Start")).getByRole("radio", { name: "Absolute" }),
    );
    const calendar = within(activeEndpoint("Start")).getByRole("group", {
      name: "Start calendar",
    });
    fireEvent.click(
      within(calendar).getByRole("button", {
        name: "Saturday, November 7, 2026",
      }),
    );
    const timeList = within(activeEndpoint("Start")).getByRole("group", {
      name: "Start time list",
    });
    fireEvent.click(within(timeList).getByRole("button", { name: "14:30" }));

    expect(
      within(activeEndpoint("Start")).getByLabelText("Start time"),
    ).toHaveValue("2026-11-07T14:30");

    fireEvent.click(
      within(calendar).getByRole("button", { name: "Next month" }),
    );
    expect(
      within(activeEndpoint("Start")).getByText("December 2026"),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));

    expect(onRangeChange).toHaveBeenCalledWith({
      from: "2026-11-07T14:30:00Z",
      to: "now",
    });
  });

  it("previews resolved relative times and preserves Now as symbolic", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { onRangeChange } = renderPicker();
    openCustom();
    selectEndpoint("Start");

    expect(
      within(activeEndpoint("Start")).getByText(/Resolves to/),
    ).toHaveTextContent("Nov 8, 2026, 12:00:00 UTC");

    selectEndpoint("End");
    expect(
      within(activeEndpoint("End")).getByText(
        "Use the current time. Updates whenever the query refreshes.",
      ),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));

    expect(onRangeChange).toHaveBeenCalledWith({
      from: "now-24h",
      to: "now",
    });
  });

  it("keeps Absolute, Relative, and Now radios for both endpoints", () => {
    renderPicker();
    openCustom();

    for (const endpointLabel of ["Start", "End"] as const) {
      selectEndpoint(endpointLabel);
      const endpoint = activeEndpoint(endpointLabel);
      for (const mode of ["Absolute", "Relative", "Now"]) {
        expect(
          within(endpoint).getByRole("radio", { name: mode }),
        ).toBeInTheDocument();
      }
    }
  });

  it("disables Apply when the absolute end is before the start", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    renderPicker();
    openCustom();

    fireEvent.click(
      within(activeEndpoint("Start")).getByRole("radio", { name: "Absolute" }),
    );
    fireEvent.change(
      within(activeEndpoint("Start")).getByLabelText("Start time"),
      { target: { value: "2026-11-08T12:00:00" } },
    );

    selectEndpoint("End");
    fireEvent.click(
      within(activeEndpoint("End")).getByRole("radio", { name: "Absolute" }),
    );
    fireEvent.change(within(activeEndpoint("End")).getByLabelText("End time"), {
      target: { value: "2026-11-08T10:00:00" },
    });

    const apply = screen.getByRole("button", { name: "Apply" });
    const message = screen.getByText("The end must be after the start.");

    expect(apply).toBeDisabled();
    expect(apply).toHaveAttribute("aria-describedby", message.id);
  });

  it("explains an invalid endpoint and prevents submitting it", () => {
    const { onRangeChange } = renderPicker();
    openCustom();

    fireEvent.click(
      within(activeEndpoint("Start")).getByRole("radio", { name: "Relative" }),
    );
    fireEvent.change(
      within(activeEndpoint("Start")).getByLabelText("Count"),
      { target: { value: "0" } },
    );

    expect(screen.getByText("Enter a valid start time.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
    expect(onRangeChange).not.toHaveBeenCalled();
  });

  it("disables Apply for a relative range beyond representable time", () => {
    renderPicker();
    openCustom();

    fireEvent.change(
      within(activeEndpoint("Start")).getByLabelText("Count"),
      { target: { value: "999999999999999" } },
    );

    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
  });

  it("dismisses the draft on Escape and returns focus to the range trigger", async () => {
    const { onRangeChange } = renderPicker();
    const trigger = screen.getByRole("button", { name: "Last 24 hours" });
    fireEvent.click(trigger);
    fireEvent.change(
      within(activeEndpoint("Start")).getByLabelText("Count"),
      { target: { value: "8" } },
    );

    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });

    await waitFor(() => {
      expect(
        screen.queryByRole("group", { name: "Endpoints" }),
      ).not.toBeInTheDocument();
    });
    expect(onRangeChange).not.toHaveBeenCalled();
    await waitFor(() => expect(trigger).toHaveFocus());

    fireEvent.click(trigger);
    expect(
      within(activeEndpoint("Start")).getByLabelText("Count"),
    ).toHaveValue(24);
  });

  it("steps the range back and forward as absolute values", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { onRangeChange } = renderPicker();

    fireEvent.click(screen.getByRole("button", { name: "Step back" }));
    expect(onRangeChange).toHaveBeenLastCalledWith({
      from: "2026-11-07T12:00:00Z",
      to: "2026-11-08T12:00:00Z",
    });

    fireEvent.click(screen.getByRole("button", { name: "Step forward" }));
    expect(onRangeChange).toHaveBeenLastCalledWith({
      from: "2026-11-09T12:00:00Z",
      to: "2026-11-10T12:00:00Z",
    });
  });

  it("preserves UTC-anchored expressions until an endpoint is edited", () => {
    const { onRangeChange } = renderPicker({ from: "now/d", to: "now" });
    fireEvent.click(screen.getByRole("button", { name: "Today" }));

    fireEvent.click(screen.getByRole("button", { name: "Apply" }));

    expect(onRangeChange).toHaveBeenCalledWith({
      from: "now/d",
      to: "now",
    });
  });

  it("disables the range controls when the time range is inactive", () => {
    render(
      <TimeRangePicker
        range={RANGE}
        field="lastEventAt"
        timeZone="utc"
        isDisabled
        onRangeChange={vi.fn()}
        onFieldChange={vi.fn()}
      />,
    );

    expect(screen.getByRole("button", { name: "Step back" })).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Quick time ranges" }),
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Last 24 hours" }),
    ).toBeDisabled();
    expect(screen.getByRole("button", { name: "Step forward" })).toBeDisabled();
    expect(screen.getByRole("combobox", { name: "Time field" })).toBeDisabled();
  });

  it("preserves non-zero seconds in Absolute mode for UTC and local time", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const utcOnChange = vi.fn();
    render(
      <TimeRangePicker
        range={{
          from: "2026-11-09T10:15:45Z",
          to: "2026-11-09T11:20:30Z",
        }}
        field="lastEventAt"
        timeZone="utc"
        onRangeChange={utcOnChange}
        onFieldChange={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Nov 9, 10:15/ }));
    fireEvent.change(
      within(activeEndpoint("Start")).getByLabelText("Start time"),
      { target: { value: "2026-11-09T10:15:47" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    expect(utcOnChange).toHaveBeenCalledWith({
      from: "2026-11-09T10:15:47Z",
      to: "2026-11-09T11:20:30Z",
    });

    cleanup();
    const localOnChange = vi.fn();
    const expectedFrom = new Date(2026, 10, 9, 10, 15, 47)
      .toISOString()
      .replace(/\.\d{3}Z$/, "Z");
    render(
      <TimeRangePicker
        range={{
          from: "2026-11-09T10:15:45Z",
          to: "2026-11-10T11:20:30Z",
        }}
        field="lastEventAt"
        timeZone="local"
        onRangeChange={localOnChange}
        onFieldChange={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /→/ }));
    fireEvent.change(
      within(activeEndpoint("Start")).getByLabelText("Start time"),
      { target: { value: "2026-11-09T10:15:47" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    expect(localOnChange).toHaveBeenCalledWith({
      from: expectedFrom,
      to: "2026-11-10T11:20:30Z",
    });
  });

  it("rejects an invalid calendar date in Absolute mode", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { onRangeChange } = renderPicker();
    openCustom();

    fireEvent.click(
      within(activeEndpoint("Start")).getByRole("radio", { name: "Absolute" }),
    );
    const input = within(activeEndpoint("Start")).getByLabelText("Start time");
    fireEvent.change(input, { target: { value: "2026-02-29T10:00:00" } });

    expect(screen.getByText("Enter a valid start time.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
    fireEvent.submit(input.closest("form")!);
    expect(onRangeChange).not.toHaveBeenCalled();
  });

  it("preserves now/w when untouched", () => {
    const { onRangeChange } = renderPicker({ from: "now/w", to: "now" });
    fireEvent.click(screen.getByRole("button", { name: "This week" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));

    expect(onRangeChange).toHaveBeenCalledWith({
      from: "now/w",
      to: "now",
    });
  });

  it("blocks an expired range on submit and shows the inline error", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { onRangeChange } = renderPicker({
      from: "now-1m",
      to: "2026-11-09T12:00:30Z",
    });

    fireEvent.click(screen.getByRole("button", { name: /ago/ }));
    const apply = screen.getByRole("button", { name: "Apply" });
    expect(apply).toBeEnabled();

    vi.setSystemTime(new Date("2026-11-09T12:02:00Z"));
    fireEvent.click(apply);

    expect(onRangeChange).not.toHaveBeenCalled();
    expect(
      screen.getByText("The end must be after the start."),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
  });

  it("keeps focus on an outside control clicked while custom editor is open", async () => {
    render(
      <div>
        <TimeRangePicker
          range={RANGE}
          field="lastEventAt"
          timeZone="utc"
          onRangeChange={vi.fn()}
          onFieldChange={vi.fn()}
        />
        <button type="button">Outside action</button>
      </div>,
    );

    openCustom();
    const outsideButton = screen.getByRole("button", {
      name: "Outside action",
    });
    const rangeTrigger = screen.getByRole("button", { name: "Last 24 hours" });

    fireEvent.pointerDown(outsideButton, { button: 0, pointerType: "mouse" });
    outsideButton.focus();
    fireEvent.click(outsideButton);

    await waitFor(() => {
      expect(
        screen.queryByRole("group", { name: "Endpoints" }),
      ).not.toBeInTheDocument();
    });
    expect(outsideButton).toHaveFocus();
    expect(rangeTrigger).not.toHaveFocus();
  });

  it("returns focus to the range trigger on Escape after opening from Quick menu", async () => {
    renderPicker();
    const rangeTrigger = screen.getByRole("button", { name: "Last 24 hours" });

    openQuick();
    fireEvent.click(
      screen.getByRole("button", { name: "Custom time range" }),
    );
    const dialog = await screen.findByRole("dialog");

    fireEvent.keyDown(dialog, { key: "Escape" });

    await waitFor(() => {
      expect(
        screen.queryByRole("group", { name: "Endpoints" }),
      ).not.toBeInTheDocument();
    });
    await waitFor(() => expect(rangeTrigger).toHaveFocus());
  });

  it("closes open Quick and Custom popovers when range changes or picker becomes disabled", () => {
    const { rerender } = render(
      <TimeRangePicker
        range={RANGE}
        field="lastEventAt"
        timeZone="utc"
        onRangeChange={vi.fn()}
        onFieldChange={vi.fn()}
      />,
    );

    openQuick();
    expect(
      screen.getByRole("group", { name: "Quick select" }),
    ).toBeInTheDocument();
    rerender(
      <TimeRangePicker
        range={{ from: "now-4h", to: "now" }}
        field="lastEventAt"
        timeZone="utc"
        onRangeChange={vi.fn()}
        onFieldChange={vi.fn()}
      />,
    );
    expect(
      screen.queryByRole("group", { name: "Quick select" }),
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Last 4 hours" }));
    expect(
      screen.getByRole("group", { name: "Endpoints" }),
    ).toBeInTheDocument();
    rerender(
      <TimeRangePicker
        range={{ from: "now-4h", to: "now" }}
        field="lastEventAt"
        timeZone="utc"
        isDisabled
        onRangeChange={vi.fn()}
        onFieldChange={vi.fn()}
      />,
    );
    expect(
      screen.queryByRole("group", { name: "Endpoints" }),
    ).not.toBeInTheDocument();
  });
});

describe("TimeRangePicker time field", () => {
  it("offers the four time fields", () => {
    const { onFieldChange } = renderPicker();

    const trigger = screen.getByRole("combobox", { name: "Time field" });
    fireEvent.pointerDown(trigger, { button: 0, pointerType: "mouse" });

    for (const label of ["Last event", "First event", "Created", "Closed"]) {
      expect(screen.getByRole("option", { name: label })).toBeInTheDocument();
    }

    fireEvent.click(screen.getByRole("option", { name: "Closed" }));
    expect(onFieldChange).toHaveBeenCalledWith("closedAt");
  });
});
