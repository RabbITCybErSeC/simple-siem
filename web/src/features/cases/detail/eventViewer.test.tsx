import "@testing-library/jest-dom/vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EventViewer, flattenOcsf } from "./EventViewer";
import type { TimelineEvidenceEntry } from "./types";

const AT = "2026-11-09T10:04:02Z";
const LATER_AT = "2026-11-09T10:06:00Z";
const NOW = new Date("2026-11-09T12:00:00Z");

const OCSF: Record<string, unknown> = {
  time: 1778493660000,
  class_uid: 3002,
  class_name: "Authentication",
  activity_id: 1,
  activity_name: "Logon",
  type_uid: 300201,
  severity_id: 1,
  status_id: 2,
  status: "Failure",
  user: { name: "jdoe" },
  dst_endpoint: { hostname: "web-01" },
  src_endpoint: { ip: "203.0.113.9" },
};

const ENTRY: TimelineEvidenceEntry = {
  id: "tl_1",
  kind: "EVIDENCE",
  at: AT,
  alertId: "alert_9",
  sourceId: "evt-123",
  ocsf: OCSF,
};

function entryAt(
  id: string,
  at: string,
  ocsf: Record<string, unknown>,
): TimelineEvidenceEntry {
  return { ...ENTRY, id, at, ocsf };
}

function renderViewer(
  entries: TimelineEvidenceEntry[],
  onCopy: (value: string) => Promise<boolean> = async () => true,
) {
  return render(
    <EventViewer
      entries={entries}
      timeZone="utc"
      now={NOW}
      onCopy={onCopy}
    />,
  );
}

function rowAt(container: HTMLElement, at: string): HTMLElement {
  const time = container.querySelector(`time[datetime="${at}"]`);
  const row = time?.closest("tr") ?? null;
  if (row === null) {
    throw new Error(`no evidence row with time ${at}`);
  }
  return row;
}

function showFieldsButton(row: HTMLElement): HTMLElement {
  return within(row).getByRole("button", { name: /^Show fields for / });
}

function detailRow(row: HTMLElement): HTMLElement {
  const id = showFieldsButton(row).getAttribute("aria-controls");
  if (id === null) {
    throw new Error("the button has no aria-controls");
  }
  const detail = document.getElementById(id);
  if (detail === null) {
    throw new Error(`no detail row with id ${id}`);
  }
  return detail;
}

it("keeps one evidence region when two events are expanded", () => {
  const { container } = renderViewer([
    entryAt("tl_1", AT, OCSF),
    entryAt("tl_2", LATER_AT, OCSF),
  ]);
  fireEvent.click(showFieldsButton(rowAt(container, AT)));
  fireEvent.click(showFieldsButton(rowAt(container, LATER_AT)));

  expect(
    screen.queryByRole("region", { name: "Event fields" }),
  ).not.toBeInTheDocument();
  expect(screen.getAllByRole("region")).toHaveLength(1);
  expect(
    screen.getByRole("region", { name: "Evidence events" }),
  ).toBeInTheDocument();
});

function fieldPaths(detail: HTMLElement): string[] {
  return Array.from(detail.querySelectorAll("th[scope='row']")).map(
    (cell) => cell.textContent ?? "",
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("flattenOcsf", () => {
  it("flattens nested objects and arrays to dotted paths in JSON order", () => {
    expect(
      flattenOcsf({
        user: { name: "jdoe" },
        dst_endpoint: { hostname: "web-01" },
        tags: ["phish", "urgent"],
        empty: {},
        emptyList: [],
        none: null,
        objects: [{ c: 1 }],
      }),
    ).toEqual([
      { path: "user.name", value: "jdoe" },
      { path: "dst_endpoint.hostname", value: "web-01" },
      { path: "tags[0]", value: "phish" },
      { path: "tags[1]", value: "urgent" },
      { path: "none", value: "null" },
      { path: "objects[0].c", value: "1" },
    ]);
  });
});

describe("EventViewer", () => {
  it("shows the documented columns and a dash for missing values", () => {
    const bare = entryAt("tl_2", LATER_AT, {});
    const { container } = renderViewer([ENTRY, bare]);

    const table = screen.getByRole("table", { name: "Evidence events" });
    expect(
      within(table)
        .getAllByRole("columnheader")
        .map((header) => header.textContent),
    ).toEqual(["Time", "User", "Host", "Status", "Source IP"]);

    const row = rowAt(container, AT);
    expect(within(row).getByText("jdoe")).toHaveClass("font-mono");
    expect(within(row).getByText("web-01")).toHaveClass("font-mono");
    expect(within(row).getByText("Failure")).toHaveClass("font-mono");
    expect(within(row).getByText("203.0.113.9")).toHaveClass("font-mono");

    const time = row.querySelector(`time[datetime="${AT}"]`);
    expect(time).not.toBeNull();
    expect(time).toHaveAttribute("title");
    expect(showFieldsButton(row)).toHaveAccessibleName(/^Show fields for /);

    const missing = within(rowAt(container, LATER_AT)).getAllByRole("cell");
    expect(missing).toHaveLength(5);
    expect(missing.slice(1).map((cell) => cell.textContent)).toEqual([
      "—",
      "—",
      "—",
      "—",
    ]);
  });

  it("extracts OCSF authentication summary columns and their fallbacks", () => {
    const sshLogin = entryAt("tl_ssh", AT, {
      class_uid: 3002,
      activity_id: 1,
      type_uid: 300201,
      status: "Failure",
      user: { name: "alice" },
      dst_endpoint: { hostname: "bastion-01" },
      src_endpoint: { ip: "203.0.113.9" },
    });
    const windowsLogon = entryAt("tl_win", LATER_AT, {
      class_uid: 3002,
      activity_id: 1,
      type_uid: 300201,
      activity_name: "Logon",
      actor: { user: { name: "bob" } },
      src_endpoint: { hostname: "dc-01", ip: "192.0.2.55" },
    });
    const { container } = renderViewer([sshLogin, windowsLogon]);

    const sshCells = within(rowAt(container, AT))
      .getAllByRole("cell")
      .slice(1)
      .map((cell) => cell.textContent);
    expect(sshCells).toEqual(["alice", "bastion-01", "Failure", "203.0.113.9"]);

    const winCells = within(rowAt(container, LATER_AT))
      .getAllByRole("cell")
      .slice(1)
      .map((cell) => cell.textContent);
    expect(winCells).toEqual(["bob", "dc-01", "Logon", "192.0.2.55"]);
  });

  it("keeps the time, alert, and source id for an event no longer cached", () => {
    const uncached: TimelineEvidenceEntry = {
      ...ENTRY,
      id: "tl_uncached",
      at: LATER_AT,
      sourceId: "evt-uncached",
      ocsf: null,
    };
    const { container } = renderViewer([uncached]);
    const row = rowAt(container, LATER_AT);

    expect(
      within(row).getByText("Event no longer cached"),
    ).toBeInTheDocument();
    expect(row).toHaveTextContent("alert_9");
    expect(row).toHaveTextContent("evt-uncached");
    expect(row.querySelector(`time[datetime="${LATER_AT}"]`)).not.toBeNull();
    expect(within(row).queryAllByRole("button")).toHaveLength(0);
  });

  it("expands and collapses rows and keeps expanded entries by id", () => {
    const later = entryAt("tl_2", LATER_AT, { user: { name: "other" } });
    const onCopy = vi.fn(async () => true);
    const { container, rerender } = renderViewer([ENTRY], onCopy);

    const toggle = showFieldsButton(rowAt(container, AT));
    expect(toggle).toHaveAttribute("aria-expanded", "false");

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(fieldPaths(detailRow(rowAt(container, AT)))).toEqual([
      "time",
      "class_uid",
      "class_name",
      "activity_id",
      "activity_name",
      "type_uid",
      "severity_id",
      "status_id",
      "status",
      "user.name",
      "dst_endpoint.hostname",
      "src_endpoint.ip",
    ]);

    rerender(
      <EventViewer
        entries={[ENTRY, later]}
        timeZone="utc"
        now={NOW}
        onCopy={onCopy}
      />,
    );
    expect(showFieldsButton(rowAt(container, AT))).toHaveAttribute(
      "aria-expanded",
      "true",
    );
    expect(
      within(detailRow(rowAt(container, AT))).getByRole("rowheader", {
        name: "user.name",
      }),
    ).toBeInTheDocument();
    expect(showFieldsButton(rowAt(container, LATER_AT))).toHaveAttribute(
      "aria-expanded",
      "false",
    );

    fireEvent.click(showFieldsButton(rowAt(container, AT)));
    expect(showFieldsButton(rowAt(container, AT))).toHaveAttribute(
      "aria-expanded",
      "false",
    );
    expect(document.querySelector('[id^="event-fields-"]')).toBeNull();
  });

  it("copies each field value with one button per field and reports it", async () => {
    const onCopy = vi.fn(async () => true);
    const { container } = renderViewer([ENTRY], onCopy);

    fireEvent.click(showFieldsButton(rowAt(container, AT)));
    const detail = detailRow(rowAt(container, AT));
    const copyButtons = within(detail).getAllByRole("button", {
      name: /^Copy /,
    });
    expect(copyButtons).toHaveLength(flattenOcsf(OCSF).length);

    fireEvent.click(
      within(detail).getByRole("button", {
        name: "Copy user.name",
      }),
    );
    await waitFor(() => {
      expect(onCopy).toHaveBeenCalledWith("jdoe");
    });

    const status = screen.getByRole("status");
    await waitFor(() => {
      expect(status).toHaveTextContent("Copied");
    });

    onCopy.mockResolvedValueOnce(false);
    fireEvent.click(
      within(detail).getByRole("button", { name: "Copy status" }),
    );
    await waitFor(() => {
      expect(status).toHaveTextContent("Could not copy");
    });
  });

  it("shows the raw OCSF JSON in a pre", () => {
    const { container } = renderViewer([ENTRY]);
    fireEvent.click(showFieldsButton(rowAt(container, AT)));

    const detail = detailRow(rowAt(container, AT));
    const raw = within(detail).getByRole("button", { name: "Raw JSON" });
    expect(raw).toHaveAttribute("aria-expanded", "false");

    fireEvent.click(raw);
    expect(raw).toHaveAttribute("aria-expanded", "true");

    const id = raw.getAttribute("aria-controls");
    const pre = id === null ? null : document.getElementById(id);
    expect(pre?.tagName).toBe("PRE");
    expect(pre?.textContent).toBe(JSON.stringify(OCSF, null, 2));
  });

  it("renders a markup value as text without creating an element", () => {
    const markup = "<img src=x onerror=alert(1)>";
    const { container } = renderViewer([
      entryAt("tl_markup", AT, { dst_endpoint: { hostname: markup } }),
    ]);

    const row = rowAt(container, AT);
    expect(within(row).getByText(markup)).toBeInTheDocument();

    fireEvent.click(showFieldsButton(row));
    expect(within(detailRow(row)).getByText(markup)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });
});
