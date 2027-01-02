import "@testing-library/jest-dom/vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";
import { routes } from "../../../App";
import { writeTimeZone } from "../../shell/timeZone";
import type { CaseSummary } from "../types";
import type {
  AlertSummary,
  CaseDetail,
  TimelineActivityEntry,
  TimelineEntry,
  TimelineEvidenceEntry,
} from "./types";

type FetchFunction = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

interface RequestLog {
  method: string;
  path: string;
  search: URLSearchParams;
  body: unknown;
}

interface Responders {
  me?: () => Response | Promise<Response>;
  detail?: () => Response | Promise<Response>;
  alerts?: (search: URLSearchParams) => Response | Promise<Response>;
  timeline?: (search: URLSearchParams) => Response | Promise<Response>;
  assign?: (body: unknown) => Response | Promise<Response>;
}

interface RenderDetailResult {
  api: {
    requests: RequestLog[];
    requestsFor: (path: string) => RequestLog[];
  };
  router: ReturnType<typeof createMemoryRouter>;
  queryClient: QueryClient;
}

const USER = {
  id: "user_1",
  email: "analyst@example.test",
  displayName: "Alice Analyst",
  roles: ["ANALYST"],
  permissions: ["alert:read", "case:close", "case:read", "case:write"],
};

const SUMMARY: CaseSummary = {
  id: "case_312",
  caseNumber: 312,
  title: "Brute force → success",
  status: "OPEN",
  severity: "HIGH",
  outcome: null,
  closureReason: null,
  assignee: null,
  firstEventAt: "2026-11-09T08:00:00Z",
  lastEventAt: "2026-11-09T11:00:00Z",
  createdAt: "2026-11-09T07:30:00Z",
  lastActivityAt: "2026-11-09T11:30:00Z",
  closedAt: null,
  version: 3,
};

const MARKUP_CONCLUSION =
  "Authorized pentest by RedTeam.\n<img src=x onerror=alert(1)>";

const ALICE = { id: "user_1", displayName: "Alice Analyst" };
const BOB = { id: "user_2", displayName: "Bob Responder" };

function makeDetail(partial: Partial<CaseDetail> = {}): CaseDetail {
  return {
    ...SUMMARY,
    closedBy: null,
    conclusion: null,
    alertCount: 3,
    linkedCases: [],
    mergedInto: null,
    ...partial,
  };
}

const CLOSED_DETAIL = makeDetail({
  status: "CLOSED",
  outcome: "ACCEPTED",
  closureReason: "AUTHORIZED_ACTIVITY",
  closedAt: "2026-11-09T11:45:00Z",
  closedBy: BOB,
  conclusion: MARKUP_CONCLUSION,
  linkedCases: [
    {
      id: "case_12",
      caseNumber: 12,
      title: "Earlier login",
      status: "CLOSED",
    },
  ],
});

function makeAlert(partial: Partial<AlertSummary>): AlertSummary {
  return {
    id: "alert_1",
    title: "Brute force",
    severity: "HIGH",
    status: "CLOSED",
    detectionId: "det_brute_force",
    detectionVersion: "0.1.0",
    evidenceCount: 12,
    occurrenceCount: 3,
    firstEventAt: "2026-11-09T08:05:00Z",
    lastEventAt: "2026-11-09T09:00:00Z",
    outcome: "MALICIOUS",
    closureReason: "CONFIRMED_THREAT",
    ...partial,
  };
}

const ALERTS: AlertSummary[] = [
  makeAlert({ id: "alert_1", title: "Brute force" }),
  makeAlert({
    id: "alert_2",
    title: "Impossible travel",
    severity: "LOW",
    detectionId: "det_impossible_travel",
    outcome: "ACCEPTED",
    closureReason: "FALSE_POSITIVE",
    firstEventAt: "2026-11-09T09:10:00Z",
    lastEventAt: "2026-11-09T09:30:00Z",
  }),
  makeAlert({ id: "alert_3", title: "Malware beacon" }),
];

const ASSIGNED: TimelineActivityEntry = {
  id: "tl_assigned",
  kind: "ACTIVITY",
  at: "2026-11-09T10:00:00Z",
  actor: { id: "user_1", displayName: "Alice Analyst" },
  action: "ASSIGNED",
  details: { assignee: BOB },
};

const EVIDENCE_A: TimelineEvidenceEntry = {
  id: "tl_ev_a",
  kind: "EVIDENCE",
  at: "2026-11-09T10:04:00Z",
  alertId: "alert_1",
  sourceId: "evt-a",
  ocsf: {
    class_uid: 3002,
    class_name: "Authentication",
    activity_id: 1,
    activity_name: "Logon",
    type_uid: 300201,
    severity_id: 1,
    status_id: 2,
    status: "Failure",
    user: { name: "evt-user-a" },
    dst_endpoint: { hostname: "WS-014" },
    src_endpoint: { ip: "10.12.4.18" },
  },
};

const EVIDENCE_B: TimelineEvidenceEntry = {
  id: "tl_ev_b",
  kind: "EVIDENCE",
  at: "2026-11-09T10:06:00Z",
  alertId: "alert_2",
  sourceId: "evt-b",
  ocsf: {
    class_uid: 3002,
    class_name: "Authentication",
    activity_id: 2,
    activity_name: "Logoff",
    type_uid: 300202,
    severity_id: 1,
    status_id: 1,
    status: "Success",
    user: { name: "evt-user-b" },
    dst_endpoint: { hostname: "WS-027" },
    src_endpoint: { ip: "10.12.4.33" },
  },
};

const STATUS_CHANGED: TimelineActivityEntry = {
  id: "tl_status",
  kind: "ACTIVITY",
  at: "2026-11-09T10:10:00Z",
  actor: { id: "user_1", displayName: "Alice Analyst" },
  action: "STATUS_CHANGED",
  details: { from: "OPEN", to: "IN_PROGRESS" },
};

const TIMELINE: TimelineEntry[] = [
  STATUS_CHANGED,
  EVIDENCE_B,
  ASSIGNED,
  EVIDENCE_A,
];

const ACTIVITY: TimelineActivityEntry[] = [
  {
    id: "tl_created",
    kind: "ACTIVITY",
    at: "2026-11-09T07:30:00Z",
    actor: null,
    action: "CASE_CREATED",
    details: {},
  },
  {
    id: "tl_alert",
    kind: "ACTIVITY",
    at: "2026-11-09T07:40:00Z",
    actor: null,
    action: "ALERT_ADDED",
    details: { alertId: "alert_1" },
  },
  ASSIGNED,
  {
    id: "tl_unassigned",
    kind: "ACTIVITY",
    at: "2026-11-09T10:20:00Z",
    actor: null,
    action: "UNASSIGNED",
    details: {},
  },
  STATUS_CHANGED,
  {
    id: "tl_closed",
    kind: "ACTIVITY",
    at: "2026-11-09T11:45:00Z",
    actor: BOB,
    action: "CLOSED",
    details: { outcome: "ACCEPTED", closureReason: "AUTHORIZED_ACTIVITY" },
  },
  {
    id: "tl_recurrence",
    kind: "ACTIVITY",
    at: "2026-11-09T11:50:00Z",
    actor: null,
    action: "RECURRENCE_LINKED",
    details: { caseId: "case_9", caseNumber: 9 },
  },
  {
    id: "tl_unknown",
    kind: "ACTIVITY",
    at: "2026-11-09T11:55:00Z",
    actor: { id: "user_3", displayName: "Carol Console" },
    action: "FOOBAR",
    details: {},
  },
];

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function listResponse(data: CaseSummary[]): Response {
  return jsonResponse({ data, pagination: { limit: 50, nextCursor: null } });
}

const COUNTS = {
  status: { OPEN: 42, IN_PROGRESS: 7, CLOSED: 1000, ALL: 1000 },
  scope: { mine: 5, unassigned: 12, all: 49 },
  cap: 1000,
};

const HISTOGRAM = {
  interval: "1h",
  buckets: [
    { start: "2026-11-09T10:00:00Z", counts: { HIGH: 1, MEDIUM: 2, LOW: 3 } },
  ],
};

function stubApi(responders: Responders = {}): RenderDetailResult["api"] {
  const requests: RequestLog[] = [];

  vi.stubGlobal(
    "fetch",
    vi.fn<FetchFunction>(async (input, init) => {
      const url = new URL(input.toString(), "http://localhost");
      if (url.pathname === "/api/v1/me") {
        return (responders.me ?? (() => jsonResponse(USER)))();
      }

      const method = init?.method ?? "GET";
      const body =
        init?.body === undefined ? undefined : JSON.parse(String(init.body));
      requests.push({
        method,
        path: url.pathname,
        search: url.searchParams,
        body,
      });

      if (url.pathname === "/api/v1/cases") {
        return listResponse([SUMMARY]);
      }
      if (url.pathname === "/api/v1/cases/counts") {
        return jsonResponse(COUNTS);
      }
      if (url.pathname === "/api/v1/cases/histogram") {
        return jsonResponse(HISTOGRAM);
      }
      if (method === "PATCH" && url.pathname === "/api/v1/cases/case_312") {
        return (responders.assign ?? (() => jsonResponse(makeDetail())))(body);
      }
      if (url.pathname === "/api/v1/cases/312") {
        return (responders.detail ?? (() => jsonResponse(makeDetail())))();
      }
      if (url.pathname === "/api/v1/cases/case_312/alerts") {
        return (responders.alerts ?? (() => emptyPage()))(url.searchParams);
      }
      if (url.pathname === "/api/v1/cases/case_312/timeline") {
        return (responders.timeline ?? (() => emptyPage()))(url.searchParams);
      }

      throw new Error(`unexpected request ${url.pathname}`);
    }),
  );

  return {
    requests,
    requestsFor: (path: string) =>
      requests.filter((request) => request.path === path),
  };
}

function emptyPage(): Response {
  return jsonResponse({ data: [], pagination: { limit: 50, nextCursor: null } });
}

function renderDetail(
  initialPath = "/cases/312?scope=all",
  responders: Responders = {},
): RenderDetailResult {
  const api = stubApi(responders);
  const router = createMemoryRouter(routes, { initialEntries: [initialPath] });
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );

  return { api, router, queryClient };
}

function detailRegion(): HTMLElement {
  return screen.getByRole("region", { name: "Case #312" });
}

function descriptionValue(term: string): HTMLElement {
  const dt = screen.getByText(term, { selector: "dt" });
  const dd = dt.nextElementSibling;
  if (!(dd instanceof HTMLElement)) {
    throw new Error(`no value for ${term}`);
  }
  return dd;
}

function timelineEntries(search: URLSearchParams): TimelineEntry[] {
  return search.get("kind") === "ACTIVITY" ? ACTIVITY : TIMELINE;
}

function pageResponse<T>(data: T[], nextCursor: string | null = null): Response {
  return jsonResponse({
    data,
    pagination: { limit: 50, nextCursor },
  });
}

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  Element.prototype.scrollIntoView = vi.fn();
  HTMLElement.prototype.hasPointerCapture = vi.fn(() => false);
  HTMLElement.prototype.setPointerCapture = vi.fn();
  HTMLElement.prototype.releasePointerCapture = vi.fn();
  window.localStorage.clear();
  writeTimeZone("local");
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  Reflect.deleteProperty(navigator, "clipboard");
  window.history.replaceState({}, "", "/");
  window.localStorage.clear();
});

function stubClipboard(writeText?: (text: string) => Promise<void>): Mock | undefined {
  if (writeText === undefined) {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: undefined,
    });
    return undefined;
  }

  const clipboard = vi.fn(writeText);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: clipboard },
  });
  return clipboard;
}

describe("case overview", () => {
  it("lists the summary fields and renders the conclusion as text", async () => {
    renderDetail("/cases/312?scope=all", {
      detail: () => jsonResponse(CLOSED_DETAIL),
    });

    await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });

    expect(descriptionValue("Title")).toHaveTextContent(
      "Brute force → success",
    );
    expect(descriptionValue("Status")).toHaveTextContent("Closed");
    expect(descriptionValue("Severity")).toHaveTextContent("HIGH");
    expect(descriptionValue("Assignee")).toHaveTextContent("Unassigned");
    expect(descriptionValue("Created").querySelector("time")).toHaveAttribute(
      "datetime",
      "2026-11-09T07:30:00Z",
    );
    expect(
      descriptionValue("First event").querySelector("time"),
    ).toHaveAttribute("datetime", "2026-11-09T08:00:00Z");
    expect(descriptionValue("Last event").querySelector("time")).toHaveAttribute(
      "datetime",
      "2026-11-09T11:00:00Z",
    );
    expect(descriptionValue("Closed by")).toHaveTextContent("Bob Responder");
    expect(descriptionValue("Outcome")).toHaveTextContent("Accepted");
    expect(descriptionValue("Closure reason")).toHaveTextContent(
      "Authorized activity",
    );

    const conclusion = descriptionValue("Conclusion");
    expect(conclusion.textContent).toBe(MARKUP_CONCLUSION);
    expect(conclusion.querySelector("p")).toHaveClass("whitespace-pre-wrap");
    expect(detailRegion().querySelector("img")).toBeNull();

    const linked = within(descriptionValue("Linked cases")).getByRole("link", {
      name: "#12 Earlier login",
    });
    expect(linked).toHaveAttribute("href", "/cases/12?scope=all");
  });
});

describe("header actions", () => {
  it("shows the page controls as icons", async () => {
    renderDetail();

    const toggle = await screen.findByRole("button", {
      name: "Toggle full page",
    });
    const close = screen.getByRole("button", { name: "Close case detail" });

    for (const button of [toggle, close]) {
      expect(button.querySelector("svg")).not.toBeNull();
      expect(button).not.toHaveTextContent("⤢");
      expect(button).not.toHaveTextContent("×");
    }
  });
});

describe("case alerts", () => {
  it("shows a busy skeleton while the alerts load", async () => {
    renderDetail("/cases/312?scope=all&view=alerts", {
      alerts: () => new Promise<Response>(() => {}),
    });
    const region = await screen.findByRole("region", { name: "Case #312" });

    const loading = await within(region).findByText("Loading alerts…");
    expect(loading).toHaveClass("sr-only");
    expect(loading.closest('[aria-busy="true"]')).not.toBeNull();
  });

  it("shows an empty message without an alert role", async () => {
    renderDetail("/cases/312?scope=all&view=alerts");
    const region = await screen.findByRole("region", { name: "Case #312" });

    expect(await within(region).findByText("No alerts.")).toBeInTheDocument();
    expect(within(region).queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows the alerts table and loads the next page", async () => {
    renderDetail("/cases/312?scope=all&view=alerts", {
      alerts: (search) =>
        search.get("cursor") === "next-alerts"
          ? pageResponse([ALERTS[2]])
          : pageResponse([ALERTS[0], ALERTS[1]], "next-alerts"),
    });

    const region = await screen.findByRole("region", { name: "Case #312" });
    const table = await within(region).findByRole("table", { name: "Alerts" });

    expect(
      within(table)
        .getAllByRole("columnheader")
        .map((header) => header.textContent),
    ).toEqual([
      "Title",
      "Severity",
      "Detection",
      "Evidence",
      "Occurrences",
      "First event",
      "Last event",
      "Disposition",
    ]);

    const firstRow = within(table).getByText("Brute force").closest("tr");
    if (firstRow === null) {
      throw new Error("the alert has no row");
    }
    expect(within(firstRow).getByText("HIGH")).toBeInTheDocument();
    expect(within(firstRow).getByText("det_brute_force")).toBeInTheDocument();
    expect(within(firstRow).getByText("0.1.0")).toBeInTheDocument();
    expect(within(firstRow).getByText("12")).toBeInTheDocument();
    expect(within(firstRow).getByText("3")).toBeInTheDocument();
    expect(
      within(firstRow).getByText("Malicious, Confirmed threat"),
    ).toBeInTheDocument();

    fireEvent.click(within(region).getByRole("button", { name: "Load more" }));

    expect(
      await within(table).findByText("Malware beacon"),
    ).toBeInTheDocument();
    expect(
      within(region).queryByRole("button", { name: "Load more" }),
    ).not.toBeInTheDocument();
  });
});

describe("case timeline", () => {
  it("shows a retry alert when the timeline fails", async () => {
    let calls = 0;
    renderDetail("/cases/312?scope=all&view=timeline", {
      timeline: () => {
        calls += 1;
        return errorResponse(500, "INTERNAL_ERROR", "boom");
      },
    });
    const region = await screen.findByRole("region", { name: "Case #312" });

    const alert = await within(region).findByRole("alert");
    expect(alert).toHaveTextContent("Could not load the case timeline.");
    const before = calls;
    fireEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(calls).toBeGreaterThan(before));
  });

  it("shows evidence and activity in ascending order with the event viewer", async () => {
    renderDetail("/cases/312?scope=all&view=timeline", {
      timeline: (search) => pageResponse(timelineEntries(search)),
    });

    const region = await screen.findByRole("region", { name: "Case #312" });
    const list = await within(region).findByRole("list", {
      name: "Timeline",
    });
    const text = list.textContent ?? "";

    const assigned = text.indexOf(
      "Alice Analyst assigned the case to Bob Responder",
    );
    const firstEvidence = text.indexOf("evt-user-a");
    const secondEvidence = text.indexOf("evt-user-b");
    const status = text.indexOf("Status changed from Open to In progress");
    expect(assigned).toBeGreaterThanOrEqual(0);
    expect(assigned).toBeLessThan(firstEvidence);
    expect(firstEvidence).toBeLessThan(secondEvidence);
    expect(secondEvidence).toBeLessThan(status);

    expect(
      within(region).getByRole("table", { name: "Evidence events" }),
    ).toBeInTheDocument();
  });

  it("loads more timeline entries on the cursor", async () => {
    const later: TimelineActivityEntry = {
      ...STATUS_CHANGED,
      id: "tl_later",
      at: "2026-11-09T11:00:00Z",
      action: "CASE_CREATED",
      details: {},
      actor: null,
    };
    renderDetail("/cases/312?scope=all&view=timeline", {
      timeline: (search) =>
        search.get("cursor") === "next-timeline"
          ? pageResponse([later])
          : pageResponse([EVIDENCE_A, ASSIGNED], "next-timeline"),
    });

    const region = await screen.findByRole("region", { name: "Case #312" });
    await within(region).findByText("evt-user-a");

    fireEvent.click(within(region).getByRole("button", { name: "Load more" }));

    expect(await within(region).findByText("Case created")).toBeInTheDocument();
  });
});

describe("case activity", () => {
  it("requests activity only and shows a sentence per action", async () => {
    renderDetail("/cases/312?scope=all&view=activity", {
      timeline: (search) => pageResponse(timelineEntries(search)),
    });

    const region = await screen.findByRole("region", { name: "Case #312" });
    const list = await within(region).findByRole("list", { name: "Activity" });

    expect(within(list).getByText("Case created")).toBeInTheDocument();
    expect(within(list).getByText("Alert added")).toBeInTheDocument();
    expect(
      within(list).getByText(
        "Alice Analyst assigned the case to Bob Responder",
      ),
    ).toBeInTheDocument();
    expect(within(list).getByText("System unassigned the case")).toBeInTheDocument();
    expect(
      within(list).getByText("Status changed from Open to In progress"),
    ).toBeInTheDocument();
    expect(
      within(list).getByText("Closed as Accepted: Authorized activity"),
    ).toBeInTheDocument();
    expect(
      within(list).getByText("Linked to recurrence #9"),
    ).toBeInTheDocument();
    expect(within(list).getByText("Activity: FOOBAR")).toBeInTheDocument();
    expect(
      list.querySelector('time[datetime="2026-11-09T10:00:00Z"]'),
    ).not.toBeNull();
  });
});

describe("case detail errors", () => {
  it("says the analyst has no permission to view a forbidden case", async () => {
    renderDetail("/cases/312?scope=all", {
      detail: () =>
        jsonResponse(
          { error: { code: "FORBIDDEN", message: "No", details: {} } },
          403,
        ),
    });

    expect(
      await screen.findByText("You do not have permission to view this case."),
    ).toBeInTheDocument();
  });

  it("clears protected detail and ignores a late response after access loss", async () => {
    let detailCalls = 0;
    let releaseLateDetail: ((response: Response) => void) | undefined;
    const lateDetail = new Promise<Response>((resolve) => {
      releaseLateDetail = resolve;
    });
    const { queryClient } = renderDetail("/cases/312?scope=all", {
      detail: () => {
        detailCalls += 1;
        return detailCalls === 1 ? jsonResponse(makeDetail()) : lateDetail;
      },
      alerts: () => errorResponse(404, "NOT_FOUND", "Not found"),
    });

    await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    void queryClient.invalidateQueries({ queryKey: ["case", 312] });
    await waitFor(() => {
      expect(detailCalls).toBe(2);
    });

    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alerts 3" }));

    const region = detailRegion();
    await waitFor(() => {
      expect(
        within(region).queryByText("Brute force → success"),
      ).not.toBeInTheDocument();
    });
    expect(
      within(region).queryByRole("button", { name: "Assign to me" }),
    ).not.toBeInTheDocument();
    expect(
      within(region).queryByRole("button", { name: "Close case" }),
    ).not.toBeInTheDocument();

    await act(async () => {
      releaseLateDetail?.(jsonResponse(makeDetail()));
      await Promise.resolve();
    });
    expect(
      within(region).queryByText("Brute force → success"),
    ).not.toBeInTheDocument();
    expect(
      within(region).queryByRole("button", { name: "Close case" }),
    ).not.toBeInTheDocument();
    expect(
      await within(region).findByText("You no longer have access to this case."),
    ).toBeInTheDocument();
  });

  it("keeps readable case metadata when an alert-only denial overlaps a detail refresh", async () => {
    let detailCalls = 0;
    let releaseDetail: ((response: Response) => void) | undefined;
    const pendingDetail = new Promise<Response>((resolve) => {
      releaseDetail = resolve;
    });
    const { queryClient } = renderDetail("/cases/312?scope=all", {
      detail: () => {
        detailCalls += 1;
        return detailCalls === 1 ? jsonResponse(makeDetail()) : pendingDetail;
      },
      alerts: () => errorResponse(403, "FORBIDDEN", "No alert access"),
    });

    await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    void queryClient.invalidateQueries({ queryKey: ["case", 312] });
    await waitFor(() => {
      expect(detailCalls).toBe(2);
    });

    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alerts 3" }));
    expect(
      await screen.findByText(
        "You do not have permission to view the case alerts.",
      ),
    ).toBeInTheDocument();

    await act(async () => {
      releaseDetail?.(jsonResponse(makeDetail()));
      await Promise.resolve();
    });

    expect(
      await screen.findByRole("heading", {
        name: "#312 Brute force → success",
        level: 2,
      }),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("You no longer have access to this case."),
    ).not.toBeInTheDocument();
  });

  it("clears alert caches on an alert-only denial and keeps queue caches", async () => {
    let alertsDenied = false;
    const { queryClient } = renderDetail("/cases/312?scope=all&view=alerts", {
      detail: () => jsonResponse(makeDetail()),
      alerts: () =>
        alertsDenied
          ? errorResponse(403, "FORBIDDEN", "No alert access")
          : pageResponse([ALERTS[0]]),
      timeline: () => pageResponse([EVIDENCE_A]),
    });

    await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    await screen.findByText("Brute force");
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Timeline" }));
    await screen.findByText("evt-user-a");
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alerts 3" }));
    await screen.findByText("Brute force");
    const queueKey = ["cases", "list", "inactive-tab"];
    const queueData = {
      pages: [
        {
          data: [SUMMARY],
          pagination: { limit: 50, nextCursor: null },
        },
      ],
      pageParams: [null],
    };
    queryClient.setQueryData(queueKey, queueData);

    alertsDenied = true;
    await act(async () => {
      await queryClient.invalidateQueries({
        queryKey: ["case", "case_312", "alerts"],
      });
    });

    await waitFor(() => {
      expect(
        queryClient.getQueryData(["case", "case_312", "alerts"]),
      ).toBeUndefined();
      expect(
        queryClient.getQueryData(["case", "case_312", "timeline", "all"]),
      ).toBeUndefined();
    });
    expect(queryClient.getQueryData(queueKey)).toEqual(queueData);
    expect(
      await screen.findByText(
        "You do not have permission to view the case alerts.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("table", { name: "Alerts" }),
    ).not.toBeInTheDocument();
  });

  it("hides an active timeline when an alert-only denial arrives from the alert list", async () => {
    let alertsDenied = false;
    const { queryClient } = renderDetail("/cases/312?scope=all&view=timeline", {
      detail: () => jsonResponse(makeDetail()),
      timeline: () => pageResponse([EVIDENCE_A]),
      alerts: () =>
        alertsDenied
          ? errorResponse(403, "FORBIDDEN", "No alert access")
          : pageResponse([ALERTS[0], ALERTS[1]]),
    });

    const region = await screen.findByRole("region", { name: "Case #312" });
    await within(region).findByText("evt-user-a");
    fireEvent.click(within(region).getByRole("button", { name: "Close case" }));
    await screen.findByRole("dialog", { name: "Close case #312" });
    await waitFor(() => {
      expect(
        queryClient.getQueryData(["case", "case_312", "alerts", "all"]),
      ).toBeDefined();
    });
    expect(
      queryClient
        .getQueryCache()
        .find({ queryKey: ["case", "case_312", "timeline", "all"] })
        ?.getObserversCount(),
    ).toBeGreaterThan(0);
    expect(
      queryClient
        .getQueryCache()
        .find({ queryKey: ["case", "case_312", "alerts", "all"] })
        ?.getObserversCount(),
    ).toBeGreaterThan(0);

    alertsDenied = true;
    await act(async () => {
      await queryClient.invalidateQueries({
        queryKey: ["case", "case_312", "alerts"],
      });
    });

    await waitFor(() => {
      expect(
        queryClient.getQueryData(["case", "case_312", "timeline", "all"]),
      ).toBeUndefined();
      expect(
        queryClient.getQueryData(["case", "case_312", "alerts", "all"]),
      ).toBeUndefined();
    });
    expect(
      await within(region).findByText(
        "You do not have permission to view the case timeline.",
      ),
    ).toBeInTheDocument();
    expect(within(region).queryByText("evt-user-a")).not.toBeInTheDocument();
  });

  it("removes cached alerts and timeline after detail access loss", async () => {
    let detailCalls = 0;
    const { queryClient } = renderDetail("/cases/312?scope=all&view=alerts", {
      detail: () => {
        detailCalls += 1;
        return detailCalls === 1
          ? jsonResponse(makeDetail())
          : errorResponse(404, "NOT_FOUND", "Not found");
      },
      alerts: () => pageResponse([ALERTS[0]]),
      timeline: () => pageResponse([EVIDENCE_A]),
    });

    await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    await screen.findByText("Brute force");
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Timeline" }));
    await screen.findByText("evt-user-a");
    expect(
      queryClient.getQueryData(["case", "case_312", "alerts"]),
    ).toBeDefined();
    expect(
      queryClient.getQueryData(["case", "case_312", "timeline", "all"]),
    ).toBeDefined();

    void queryClient.invalidateQueries({ queryKey: ["case", 312] });
    const region = detailRegion();
    await waitFor(() => {
      expect(
        within(region).queryByText("Brute force → success"),
      ).not.toBeInTheDocument();
    });
    await waitFor(() => {
      expect(
        queryClient.getQueryData(["case", "case_312", "alerts"]),
      ).toBeUndefined();
      expect(
        queryClient.getQueryData(["case", "case_312", "timeline", "all"]),
      ).toBeUndefined();
      expect(queryClient.getQueryData(["case", 312])).toBeUndefined();
    });
  });
});

function patchRequests(api: RenderDetailResult["api"]): RequestLog[] {
  return api
    .requestsFor("/api/v1/cases/case_312")
    .filter((request) => request.method === "PATCH");
}

function errorResponse(
  status: number,
  code: string,
  message: string,
): Response {
  return jsonResponse({ error: { code, message, details: {} } }, status);
}

describe("assign to me", () => {
  const MY_OPEN_CASE = makeDetail({
    status: "OPEN",
    assignee: ALICE,
    version: 1,
  });

  it("assigns from the header with the case version and my id", async () => {
    const { api } = renderDetail("/cases/312?scope=all", {
      detail: () => jsonResponse(makeDetail()),
      assign: () =>
        jsonResponse(
          makeDetail({
            status: "IN_PROGRESS",
            assignee: ALICE,
            version: 4,
          }),
        ),
    });

    fireEvent.click(
      await screen.findByRole("button", { name: "Assign to me" }),
    );

    expect(
      await screen.findByRole("button", { name: "Unassign" }),
    ).toBeInTheDocument();
    expect(patchRequests(api)).toHaveLength(1);
    expect(patchRequests(api)[0].body).toEqual({
      assigneeId: "user_1",
      version: 3,
    });
  });

  it("unassigns with null when the case is mine", async () => {
    const { api } = renderDetail("/cases/312?scope=all", {
      detail: () =>
        jsonResponse(
          makeDetail({
            status: "IN_PROGRESS",
            assignee: ALICE,
            version: 4,
          }),
        ),
      assign: () =>
        jsonResponse(
          makeDetail({
            status: "IN_PROGRESS",
            assignee: null,
            version: 5,
          }),
        ),
    });

    fireEvent.click(await screen.findByRole("button", { name: "Unassign" }));

    expect(
      await screen.findByRole("button", { name: "Assign to me" }),
    ).toBeInTheDocument();
    expect(patchRequests(api)[0].body).toEqual({
      assigneeId: null,
      version: 4,
    });
  });

  it("starts work on my open case with my id and the case version", async () => {
    const { api } = renderDetail("/cases/312?scope=all", {
      detail: () => jsonResponse(MY_OPEN_CASE),
      assign: () =>
        jsonResponse(
          makeDetail({ status: "IN_PROGRESS", assignee: ALICE, version: 2 }),
        ),
    });

    fireEvent.click(await screen.findByRole("button", { name: "Start work" }));

    await waitFor(() => {
      expect(patchRequests(api)).toHaveLength(1);
    });
    expect(patchRequests(api)[0].body).toEqual({
      assigneeId: ALICE.id,
      version: 1,
    });
    await waitFor(() => {
      expect(
        screen.queryByRole("button", { name: "Start work" }),
      ).not.toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Unassign" })).toBeInTheDocument();
  });

  it.each([
    {
      case: "another analyst's case",
      detail: makeDetail({ status: "OPEN", assignee: BOB, version: 1 }),
      header: "Assign to me",
    },
    {
      case: "an unassigned case",
      detail: makeDetail({ status: "OPEN", assignee: null, version: 1 }),
      header: "Assign to me",
    },
    {
      case: "my in-progress case",
      detail: makeDetail({ status: "IN_PROGRESS", assignee: ALICE, version: 2 }),
      header: "Unassign",
    },
  ])("offers no Start work on $case", async ({ detail, header }) => {
    renderDetail("/cases/312?scope=all", {
      detail: () => jsonResponse(detail),
    });

    await screen.findByRole("button", { name: header });
    expect(
      screen.queryByRole("button", { name: "Start work" }),
    ).not.toBeInTheDocument();
  });

  it("disables Start work and Unassign while assigning", async () => {
    renderDetail("/cases/312?scope=all", {
      detail: () => jsonResponse(MY_OPEN_CASE),
      assign: () => new Promise<Response>(() => undefined),
    });

    const startWork = await screen.findByRole("button", { name: "Start work" });
    fireEvent.click(startWork);

    await waitFor(() => {
      expect(startWork).toBeDisabled();
    });
    expect(screen.getByRole("button", { name: "Unassign" })).toBeDisabled();
  });

  it("assigns from the queue with a and merges the row", async () => {
    const { api } = renderDetail("/cases?scope=all", {
      assign: () =>
        jsonResponse(
          makeDetail({
            status: "IN_PROGRESS",
            assignee: ALICE,
            version: 4,
          }),
        ),
    });

    const table = await screen.findByRole("table", {
      name: "Cases: Open, All",
    });
    const cell = await within(table).findByText("#312");
    const row = cell.closest("tr");
    if (row === null) {
      throw new Error("no row for case 312");
    }
    row.focus();

    const before = {
      list: api.requestsFor("/api/v1/cases").length,
      counts: api.requestsFor("/api/v1/cases/counts").length,
      histogram: api.requestsFor("/api/v1/cases/histogram").length,
    };

    fireEvent.keyDown(row, { key: "a" });

    await waitFor(() => {
      expect(patchRequests(api)).toHaveLength(1);
    });
    expect(patchRequests(api)[0].body).toEqual({
      assigneeId: "user_1",
      version: 3,
    });

    await waitFor(() => {
      expect(within(row).getByText("Alice Analyst")).toBeInTheDocument();
    });
    expect(within(row).queryByText("Unassigned")).not.toBeInTheDocument();

    await waitFor(() => {
      expect(api.requestsFor("/api/v1/cases/counts").length).toBeGreaterThan(
        before.counts,
      );
      expect(
        api.requestsFor("/api/v1/cases/histogram").length,
      ).toBeGreaterThan(before.histogram);
    });
    expect(api.requestsFor("/api/v1/cases")).toHaveLength(before.list);
  });

  it("refreshes the activity list after assigning", async () => {
    const { api } = renderDetail("/cases/312?scope=all&view=activity", {
      timeline: (search) => pageResponse(timelineEntries(search)),
    });

    await screen.findByRole("list", { name: "Activity" });
    const before = api.requestsFor("/api/v1/cases/case_312/timeline").length;

    fireEvent.click(
      await screen.findByRole("button", { name: "Assign to me" }),
    );

    await waitFor(() => {
      expect(
        api.requestsFor("/api/v1/cases/case_312/timeline").length,
      ).toBeGreaterThan(before);
    });
  });

  it("offers a reload on a version conflict", async () => {
    const { api } = renderDetail("/cases/312?scope=all", {
      assign: () =>
        errorResponse(409, "VERSION_CONFLICT", "Version conflict"),
    });

    fireEvent.click(
      await screen.findByRole("button", { name: "Assign to me" }),
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("This case changed since you opened it.");
    const detailRequests = api.requestsFor("/api/v1/cases/312").length;

    fireEvent.click(within(alert).getByRole("button", { name: "Reload case" }));

    await waitFor(() => {
      expect(api.requestsFor("/api/v1/cases/312").length).toBe(
        detailRequests + 1,
      );
    });
  });

  it("says the case is closed on a state conflict", async () => {
    renderDetail("/cases/312?scope=all", {
      assign: () =>
        errorResponse(409, "STATE_CONFLICT", "State conflict"),
    });

    fireEvent.click(
      await screen.findByRole("button", { name: "Assign to me" }),
    );

    expect(
      await screen.findByRole("alert"),
    ).toHaveTextContent("This case is closed.");
  });

  it("says when assigning is forbidden", async () => {
    renderDetail("/cases/312?scope=all", {
      assign: () => errorResponse(403, "FORBIDDEN", "Forbidden"),
    });

    fireEvent.click(
      await screen.findByRole("button", { name: "Assign to me" }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "You do not have permission to assign this case.",
    );
  });

  it("says when the user cannot be assigned", async () => {
    renderDetail("/cases/312?scope=all", {
      assign: () => errorResponse(400, "VALIDATION_ERROR", "Inactive user"),
    });

    fireEvent.click(
      await screen.findByRole("button", { name: "Assign to me" }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This user cannot be assigned.",
    );
  });
});

describe("case commands", () => {
  it("copies the current view with absolute times", async () => {
    vi.useFakeTimers({
      shouldAdvanceTime: true,
      now: new Date("2026-11-09T12:00:00Z"),
    });
    const writeText = stubClipboard(async () => undefined);
    window.history.replaceState({}, "", "/cases/312?scope=all");
    renderDetail("/cases/312?scope=all");

    fireEvent.click(await screen.findByRole("button", { name: "Copy link" }));

    await waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });
    expect(writeText?.mock.calls[0][0]).toBe(
      `${window.location.origin}/cases/312?scope=all&from=2026-11-08T12:00:00Z&to=2026-11-09T12:00:00Z`,
    );
    expect(
      within(detailRegion()).getByRole("status"),
    ).toHaveTextContent("Link copied");
  });

  it("offers the link for copying when the clipboard is unavailable", async () => {
    vi.useFakeTimers({
      shouldAdvanceTime: true,
      now: new Date("2026-11-09T12:00:00Z"),
    });
    stubClipboard();
    window.history.replaceState({}, "", "/cases/312");
    renderDetail("/cases/312");

    fireEvent.click(await screen.findByRole("button", { name: "Copy link" }));

    const input = await screen.findByLabelText("Case link");
    expect(input).toHaveFocus();
    expect(input).toHaveValue(
      `${window.location.origin}/cases/312?from=2026-11-08T12:00:00Z&to=2026-11-09T12:00:00Z`,
    );
  });

  it("assigns from the palette command", async () => {
    const { api } = renderDetail("/cases/312?scope=all", {
      assign: () =>
        jsonResponse(
          makeDetail({
            status: "IN_PROGRESS",
            assignee: ALICE,
            version: 4,
          }),
        ),
    });
    await screen.findByRole("button", { name: "Assign to me" });

    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByPlaceholderText("Type a command…");
    fireEvent.change(input, { target: { value: "assign to me" } });
    fireEvent.keyDown(input, { key: "Enter" });

    await waitFor(() => {
      expect(patchRequests(api)).toHaveLength(1);
    });
    expect(patchRequests(api)[0].body).toEqual({
      assigneeId: "user_1",
      version: 3,
    });
  });

  it("closes the detail from the palette command", async () => {
    const { router } = renderDetail("/cases/312?scope=all");
    await screen.findByRole("button", { name: "Assign to me" });

    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByPlaceholderText("Type a command…");
    fireEvent.change(input, { target: { value: "close case detail" } });
    fireEvent.keyDown(input, { key: "Enter" });

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/cases");
    });
  });
});

async function openPalette(): Promise<HTMLElement> {
  fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
  return screen.findByPlaceholderText("Type a command…");
}

describe("review fixes: row assign and palette commands", () => {
  it("uses the detail cache version for the next row assign", async () => {
    const { api } = renderDetail("/cases?scope=all", {
      assign: () =>
        jsonResponse(
          makeDetail({
            status: "IN_PROGRESS",
            assignee: ALICE,
            version: 4,
          }),
        ),
    });
    const table = await screen.findByRole("table", {
      name: "Cases: Open, All",
    });
    const cell = await within(table).findByText("#312");
    const row = cell.closest("tr");
    if (row === null) {
      throw new Error("no row for case 312");
    }
    row.focus();

    fireEvent.keyDown(row, { key: "a" });
    await waitFor(() => {
      expect(patchRequests(api)).toHaveLength(1);
    });
    fireEvent.keyDown(row, { key: "a" });
    await waitFor(() => {
      expect(patchRequests(api)).toHaveLength(2);
    });

    expect(patchRequests(api)[1].body).toEqual({
      assigneeId: null,
      version: 4,
    });
  });

  it("ignores a while an assign for that case is pending", async () => {
    let release: ((response: Response) => void) | undefined;
    const { api } = renderDetail("/cases?scope=all", {
      assign: () =>
        new Promise<Response>((resolve) => {
          release = resolve;
        }),
    });
    const table = await screen.findByRole("table", {
      name: "Cases: Open, All",
    });
    const cell = await within(table).findByText("#312");
    const row = cell.closest("tr");
    if (row === null) {
      throw new Error("no row for case 312");
    }
    row.focus();

    fireEvent.keyDown(row, { key: "a" });
    fireEvent.keyDown(row, { key: "a" });

    await waitFor(() => {
      expect(patchRequests(api)).toHaveLength(1);
    });
    await act(async () => {
      release?.(
        jsonResponse(
          makeDetail({ status: "IN_PROGRESS", assignee: ALICE, version: 4 }),
        ),
      );
    });
    expect(patchRequests(api)).toHaveLength(1);
  });

  it("does not register assign or close for a closed case", async () => {
    renderDetail("/cases/312?scope=all", {
      detail: () => jsonResponse(CLOSED_DETAIL),
    });
    await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    const input = await openPalette();

    expect(screen.queryByText("Assign to me")).not.toBeInTheDocument();
    expect(screen.queryByText("Unassign")).not.toBeInTheDocument();
    expect(screen.queryByText("Close case…")).not.toBeInTheDocument();
    expect(screen.getByText("Close case detail")).toBeInTheDocument();
    expect(screen.getByText("Toggle full page")).toBeInTheDocument();
    expect(input).toBeInTheDocument();
  });

  it("registers detail commands while the case is loading", async () => {
    let release: ((response: Response) => void) | undefined;
    renderDetail("/cases/312?scope=all", {
      detail: () =>
        new Promise<Response>((resolve) => {
          release = resolve;
        }),
    });
    await screen.findByRole("heading", { name: "#312", level: 2 });
    const input = await openPalette();

    expect(screen.getByText("Close case detail")).toBeInTheDocument();
    expect(screen.getByText("Toggle full page")).toBeInTheDocument();
    expect(input).toBeInTheDocument();

    await act(async () => {
      release?.(jsonResponse(makeDetail()));
    });
  });

  it("registers detail commands when the case is not found", async () => {
    renderDetail("/cases/312?scope=all", {
      detail: () => errorResponse(404, "NOT_FOUND", "Not found"),
    });
    await screen.findByText("Case #312 was not found.");
    const input = await openPalette();

    expect(screen.getByText("Close case detail")).toBeInTheDocument();
    expect(screen.getByText("Toggle full page")).toBeInTheDocument();
    expect(screen.queryByText("Assign to me")).not.toBeInTheDocument();
    expect(screen.queryByText("Close case…")).not.toBeInTheDocument();
    expect(input).toBeInTheDocument();
  });
});

describe("read-only account actions", () => {
  it("hides write actions and palette commands without write or close permissions", async () => {
    renderDetail("/cases/312?scope=all", {
      me: () =>
        jsonResponse({
          ...USER,
          permissions: ["alert:read", "case:read"],
        }),
    });
    const heading = await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    const header = heading.closest("[data-case-header]");
    if (!(header instanceof HTMLElement)) {
      throw new Error("the heading is not inside the case header");
    }
    expect(
      within(header).queryByRole("button", { name: "Close case" }),
    ).toBeNull();
    expect(
      within(header).queryByRole("button", {
        name: /Assign|Unassign|Start work/,
      }),
    ).toBeNull();

    const input = await openPalette();
    expect(screen.queryByText("Assign to me")).not.toBeInTheDocument();
    expect(screen.queryByText("Close case…")).not.toBeInTheDocument();
    expect(screen.getByText("Close case detail")).toBeInTheDocument();
    expect(input).toBeInTheDocument();
  });
});

describe("pinned two-row header", () => {
  function headerOf(heading: HTMLElement): HTMLElement {
    const header = heading.closest("[data-case-header]");
    if (!(header instanceof HTMLElement)) {
      throw new Error("the heading is not inside the case header");
    }
    return header;
  }

  it("puts copy link, full page, and close in the title row as icon buttons", async () => {
    renderDetail();
    const heading = await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    const header = headerOf(heading);
    expect(header.className).toContain("sticky");

    for (const name of ["Copy link", "Toggle full page", "Close case detail"]) {
      const button = within(header).getByRole("button", { name });
      expect(button.querySelector("svg"), `${name} has an icon`).not.toBeNull();
      expect(button.textContent?.trim(), `${name} shows no text`).toBe("");
    }
    expect(
      within(header).getByRole("button", { name: "Close case" }),
    ).toBeInTheDocument();
  });

  it("shows only the icon buttons for a closed case", async () => {
    renderDetail("/cases/312?scope=all", {
      detail: () => jsonResponse(CLOSED_DETAIL),
    });
    const heading = await screen.findByRole("heading", {
      name: "#312 Brute force → success",
      level: 2,
    });
    const header = headerOf(heading);

    expect(within(header).queryByRole("button", { name: "Close case" })).toBeNull();
    expect(within(header).queryByRole("button", { name: /Assign|Unassign|Start work/ })).toBeNull();
    for (const name of ["Copy link", "Toggle full page", "Close case detail"]) {
      expect(within(header).getByRole("button", { name })).toBeInTheDocument();
    }
  });

  it("offers the icon buttons while the case loads", async () => {
    let release: ((response: Response) => void) | undefined;
    renderDetail("/cases/312?scope=all", {
      detail: () =>
        new Promise<Response>((resolve) => {
          release = resolve;
        }),
    });
    const heading = await screen.findByRole("heading", { name: "#312", level: 2 });
    const header = headerOf(heading);
    for (const name of ["Copy link", "Toggle full page", "Close case detail"]) {
      expect(within(header).getByRole("button", { name })).toBeInTheDocument();
    }

    await act(async () => {
      release?.(jsonResponse(makeDetail()));
    });
  });
});
