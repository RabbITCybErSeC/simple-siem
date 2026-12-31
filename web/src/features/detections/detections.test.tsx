import "@testing-library/jest-dom/vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { routes } from "../../App";
import type { DetectionHistoryItem, DetectionItem } from "./types";

type FetchFunction = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

interface RecordedRequest {
  method: string;
  path: string;
  body?: unknown;
}

interface RenderOptions {
  responses?: (() => Response | Promise<Response>)[];
  historyResponses?: (() => Response | Promise<Response>)[];
  mutationResponses?: (() => Response | Promise<Response>)[];
  meResponses?: (() => Response | Promise<Response>)[];
  path?: string;
  permissions?: string[];
}

const DETECTION_ID = "brute-force-then-success";

const USER = {
  id: "user_1",
  email: "analyst@example.test",
  displayName: "Alice Analyst",
  roles: ["ANALYST"],
  permissions: ["case:read", "detection:read", "detection:write"],
  avatarUpdatedAt: null,
};

const DETECTION: DetectionItem = {
  id: "brute-force-then-success",
  name: "Brute force followed by a successful login",
  description:
    "Many failed logons for one account on one host, then a success from the same origin inside the window.",
  owner: "secops",
  severity: "HIGH",
  tags: ["attack.t1110"],
  status: "ENABLED",
  health: "OK",
  activeVersion: "1.0.0",
  schedule: { every: "5m", window: "15m" },
  inputs: [
    {
      dataset: "auth_events",
      watermark: "2026-12-30T14:00:00Z",
    },
  ],
  inactiveReason: null,
  running: false,
  version: 1,
  consecutiveFailures: 0,
  windowWatermark: "2026-12-30T14:00:00Z",
  lastRun: {
    id: "run_1",
    status: "OK",
    mode: "ENABLED",
    trigger: "SCHEDULED",
    proposals: 1,
    durationMs: 842,
    startedAt: "2026-12-30T14:25:00Z",
    finishedAt: "2026-12-30T14:25:00Z",
  },
  alerting: { mode: "MERGE", coalesceWindow: "2h", maxAlertSpan: "24h" },
  riskDescription:
    "A successful login after repeated failures may indicate account takeover.",
  analystSteps: [
    "Verify the account, origin and destination against the evidence.",
    "Confirm the login with the account owner through a trusted channel.",
    "Review subsequent activity and escalate confirmed compromise.",
  ],
  accessTags: ["identity"],
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function deferredResponse() {
  let resolve: (response: Response) => void = () => {};
  const promise = new Promise<Response>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse({ error: { code, message, details: {} } }, status);
}

function detectionResponse(overrides: Partial<DetectionItem> = {}): Response {
  return jsonResponse({ data: [{ ...DETECTION, ...overrides }] });
}

const HISTORY_RUN: DetectionHistoryItem = {
  id: "run_history_1",
  status: "OK",
  mode: "SHADOW",
  trigger: "SCHEDULED",
  windowStart: "2026-12-30T14:10:00Z",
  windowEnd: "2026-12-30T14:25:00Z",
  revision: 1,
  rowsRead: 12,
  proposals: 1,
  alertsCreated: 0,
  alertsMerged: 0,
  proposalsDeduplicated: 0,
  durationMs: 842,
  startedAt: "2026-12-30T14:25:00Z",
  finishedAt: "2026-12-30T14:25:00.842Z",
  error: null,
};

function historyResponse(
  overrides: {
    data?: DetectionHistoryItem[];
    page?: number;
    totalItems?: number;
    totalPages?: number;
  } = {},
): Response {
  const data = overrides.data ?? [HISTORY_RUN];
  return jsonResponse({
    data,
    pagination: {
      page: overrides.page ?? 1,
      pageSize: 20,
      totalItems: overrides.totalItems ?? data.length,
      totalPages: overrides.totalPages ?? 1,
    },
  });
}

function runtimeResponse(
  status = "SHADOW",
  version = 2,
): Response {
  return jsonResponse({
    id: DETECTION_ID,
    status,
    reason: "Observe first",
    version,
    changedAt: "2026-12-30T14:30:00Z",
  });
}

class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function takeResponder(
  responders: (() => Response | Promise<Response>)[],
  index: number,
): () => Response | Promise<Response> {
  return (
    responders[Math.min(index, responders.length - 1)] ??
    (() => jsonResponse({}))
  );
}

function renderDetections({
  responses = [() => detectionResponse()],
  historyResponses = [() => historyResponse()],
  mutationResponses = [() => runtimeResponse()],
  meResponses = [() => jsonResponse(USER)],
  path = "/detections",
  permissions,
}: RenderOptions = {}) {
  const requests: RecordedRequest[] = [];
  const counters = { detections: 0, history: 0, mutation: 0, me: 0 };
  vi.stubGlobal(
    "fetch",
    vi.fn<FetchFunction>(async (input, init) => {
      const url = new URL(input.toString(), "http://localhost");
      if (url.pathname === "/api/v1/me") {
        if (permissions !== undefined) {
          return jsonResponse({ ...USER, permissions });
        }
        const responder = takeResponder(meResponses, counters.me);
        counters.me += 1;
        return responder();
      }
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      requests.push({
        method,
        path: `${url.pathname}${url.search}`,
        body,
      });
      if (url.pathname === "/api/v1/detections" && method === "GET") {
        const responder = takeResponder(responses, counters.detections);
        counters.detections += 1;
        return responder();
      }
      if (
        method === "GET" &&
        /^\/api\/v1\/detections\/[^/]+\/runs$/.test(url.pathname)
      ) {
        const responder = takeResponder(historyResponses, counters.history);
        counters.history += 1;
        return responder();
      }
      if (
        url.pathname === `/api/v1/detections/${DETECTION_ID}/enable` ||
        url.pathname === `/api/v1/detections/${DETECTION_ID}/disable`
      ) {
        const responder = takeResponder(mutationResponses, counters.mutation);
        counters.mutation += 1;
        return responder();
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    }),
  );
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });

  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );

  return { requests, router, queryClient };
}

async function chooseOption(
  trigger: HTMLElement,
  name: string,
): Promise<void> {
  fireEvent.pointerDown(trigger, { button: 0, pointerType: "mouse" });
  fireEvent.click(await screen.findByRole("option", { name }));
}

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", ResizeObserverStub);
  Element.prototype.scrollIntoView = vi.fn();
  HTMLElement.prototype.hasPointerCapture = vi.fn(() => false);
  HTMLElement.prototype.setPointerCapture = vi.fn();
  HTMLElement.prototype.releasePointerCapture = vi.fn();
  vi.stubGlobal(
    "matchMedia",
    vi.fn((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("Detections page", () => {
  it("shows a detection with separate mode, input, execution, and last result", async () => {
    const { requests } = renderDetections({
      path: "/detections/brute-force-then-success",
    });

    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    expect(
      within(detail).getByRole("heading", {
        name: "Brute force followed by a successful login",
      }),
    ).toBeVisible();
    expect(within(detail).getByText(DETECTION.description)).toBeVisible();
    expect(within(detail).getByText("HIGH")).toBeVisible();
    expect(within(detail).getByText("Enabled")).toBeVisible();
    expect(within(detail).getByText("Idle")).toBeVisible();
    expect(within(detail).getByText("auth_events · Ready")).toBeVisible();
    expect(within(detail).getByText("15 min, every 5 min")).toBeVisible();
    expect(within(detail).getByText("Succeeded")).toBeVisible();
    expect(within(detail).getByText(/Ran in Enabled mode/)).toBeVisible();
    expect(
      within(detail).getByText(DETECTION.riskDescription),
    ).toBeVisible();

    const steps = within(detail).getByRole("list", {
      name: "Investigation steps",
    });
    expect(within(steps).getAllByRole("listitem")).toHaveLength(3);
    expect(
      within(steps).queryByRole("link"),
      "advice is plain text with no actions",
    ).toBeNull();
    expect(
      requests.every((request) => request.method === "GET"),
      "opening a detection triggers no writes",
    ).toBe(true);

    const casesLink = within(detail).getByRole("link", {
      name: /View related cases/,
    });
    expect(casesLink).toHaveAttribute(
      "href",
      "/cases?tab=all&scope=all&detection=brute-force-then-success",
    );
  });

  it("distinguishes disabled mode, a running execution, and a failed last run", async () => {
    renderDetections({
      path: "/detections/brute-force-then-success",
      responses: [
        () =>
          detectionResponse({
            status: "DISABLED",
            health: "FAILING",
            running: true,
            consecutiveFailures: 1,
            lastRun: {
              ...DETECTION.lastRun!,
              status: "FAILED",
              mode: "ENABLED",
              trigger: "SCHEDULED",
            },
          }),
      ],
    });

    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    expect(within(detail).getByText("Disabled")).toBeVisible();
    expect(within(detail).getByText("Running")).toBeVisible();
    expect(within(detail).getByText("Failed")).toBeVisible();
    expect(within(detail).getByText(/Ran in Enabled mode/)).toBeVisible();
    expect(within(detail).getByText("Failing")).toBeVisible();
    expect(
      within(detail).getByText(/Scheduled runs are failing/),
    ).toBeVisible();
  });

  it("shows never run and waiting for input without claiming success", async () => {
    renderDetections({
      path: "/detections/brute-force-then-success",
      responses: [
        () =>
          detectionResponse({
            health: "WAITING_FOR_INPUT",
            inputs: [{ dataset: "auth_events", watermark: null }],
            windowWatermark: null,
            lastRun: null,
          }),
      ],
    });

    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    expect(
      within(detail).getByText("auth_events · Waiting for input"),
    ).toBeVisible();
    expect(within(detail).getByText("No completed runs yet")).toBeVisible();
    expect(within(detail).queryByText("Succeeded")).toBeNull();
  });

  it("reports a missing input configuration", async () => {
    renderDetections({
      path: "/detections/brute-force-then-success",
      responses: [
        () =>
          detectionResponse({
            health: "WAITING_FOR_INPUT",
            inactiveReason:
              "detection brute-force-then-success inactive: input dataset auth_events not configured",
            inputs: [{ dataset: "auth_events", watermark: null }],
          }),
      ],
    });

    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    expect(
      within(detail).getByText(
        "detection brute-force-then-success inactive: input dataset auth_events not configured",
      ),
    ).toBeVisible();
    expect(
      within(detail).getByText("auth_events · Not configured"),
    ).toBeVisible();
  });

  it("keeps the last known state when refresh fails and recovers on retry", async () => {
    let fail = true;
    const { requests } = renderDetections({
      path: "/detections/brute-force-then-success",
      responses: [
        () => detectionResponse(),
        () =>
          fail
            ? errorResponse(500, "INTERNAL_ERROR", "boom")
            : detectionResponse(),
      ],
    });
    await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    const before = requests.length;
    const refresh = screen.getByRole("button", { name: "Refresh" });
    refresh.focus();
    fireEvent.click(refresh);

    expect(
      await screen.findByText(/Showing the last known state/),
    ).toBeVisible();
    expect(
      screen.getByRole("heading", {
        name: "Brute force followed by a successful login",
      }),
    ).toBeVisible();
    expect(refresh).toHaveFocus();
    expect(requests.length).toBeGreaterThan(before);

    fail = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(screen.queryByText(/Showing the last known state/)).toBeNull();
    });
  });

  it("clears restricted detection data when a refresh loses permission", async () => {
    renderDetections({
      path: "/detections/brute-force-then-success",
      responses: [
        () => detectionResponse(),
        () => errorResponse(403, "FORBIDDEN", "permission denied"),
      ],
    });
    await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    expect(
      await screen.findByText(
        "You do not have permission to view detections.",
      ),
    ).toBeVisible();
    expect(screen.queryByText(DETECTION.name)).toBeNull();
    expect(
      screen.queryByRole("region", {
        name: "Brute force followed by a successful login",
      }),
    ).toBeNull();
    expect(screen.queryByText(/Showing the last known state/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  it("does not restore restricted detection data from a late response", async () => {
    const late = deferredResponse();
    const { requests } = renderDetections({
      path: "/detections/brute-force-then-success",
      responses: [
        () => detectionResponse(),
        () => late.promise,
        () => errorResponse(403, "FORBIDDEN", "permission denied"),
      ],
    });
    await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(requests).toHaveLength(2);
    });
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(requests).toHaveLength(3);
    });
    expect(
      await screen.findByText(
        "You do not have permission to view detections.",
      ),
    ).toBeVisible();

    late.resolve(detectionResponse());
    await waitFor(() => {
      expect(screen.queryByText(DETECTION.name)).toBeNull();
    });
  });

  it("shows a denied state when the user cannot read detections", async () => {
    renderDetections({
      responses: [
        () => errorResponse(403, "FORBIDDEN", "permission denied"),
      ],
    });

    expect(
      await screen.findByText(
        "You do not have permission to view detections.",
      ),
    ).toBeVisible();
    expect(screen.queryByText(DETECTION.name)).toBeNull();
  });

  it("hides Detections navigation when a refresh loses detection:read", async () => {
    let hasDetectionRead = true;
    renderDetections({
      path: "/detections/brute-force-then-success",
      meResponses: [
        () =>
          jsonResponse({
            ...USER,
            permissions: hasDetectionRead
              ? ["case:read", "detection:read"]
              : ["case:read"],
          }),
      ],
      responses: [
        () => detectionResponse(),
        () => errorResponse(403, "FORBIDDEN", "permission denied"),
      ],
    });
    await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    const navigation = screen.getByRole("navigation", { name: "Main" });
    expect(
      within(navigation).getByRole("link", { name: "Detections" }),
    ).toBeInTheDocument();

    hasDetectionRead = false;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    expect(
      await screen.findByText(
        "You do not have permission to view detections.",
      ),
    ).toBeVisible();
    await waitFor(() => {
      expect(
        within(navigation).queryByRole("link", { name: "Detections" }),
      ).not.toBeInTheDocument();
    });
  });

  it.each([
    {
      status: 500,
      code: "INTERNAL_ERROR",
      message: "boom",
      title: "Detections are unavailable. Try again.",
      canRetry: true,
    },
    {
      status: 403,
      code: "FORBIDDEN",
      message: "permission denied",
      title: "You do not have permission to view detections.",
      canRetry: false,
    },
  ])(
    "shows an initial $status failure for a direct detection link outside the list pane",
    async ({ status, code, message, title, canRetry }) => {
      renderDetections({
        path: "/detections/brute-force-then-success",
        responses: [() => errorResponse(status, code, message)],
      });

      const errorState = await screen.findByText(title);
      expect(errorState).toBeVisible();
      expect(errorState.closest("[data-detection-list]")).toBeNull();
      if (canRetry) {
        expect(screen.getByRole("button", { name: "Retry" })).toBeVisible();
      } else {
        expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
      }
    },
  );

  it("shows an unavailable state for an unknown detection id", async () => {
    renderDetections({ path: "/detections/missing" });

    expect(
      await screen.findByRole("heading", { name: "Detection unavailable" }),
    ).toBeVisible();
    expect(
      screen.getByRole("link", { name: "Return to detections" }),
    ).toHaveAttribute("href", "/detections");
  });

  it.each([
    {
      label: "an unknown detection",
      path: "/detections/missing?tab=runs",
    },
    {
      label: "a malformed detection id",
      path: `/detections/${encodeURIComponent('bad"id')}?tab=runs`,
    },
  ])("does not request run history for $label", async ({ path }) => {
    const { requests } = renderDetections({ path });

    expect(
      await screen.findByRole("heading", { name: "Detection unavailable" }),
    ).toBeVisible();
    await waitFor(() => {
      expect(requests.map((request) => request.path)).toEqual([
        "/api/v1/detections",
      ]);
    });
  });

  it("encodes the selected detection id in run-history requests", async () => {
    const detectionId = 'flow"id?x';
    const { requests } = renderDetections({
      path: `/detections/${encodeURIComponent(detectionId)}?tab=runs`,
      responses: [
        () => jsonResponse({ data: [{ ...DETECTION, id: detectionId }] }),
      ],
    });

    await screen.findByRole("table", { name: "Run history" });
    expect(requests.map((request) => request.path)).toContain(
      `/api/v1/detections/${encodeURIComponent(detectionId)}/runs?page=1&pageSize=20`,
    );
  });

  it("returns from a malformed detection URL without a selector error", async () => {
    const { router } = renderDetections({
      path: `/detections/${encodeURIComponent('bad"id')}`,
    });
    expect(
      await screen.findByRole("heading", { name: "Detection unavailable" }),
    ).toBeVisible();

    fireEvent.keyDown(document.body, { key: "Escape" });

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/detections");
    });
    expect(
      await screen.findByRole("table", { name: "Detections" }),
    ).toBeVisible();
  });

  it("returns from the detail with Escape and restores focus to the row", async () => {
    const { router } = renderDetections({
      path: "/detections/brute-force-then-success",
    });
    await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });

    fireEvent.keyDown(document.body, { key: "Escape" });

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/detections");
    });
    const rowLink = await screen.findByRole("link", {
      name: "Brute force followed by a successful login",
    });
    await waitFor(() => {
      expect(rowLink).toHaveFocus();
    });
  });

  it("loads bounded run history and paginates while keeping recorded modes", async () => {
    const { requests, router } = renderDetections({
      path: `/detections/${DETECTION_ID}`,
      historyResponses: [
        () =>
          historyResponse({
            data: [
              {
                ...HISTORY_RUN,
                id: "run_failed",
                status: "FAILED",
                mode: "ENABLED",
                startedAt: "2026-12-30T14:25:00Z",
                error: "detection evaluation failed",
              },
              HISTORY_RUN,
            ],
            page: 1,
            totalItems: 25,
            totalPages: 2,
          }),
        () =>
          historyResponse({
            data: [
              {
                ...HISTORY_RUN,
                id: "run_page_2",
                mode: "ENABLED",
                startedAt: "2026-12-30T13:25:00Z",
              },
            ],
            page: 2,
            totalItems: 25,
            totalPages: 2,
          }),
      ],
    });
    await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    expect(
      requests.filter((request) => request.path.includes("/runs")),
    ).toHaveLength(0);

    fireEvent.mouseDown(screen.getByRole("tab", { name: "Run history" }));

    const table = await screen.findByRole("table", { name: "Run history" });
    expect(
      requests.some(
        (request) =>
          request.path ===
          `/api/v1/detections/${DETECTION_ID}/runs?page=1&pageSize=20`,
      ),
    ).toBe(true);
    expect(within(table).getByText("detection evaluation failed")).toBeVisible();
    expect(within(table).getAllByText("Shadow").length).toBeGreaterThan(0);
    expect(within(table).getByText("Failed")).toBeVisible();
    expect(router.state.location.search).toContain("tab=runs");

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));

    expect(
      await screen.findByText("Page 2 of 2"),
    ).toBeVisible();
    expect(
      requests.some((request) =>
        request.path.endsWith("/runs?page=2&pageSize=20"),
      ),
    ).toBe(true);
    expect(router.state.location.search).toContain("page=2");
    expect(screen.getByRole("button", { name: "Next page" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();
  });

  it("renders complete run details in the narrow history list", async () => {
    renderDetections({
      path: `/detections/${DETECTION_ID}?tab=runs`,
      historyResponses: [
        () =>
          historyResponse({
            data: [
              {
                ...HISTORY_RUN,
                id: "run_failed",
                status: "FAILED",
                mode: "ENABLED",
                trigger: "MANUAL",
                error: "detection evaluation failed",
              },
              {
                ...HISTORY_RUN,
                id: "run_skipped",
                status: "FAILED",
                mode: "SHADOW",
                error: "skipped disabled windows",
              },
            ],
            totalItems: 2,
          }),
      ],
    });

    const list = await screen.findByRole("list", { name: "Run history" });
    const failedRun = within(list)
      .getAllByRole("listitem")
      .find((item) => item.textContent?.includes("detection evaluation failed"));
    expect(failedRun).toBeDefined();
    expect(within(failedRun!).getByText("Failed")).toBeVisible();
    expect(within(failedRun!).getByText("Enabled mode")).toBeVisible();
    expect(within(failedRun!).getByText("Manual")).toBeVisible();
    expect(within(failedRun!).getByText("842 ms")).toBeVisible();
    expect(
      within(failedRun!).getByText("detection evaluation failed"),
    ).toBeVisible();
    expect(
      failedRun!.querySelector("time")?.getAttribute("datetime"),
    ).toBe(HISTORY_RUN.startedAt);

    const skippedRun = within(list)
      .getAllByRole("listitem")
      .find((item) => item.textContent?.includes("skipped disabled windows"));
    expect(within(skippedRun!).getByText("Skipped")).toBeVisible();
    expect(within(skippedRun!).getByText("Shadow mode")).toBeVisible();
  });

  it("does not show a page indicator for an out-of-range history page", async () => {
    renderDetections({
      path: `/detections/${DETECTION_ID}?tab=runs&page=5`,
      historyResponses: [
        () =>
          historyResponse({
            data: [],
            page: 5,
            totalItems: 25,
            totalPages: 2,
          }),
      ],
    });

    expect(await screen.findByText("No runs on this page.")).toBeVisible();
    expect(screen.getByText("Available pages: 1 to 2.")).toBeVisible();
    expect(screen.queryByText(/Page \d+ of \d+/)).toBeNull();
  });

  it("navigates from an out-of-range history page to the last valid page", async () => {
    const { requests, router } = renderDetections({
      path: `/detections/${DETECTION_ID}?tab=runs&page=5`,
      historyResponses: [
        () =>
          historyResponse({
            data: [],
            page: 5,
            totalItems: 25,
            totalPages: 2,
          }),
        () => historyResponse({ page: 2, totalItems: 25, totalPages: 2 }),
      ],
    });

    expect(await screen.findByText("No runs on this page.")).toBeVisible();
    const previous = screen.getByRole("button", { name: "Previous page" });
    expect(previous).toBeEnabled();
    fireEvent.click(previous);

    await waitFor(() => {
      expect(router.state.location.search).toBe("?tab=runs&page=2");
    });
    expect(
      requests.some((request) =>
        request.path.endsWith("/runs?page=2&pageSize=20"),
      ),
    ).toBe(true);
    expect(
      requests.some((request) =>
        request.path.endsWith("/runs?page=1&pageSize=20"),
      ),
    ).toBe(false);
    expect(
      requests.some((request) =>
        request.path.endsWith("/runs?page=4&pageSize=20"),
      ),
    ).toBe(false);
    expect(await screen.findByText("Page 2 of 2")).toBeVisible();
  });

  it("keeps stale history on refresh failure and retries", async () => {
    renderDetections({
      path: `/detections/${DETECTION_ID}?tab=runs`,
      historyResponses: [
        () => historyResponse(),
        () => errorResponse(500, "INTERNAL_ERROR", "boom"),
        () => errorResponse(500, "INTERNAL_ERROR", "boom"),
        () => historyResponse(),
      ],
    });
    const table = await screen.findByRole("table", { name: "Run history" });
    expect(within(table).getByText("Succeeded")).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    const stale = await screen.findByText(/Showing the last known runs/);
    expect(stale).toBeVisible();
    expect(table).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(screen.queryByText(/Showing the last known runs/)).toBeNull();
    });
  });

  it("clears restricted history when the history request loses permission", async () => {
    renderDetections({
      path: `/detections/${DETECTION_ID}?tab=runs`,
      responses: [() => detectionResponse(), () => detectionResponse()],
      historyResponses: [
        () => historyResponse(),
        () => errorResponse(403, "FORBIDDEN", "permission denied"),
      ],
    });
    await screen.findByRole("table", { name: "Run history" });

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    expect(
      await screen.findByText(
        "You do not have permission to view detections.",
      ),
    ).toBeVisible();
    expect(screen.queryByRole("table", { name: "Run history" })).toBeNull();
    expect(screen.queryByText(HISTORY_RUN.id)).toBeNull();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  it("hides mode controls without detection:write while keeping history", async () => {
    renderDetections({
      path: `/detections/${DETECTION_ID}`,
      permissions: ["detection:read"],
    });
    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    expect(
      within(detail).queryByRole("button", { name: "Change mode" }),
    ).toBeNull();
    expect(within(detail).getByRole("tab", { name: "Run history" })).toBeVisible();
  });

  it("opens a reasoned mode dialog, shows consequences, and restores focus on Escape", async () => {
    renderDetections({
      path: `/detections/${DETECTION_ID}`,
    });
    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    const trigger = within(detail).getByRole("button", {
      name: "Change mode",
    });
    trigger.focus();
    fireEvent.click(trigger);

    const dialog = await screen.findByRole("dialog", { name: "Change mode" });
    expect(within(dialog).getByText("Current mode: Enabled")).toBeVisible();
    expect(
      within(dialog).getByRole("button", { name: "Change mode" }),
    ).toBeDisabled();

    await chooseOption(
      within(dialog).getByRole("combobox", { name: "New mode" }),
      "Shadow",
    );
    const submit = within(dialog).getByRole("button", {
      name: "Change to Shadow",
    });
    expect(
      within(dialog).getByText(
        "Scheduled windows will run and store proposals for review. No live alerts or cases will be created.",
      ),
    ).toBeVisible();
    expect(submit).toBeDisabled();

    const reason = within(dialog).getByLabelText("Reason (required)");
    fireEvent.change(reason, { target: { value: "   " } });
    expect(submit).toBeDisabled();
    fireEvent.change(reason, { target: { value: "Observe first" } });
    expect(submit).toBeEnabled();

    fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Change mode" }),
      ).toBeNull();
    });
    expect(trigger).toHaveFocus();
  });

  it.each([
    {
      label: "control characters",
      value: "Observe\u0007 first",
      message: "Remove control characters from the reason.",
    },
    {
      label: "an over-long reason",
      value: "a".repeat(501),
      message: "The reason is too long.",
    },
  ])(
    "shows a reason validation error for $label and submits nothing",
    async ({ value, message }) => {
      const { requests } = renderDetections({
        path: `/detections/${DETECTION_ID}`,
      });
      const detail = await screen.findByRole("region", {
        name: "Brute force followed by a successful login",
      });
      fireEvent.click(
        within(detail).getByRole("button", { name: "Change mode" }),
      );
      const dialog = await screen.findByRole("dialog", {
        name: "Change mode",
      });
      await chooseOption(
        within(dialog).getByRole("combobox", { name: "New mode" }),
        "Shadow",
      );
      const reason = within(dialog).getByLabelText("Reason (required)");
      fireEvent.change(reason, { target: { value } });
      const submit = within(dialog).getByRole("button", {
        name: "Change to Shadow",
      });
      expect(submit).toBeEnabled();

      fireEvent.click(submit);

      expect(await within(dialog).findByText(message)).toBeVisible();
      expect(reason).toHaveAttribute("aria-invalid", "true");
      expect(reason).toHaveFocus();
      expect(requests.filter((request) => request.method === "POST")).toHaveLength(
        0,
      );
    },
  );

  it("submits a reasoned mode change once and refreshes the detection", async () => {
    const pending = deferredResponse();
    const { requests } = renderDetections({
      path: `/detections/${DETECTION_ID}`,
      responses: [
        () => detectionResponse(),
        () => detectionResponse({ status: "SHADOW", version: 2 }),
      ],
      mutationResponses: [() => pending.promise],
    });
    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    fireEvent.click(
      within(detail).getByRole("button", { name: "Change mode" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Change mode" });
    await chooseOption(
      within(dialog).getByRole("combobox", { name: "New mode" }),
      "Shadow",
    );
    fireEvent.change(within(dialog).getByLabelText("Reason (required)"), {
      target: { value: "Observe first" },
    });
    const submit = within(dialog).getByRole("button", {
      name: "Change to Shadow",
    });
    fireEvent.click(submit);
    fireEvent.click(submit);

    await waitFor(() => {
      expect(requests.filter((request) => request.method === "POST")).toHaveLength(
        1,
      );
    });
    const mutations = requests.filter(
      (request) => request.method === "POST",
    );
    expect(mutations[0]?.path).toBe(
      `/api/v1/detections/${DETECTION_ID}/enable`,
    );
    expect(mutations[0]?.body).toEqual({
      mode: "SHADOW",
      reason: "Observe first",
      version: 1,
    });
    expect(submit).toBeDisabled();

    pending.resolve(runtimeResponse("SHADOW", 2));
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Change mode" }),
      ).toBeNull();
    });
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Mode changed to Shadow.",
    );
    expect(
      await within(detail).findByText("Shadow"),
    ).toBeVisible();
    expect(
      requests.filter(
        (request) =>
          request.method === "GET" &&
          request.path === "/api/v1/detections",
      ).length,
    ).toBeGreaterThanOrEqual(2);
  });

  it("preserves a failed mode draft and reloads on version conflict", async () => {
    const { requests } = renderDetections({
      path: `/detections/${DETECTION_ID}`,
      responses: [
        () => detectionResponse(),
        () => detectionResponse({ status: "ENABLED", version: 2 }),
        () => detectionResponse({ status: "SHADOW", version: 3 }),
      ],
      mutationResponses: [
        () => errorResponse(409, "VERSION_CONFLICT", "changed elsewhere"),
        () => runtimeResponse("SHADOW", 3),
      ],
    });
    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    fireEvent.click(
      within(detail).getByRole("button", { name: "Change mode" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Change mode" });
    await chooseOption(
      within(dialog).getByRole("combobox", { name: "New mode" }),
      "Shadow",
    );
    const reason = within(dialog).getByLabelText("Reason (required)");
    fireEvent.change(reason, { target: { value: "Observe first" } });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Change to Shadow" }),
    );

    const alert = await within(dialog).findByRole("alert");
    expect(alert).toHaveTextContent("changed since it was loaded");
    expect(reason).toHaveValue("Observe first");
    expect(
      within(dialog).getByRole("combobox", { name: "New mode" }),
    ).toHaveTextContent("Shadow");
    expect(
      within(dialog).getByRole("button", { name: "Change to Shadow" }),
    ).toBeEnabled();

    fireEvent.click(
      within(dialog).getByRole("button", { name: "Reload detection" }),
    );
    await waitFor(() => {
      expect(
        requests.filter(
          (request) =>
            request.method === "GET" &&
            request.path === "/api/v1/detections",
        ).length,
      ).toBeGreaterThanOrEqual(2);
    });
    expect(reason).toHaveValue("Observe first");

    fireEvent.click(
      within(dialog).getByRole("button", { name: "Change to Shadow" }),
    );
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Change mode" }),
      ).toBeNull();
    });
    const posts = requests.filter((request) => request.method === "POST");
    expect(posts).toHaveLength(2);
    expect(posts[1]?.body).toEqual({
      mode: "SHADOW",
      reason: "Observe first",
      version: 2,
    });
  });

  it("offers resume semantics when re-enabling a disabled detection", async () => {
    const { requests } = renderDetections({
      path: `/detections/${DETECTION_ID}`,
      responses: [
        () => detectionResponse({ status: "DISABLED", version: 3 }),
        () => detectionResponse({ status: "SHADOW", version: 4 }),
      ],
      mutationResponses: [() => runtimeResponse("SHADOW", 4)],
    });
    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    fireEvent.click(
      within(detail).getByRole("button", { name: "Change mode" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Change mode" });
    await chooseOption(
      within(dialog).getByRole("combobox", { name: "New mode" }),
      "Shadow",
    );
    const resume = within(dialog).getByRole("combobox", {
      name: "Resume from",
    });
    expect(resume).toHaveTextContent("Now");
    await chooseOption(resume, "Last window");
    fireEvent.change(within(dialog).getByLabelText("Reason (required)"), {
      target: { value: "Backfill after review" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Change to Shadow" }),
    );

    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Change mode" }),
      ).toBeNull();
    });
    const post = requests.find((request) => request.method === "POST");
    expect(post?.body).toEqual({
      mode: "SHADOW",
      reason: "Backfill after review",
      resumeFrom: "LAST_WINDOW",
      version: 3,
    });
  });

  it("shows the disabled-mode consequence in the dialog", async () => {
    renderDetections({ path: `/detections/${DETECTION_ID}` });
    const detail = await screen.findByRole("region", {
      name: "Brute force followed by a successful login",
    });
    fireEvent.click(
      within(detail).getByRole("button", { name: "Change mode" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Change mode" });
    await chooseOption(
      within(dialog).getByRole("combobox", { name: "New mode" }),
      "Disabled",
    );
    expect(
      within(dialog).getByText(
        "No new scheduled windows will start. A run already in progress finishes with its recorded mode. New runs stop by the next scheduler tick.",
      ),
    ).toBeVisible();
  });
});
