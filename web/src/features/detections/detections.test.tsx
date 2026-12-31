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
import type { DetectionItem } from "./types";

type FetchFunction = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

interface RecordedRequest {
  method: string;
  path: string;
}

interface RenderOptions {
  me?: () => Response;
  responses?: (() => Response | Promise<Response>)[];
  path?: string;
}

const USER = {
  id: "user_1",
  email: "analyst@example.test",
  displayName: "Alice Analyst",
  roles: ["ANALYST"],
  permissions: ["case:read", "detection:read"],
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

class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function renderDetections({
  me = () => jsonResponse(USER),
  responses = [() => detectionResponse()],
  path = "/detections",
}: RenderOptions = {}) {
  const requests: RecordedRequest[] = [];
  let responseIndex = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn<FetchFunction>(async (input, init) => {
      const url = new URL(input.toString(), "http://localhost");
      if (url.pathname === "/api/v1/me") {
        return me();
      }
      requests.push({
        method: init?.method ?? "GET",
        path: `${url.pathname}${url.search}`,
      });
      if (url.pathname !== "/api/v1/detections") {
        throw new Error(`unexpected request ${url.pathname}`);
      }
      const responder =
        responses[Math.min(responseIndex, responses.length - 1)];
      responseIndex += 1;
      return responder === undefined
        ? detectionResponse()
        : responder();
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

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", ResizeObserverStub);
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
      me: () =>
        jsonResponse({
          ...USER,
          permissions: hasDetectionRead
            ? ["case:read", "detection:read"]
            : ["case:read"],
        }),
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
});
