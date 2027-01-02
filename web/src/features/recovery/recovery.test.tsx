import "@testing-library/jest-dom/vitest";
import { QueryClientProvider } from "@tanstack/react-query";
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
import { routes } from "../../App";
import type { MeResponse } from "../../api/types";
import { createQueryClient, loginPath } from "../auth/session";

type FetchFunction = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

interface RecordedRequest {
  method: string;
  path: string;
  body: unknown;
}

interface DeferredResponse {
  promise: Promise<Response>;
  resolve: (response: Response) => void;
}

const CASE_ID = "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e51";

const ADMIN_ME: MeResponse = {
  id: "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e01",
  email: "admin@example.test",
  displayName: "Ada Admin",
  status: "ACTIVE",
  onCall: false,
  roles: ["ADMIN"],
  permissions: ["audit:read", "case:read", "alert:read", "user:read"],
  createdAt: "2026-12-30T10:00:00Z",
  updatedAt: "2026-12-30T10:00:00Z",
  version: 1,
  avatarUpdatedAt: null,
};

const CASE_RESULT = {
  resourceType: "CASE",
  case: {
    id: CASE_ID,
    caseNumber: 42,
    title: "Legacy unclassified case",
    status: "OPEN",
    severity: "HIGH",
    outcome: null,
    closureReason: null,
    firstEventAt: "2026-12-30T09:00:00Z",
    lastEventAt: "2026-12-30T09:30:00Z",
    createdAt: "2026-12-30T09:00:00Z",
    lastActivityAt: "2026-12-30T09:05:00Z",
    closedAt: null,
    version: 3,
    accessClassification: "UNCLASSIFIED",
    accessTags: [],
  },
};

const ALERT_RESULT = {
  resourceType: "ALERT",
  alert: {
    id: CASE_ID,
    title: "Legacy unclassified alert",
    severity: "HIGH",
    status: "OPEN",
    detectionId: "brute-force-then-success",
    detectionVersion: "1.0.0",
    evidenceCount: 2,
    occurrenceCount: 1,
    firstEventAt: "2026-12-30T09:00:00Z",
    lastEventAt: "2026-12-30T09:30:00Z",
    createdAt: "2026-12-30T09:00:00Z",
    accessClassification: "UNCLASSIFIED",
    accessTags: [],
  },
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse({ error: { code, message, details: {} } }, status);
}

function deferredResponse(): DeferredResponse {
  let resolve: (response: Response) => void = () => {};
  const promise = new Promise<Response>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

function stubRecoveryApi(options: { me?: MeResponse } = {}) {
  const state = {
    me: { ...(options.me ?? ADMIN_ME) },
  };
  const requests: RecordedRequest[] = [];
  let override:
    | ((request: RecordedRequest) => Response | Promise<Response> | undefined)
    | undefined;

  const fetchMock = vi.fn<FetchFunction>(async (input, init) => {
    const url = new URL(input.toString(), "http://localhost");
    const method = init?.method ?? "GET";
    const body =
      init?.body === undefined ? undefined : JSON.parse(String(init.body));
    const recorded: RecordedRequest = {
      method,
      path: `${url.pathname}${url.search}`,
      body,
    };
    requests.push(recorded);
    const custom = override?.(recorded);
    if (custom !== undefined) {
      return custom;
    }
    if (url.pathname === "/api/v1/me" && method === "GET") {
      return jsonResponse(state.me);
    }
    if (url.pathname === `/api/v1/recovery/cases/${CASE_ID}` && method === "POST") {
      return jsonResponse(CASE_RESULT);
    }
    if (url.pathname === `/api/v1/recovery/alerts/${CASE_ID}` && method === "POST") {
      return jsonResponse(ALERT_RESULT);
    }
    throw new Error(`unexpected request ${method} ${url.pathname}`);
  });
  vi.stubGlobal("fetch", fetchMock);

  return {
    state,
    requests,
    setOverride(
      handler:
        | ((
            request: RecordedRequest,
          ) => Response | Promise<Response> | undefined)
        | undefined,
    ) {
      override = handler;
    },
  };
}

function renderRecovery(path = "/admin/recovery") {
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  const queryClient = createQueryClient(() => {
    queryClient.clear();
    if (router.state.location.pathname !== "/login") {
      void router.navigate(
        loginPath(
          router.state.location.pathname + router.state.location.search,
          "expired",
        ),
      );
    }
  });
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router, queryClient };
}

function fillRecoveryForm(
  identifier = CASE_ID,
  reason = "Resolve unresolved classification for incident review.",
) {
  fireEvent.change(screen.getByLabelText("Case or alert identifier"), {
    target: { value: identifier },
  });
  fireEvent.change(screen.getByLabelText("Reason"), {
    target: { value: reason },
  });
}

async function openConfirmation() {
  fireEvent.click(screen.getByRole("button", { name: "Review recovery" }));
  return screen.findByRole("dialog", { name: "Confirm recovery read" });
}

async function confirmAndSubmit(resource: "case" | "alert" = "case") {
  const dialog = await openConfirmation();
  fireEvent.click(
    within(dialog).getByRole("checkbox", {
      name: /I confirm this audited read is necessary/i,
    }),
  );
  fireEvent.click(
    within(dialog).getByRole("button", {
      name: `Recover ${resource}`,
    }),
  );
  return dialog;
}

async function settleLateResponse(
  deferred: DeferredResponse,
  response: Response,
) {
  await act(async () => {
    deferred.resolve(response);
    await new Promise((resolve) => setTimeout(resolve, 0));
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

const ResizeObserverStub = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", ResizeObserverStub);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  document.documentElement.classList.remove("dark");
});

describe("RecoveryPage", () => {
  it("requires a confirmed single-resource read and shows the bounded case result", async () => {
    const api = stubRecoveryApi();
    renderRecovery();

    const heading = await screen.findByRole("heading", { name: "Recovery read" });
    expect(heading).toBeVisible();
    expect(
      screen.getByRole("link", { name: "Recovery" }),
    ).toHaveAttribute("href", "/admin/recovery");
    expect(screen.getByRole("link", { name: "Cases" })).toBeVisible();

    const review = screen.getByRole("button", { name: "Review recovery" });
    expect(review).toBeDisabled();
    fillRecoveryForm();
    expect(review).toBeEnabled();

    const dialog = await openConfirmation();
    const confirm = within(dialog).getByRole("checkbox", {
      name: /I confirm this audited read is necessary/i,
    });
    const recover = within(dialog).getByRole("button", { name: "Recover case" });
    expect(recover).toBeDisabled();
    expect(dialog).toHaveTextContent(/single case/i);
    expect(dialog).toHaveTextContent(/audit log before results/i);
    expect(dialog).toHaveTextContent(CASE_ID);
    expect(dialog).toHaveTextContent(
      "Resolve unresolved classification for incident review.",
    );

    fireEvent.click(confirm);
    expect(recover).toBeEnabled();
    fireEvent.click(recover);

    const result = await screen.findByRole("region", {
      name: "Recovery read result",
    });
    expect(within(result).getByText("Legacy unclassified case")).toBeVisible();
    expect(within(result).getByText("UNCLASSIFIED")).toBeVisible();
    expect(within(result).getByText("No access tags")).toBeVisible();
    expect(within(result).getByText("42")).toBeVisible();
    expect(within(result).getByText(/did not grant access/i)).toBeVisible();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Clear result" })).toBeVisible();

    const recoveryRequests = api.requests.filter((request) =>
      request.path.startsWith("/api/v1/recovery/"),
    );
    expect(recoveryRequests).toHaveLength(1);
    expect(recoveryRequests[0]).toEqual({
      method: "POST",
      path: `/api/v1/recovery/cases/${CASE_ID}`,
      body: { reason: "Resolve unresolved classification for incident review." },
    });
  });

  it("returns focus on Escape and supports the alert resource", async () => {
    stubRecoveryApi();
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    fillRecoveryForm();
    const review = screen.getByRole("button", { name: "Review recovery" });
    review.focus();
    fireEvent.click(review);
    await screen.findByRole("dialog", { name: "Confirm recovery read" });
    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    await waitFor(() => {
      expect(review).toHaveFocus();
    });

    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alert" }));
    fireEvent.change(screen.getByLabelText("Case or alert identifier"), {
      target: { value: CASE_ID },
    });
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "Inspect the unresolved alert." },
    });
    const dialog = await openConfirmation();
    expect(dialog).toHaveTextContent(/single alert/i);
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm this audited read is necessary/i,
      }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Recover alert" }));
    const result = await screen.findByRole("region", {
      name: "Recovery read result",
    });
    expect(
      within(result).getByText("Legacy unclassified alert"),
    ).toBeVisible();
    expect(within(result).getByText("brute-force-then-success")).toBeVisible();
    expect(within(result).getByText("No access tags")).toBeVisible();
  });

  it("fails closed on audit failure and retries with the preserved draft", async () => {
    const api = stubRecoveryApi();
    let attempts = 0;
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === `/api/v1/recovery/cases/${CASE_ID}`
      ) {
        attempts += 1;
        if (attempts === 1) {
          return errorResponse(
            503,
            "AUDIT_UNAVAILABLE",
            "recovery audit is unavailable",
          );
        }
      }
      return undefined;
    });
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    fillRecoveryForm();
    const dialog = await openConfirmation();
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm this audited read is necessary/i,
      }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Recover case" }));

    const failure = await within(dialog).findByRole("alert");
    expect(failure).toHaveTextContent(
      "Recovery audit is unavailable. No resource data was returned.",
    );
    expect(
      screen.queryByRole("region", { name: "Recovery read result" }),
    ).not.toBeInTheDocument();
    expect(screen.getByLabelText("Reason")).toHaveValue(
      "Resolve unresolved classification for incident review.",
    );
    expect(screen.getByLabelText("Case or alert identifier")).toHaveValue(
      CASE_ID,
    );
    expect(api.requests.filter((request) => request.method === "POST")).toHaveLength(1);

    fireEvent.click(within(dialog).getByRole("button", { name: "Try again" }));
    const result = await screen.findByRole("region", {
      name: "Recovery read result",
    });
    expect(within(result).getByText("Legacy unclassified case")).toBeVisible();
    expect(api.requests.filter((request) => request.method === "POST")).toHaveLength(2);
  });

  it("clears a visible result and shows denial when access is revoked", async () => {
    const api = stubRecoveryApi();
    let revoked = false;
    api.setOverride((request) => {
      if (
        revoked &&
        request.method === "POST" &&
        request.path.startsWith("/api/v1/recovery/")
      ) {
        return errorResponse(403, "FORBIDDEN", "permission denied");
      }
      return undefined;
    });
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    fillRecoveryForm();
    let dialog = await openConfirmation();
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm this audited read is necessary/i,
      }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Recover case" }));
    await screen.findByRole("region", { name: "Recovery read result" });

    revoked = true;
    api.state.me = {
      ...ADMIN_ME,
      roles: ["ANALYST"],
      permissions: ["case:read"],
    };
    fireEvent.click(screen.getByRole("button", { name: "Review recovery" }));
    dialog = await screen.findByRole("dialog", { name: "Confirm recovery read" });
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm this audited read is necessary/i,
      }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Recover case" }));

    const denial = await screen.findByRole("alert");
    expect(denial).toHaveTextContent("Administrator access is required.");
    expect(
      screen.queryByRole("region", { name: "Recovery read result" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("Legacy unclassified case"),
    ).not.toBeInTheDocument();
    expect(screen.getByText(/Results were cleared/i)).toBeVisible();
  });

  it("ignores an abandoned late success after closing the dialog and switching resources", async () => {
    const api = stubRecoveryApi();
    const late = deferredResponse();
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === `/api/v1/recovery/cases/${CASE_ID}`
      ) {
        return late.promise;
      }
      return undefined;
    });
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    fillRecoveryForm();
    const dialog = await confirmAndSubmit("case");
    await waitFor(() => {
      expect(
        api.requests.filter((request) => request.method === "POST"),
      ).toHaveLength(1);
    });
    expect(
      within(dialog).getByRole("button", { name: "Reading…" }),
    ).toBeDisabled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alert" }));
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: "Alert" })).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });

    await settleLateResponse(late, jsonResponse(CASE_RESULT));

    expect(
      screen.queryByRole("region", { name: "Recovery read result" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("Legacy unclassified case"),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Alert" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
  });

  it("ignores an abandoned success while its replacement request is pending", async () => {
    const api = stubRecoveryApi();
    const abandoned = deferredResponse();
    const replacement = deferredResponse();
    api.setOverride((request) => {
      if (request.method !== "POST") {
        return undefined;
      }
      if (request.path === `/api/v1/recovery/cases/${CASE_ID}`) {
        return abandoned.promise;
      }
      if (request.path === `/api/v1/recovery/alerts/${CASE_ID}`) {
        return replacement.promise;
      }
      return undefined;
    });
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    fillRecoveryForm();
    const dialog = await confirmAndSubmit("case");
    await waitFor(() => {
      expect(
        api.requests.filter((request) => request.method === "POST"),
      ).toHaveLength(1);
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alert" }));
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: "Alert" })).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });
    const replacementDialog = await confirmAndSubmit("alert");
    await waitFor(() => {
      expect(
        api.requests.filter((request) => request.method === "POST"),
      ).toHaveLength(2);
    });

    await settleLateResponse(abandoned, jsonResponse(CASE_RESULT));

    expect(replacementDialog).toBeVisible();
    expect(
      screen.queryByRole("region", { name: "Recovery read result" }),
    ).not.toBeInTheDocument();
    expect(
      within(replacementDialog).getByRole("button", { name: "Reading…" }),
    ).toBeDisabled();

    await settleLateResponse(replacement, jsonResponse(ALERT_RESULT));

    const result = await screen.findByRole("region", {
      name: "Recovery read result",
    });
    expect(
      within(result).getByText("Legacy unclassified alert"),
    ).toBeVisible();
  });

  it("keeps a reopened confirmation dialog open when an abandoned request succeeds", async () => {
    const api = stubRecoveryApi();
    const late = deferredResponse();
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === `/api/v1/recovery/cases/${CASE_ID}`
      ) {
        return late.promise;
      }
      return undefined;
    });
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    fillRecoveryForm();
    const dialog = await confirmAndSubmit("case");
    await waitFor(() => {
      expect(
        api.requests.filter((request) => request.method === "POST"),
      ).toHaveLength(1);
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    const reopened = await openConfirmation();

    await settleLateResponse(late, jsonResponse(CASE_RESULT));

    expect(reopened).toBeVisible();
    expect(screen.queryByRole("dialog")).toBe(reopened);
    expect(
      screen.queryByRole("region", { name: "Recovery read result" }),
    ).not.toBeInTheDocument();
  });

  it("keeps a newer result when an abandoned request fails late", async () => {
    const api = stubRecoveryApi();
    const late = deferredResponse();
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === `/api/v1/recovery/cases/${CASE_ID}`
      ) {
        return late.promise;
      }
      return undefined;
    });
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    fillRecoveryForm();
    const dialog = await confirmAndSubmit("case");
    await waitFor(() => {
      expect(
        api.requests.filter((request) => request.method === "POST"),
      ).toHaveLength(1);
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alert" }));
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: "Alert" })).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });
    await confirmAndSubmit("alert");
    const result = await screen.findByRole("region", {
      name: "Recovery read result",
    });
    expect(
      within(result).getByText("Legacy unclassified alert"),
    ).toBeVisible();

    await settleLateResponse(
      late,
      errorResponse(403, "FORBIDDEN", "permission denied"),
    );

    const currentResult = screen.getByRole("region", {
      name: "Recovery read result",
    });
    expect(
      within(currentResult).getByText("Legacy unclassified alert"),
    ).toBeVisible();
    expect(
      screen.queryByRole("heading", {
        name: "Administrator access is required.",
      }),
    ).not.toBeInTheDocument();
  });

  it("keeps empty tab panels out of the keyboard tab order", async () => {
    stubRecoveryApi();
    renderRecovery();
    await screen.findByRole("heading", { name: "Recovery read" });
    expect(screen.getByRole("tabpanel")).toHaveAttribute("tabindex", "-1");
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Alert" }));
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: "Alert" })).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });
    expect(screen.getByRole("tabpanel")).toHaveAttribute("tabindex", "-1");
  });

  it("shows no recovery form to non-administrators", async () => {
    const api = stubRecoveryApi({
      me: {
        ...ADMIN_ME,
        roles: ["ANALYST"],
        permissions: ["case:read", "alert:read"],
      },
    });
    renderRecovery();
    expect(
      await screen.findByRole("heading", {
        name: "Administrator access is required.",
      }),
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Review recovery" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByLabelText("Case or alert identifier"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "Recovery" }),
    ).not.toBeInTheDocument();
    expect(
      api.requests.filter((request) => request.method === "POST"),
    ).toHaveLength(0);
  });
});
