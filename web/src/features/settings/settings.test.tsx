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

type Handler = (
  method: string,
  url: URL,
  init?: RequestInit,
) => Response | Promise<Response>;

interface MeFixture {
  id: string;
  email: string;
  displayName: string;
  status: string;
  onCall: boolean;
  roles: string[];
  permissions: string[];
  createdAt: string;
  updatedAt: string;
  version: number;
  avatarUpdatedAt: string | null;
}

function me(overrides: Partial<MeFixture> = {}): MeFixture {
  return {
    id: "user_1",
    email: "analyst@example.test",
    displayName: "Alice Analyst",
    status: "ACTIVE",
    onCall: false,
    roles: ["ANALYST"],
    permissions: ["case:read", "detection:read"],
    createdAt: "2026-12-30T09:00:00Z",
    updatedAt: "2026-12-30T09:00:00Z",
    version: 1,
    avatarUpdatedAt: null,
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function stubApi(handler: Handler): ReturnType<typeof vi.fn> {
  const fetchMock = vi.fn(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const raw =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;
      const url = new URL(raw, "http://localhost");
      const method = (init?.method ?? "GET").toUpperCase();
      return handler(method, url, init);
    },
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function requestBody<T>(init: RequestInit | undefined): T {
  if (typeof init?.body !== "string") {
    throw new Error("request has no JSON body");
  }
  return JSON.parse(init.body) as T;
}

function renderApp(initialEntry: string) {
  const router = createMemoryRouter(routes, { initialEntries: [initialEntry] });
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router, queryClient };
}

const SESSION_A = {
  id: "session-a",
  createdAt: "2026-12-30T08:00:00Z",
  lastUsedAt: "2026-12-30T09:00:00Z",
  idleExpiresAt: "2026-12-30T09:30:00Z",
  absoluteExpiresAt: "2026-12-30T20:00:00Z",
  clientIp: "192.0.2.10",
  userAgent: "Safari / macOS",
  authProvider: "local",
  current: true,
};

const SESSION_B = {
  id: "session-b",
  createdAt: "2026-12-30T07:00:00Z",
  lastUsedAt: "2026-12-30T08:15:00Z",
  idleExpiresAt: "2026-12-30T08:45:00Z",
  absoluteExpiresAt: "2026-12-30T19:00:00Z",
  clientIp: "192.0.2.24",
  userAgent: "Chrome / Windows with a deliberately long user agent string",
  authProvider: "local",
  current: false,
};

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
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
  Element.prototype.scrollIntoView = vi.fn();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("settings navigation", () => {
  it("redirects /settings to the profile and switches tabs", async () => {
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/sessions") {
        return jsonResponse({ data: [SESSION_A] });
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    const { router } = renderApp("/settings");

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/settings/profile");
    });
    expect(
      await screen.findByRole("heading", { name: "My profile" }),
    ).toBeInTheDocument();
    expect(document.title).toBe("My profile · Simple SIEM");

    fireEvent.mouseDown(screen.getByRole("tab", { name: "Security" }));
    expect(
      await screen.findByRole("heading", { name: "Account security" }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/settings/security");

    fireEvent.mouseDown(screen.getByRole("tab", { name: "Login history" }));
    expect(
      await screen.findByRole("heading", { name: "My login history" }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/settings/history");

    fireEvent.mouseDown(screen.getByRole("tab", { name: "Profile" }));
    expect(
      await screen.findByRole("heading", { name: "My profile" }),
    ).toBeInTheDocument();
  });

  it("shows the not-found page for an unknown settings section", async () => {
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    renderApp("/settings/nope");

    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();
  });

  it("links to each settings screen from the account menu", async () => {
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/sessions") {
        return jsonResponse({ data: [SESSION_A] });
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    const { router } = renderApp("/nope");
    await screen.findByRole("heading", { name: "Page not found" });

    fireEvent.click(
      screen.getByRole("button", { name: "Account: Alice Analyst" }),
    );
    expect(
      await screen.findByRole("link", { name: "My profile" }),
    ).toHaveAttribute("href", "/settings/profile");
    expect(screen.getByRole("link", { name: "Account security" })).toHaveAttribute(
      "href",
      "/settings/security",
    );
    expect(screen.getByRole("link", { name: "Login history" })).toHaveAttribute(
      "href",
      "/settings/history",
    );

    fireEvent.click(screen.getByRole("link", { name: "Account security" }));
    expect(
      await screen.findByRole("heading", { name: "Account security" }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/settings/security");
  });

  it("navigates with keyboard-accessible command palette commands", async () => {
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/login-history") {
        return jsonResponse({
          data: [],
          pagination: { page: 1, pageSize: 20, totalItems: 0, totalPages: 0 },
        });
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    const { router } = renderApp("/nope");
    await screen.findByRole("heading", { name: "Page not found" });

    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByPlaceholderText("Type a command…");
    fireEvent.change(input, { target: { value: "login history" } });
    fireEvent.keyDown(input, { key: "Enter" });

    expect(
      await screen.findByRole("heading", { name: "My login history" }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/settings/history");
  });
});

describe("profile settings", () => {
  it("shows the profile with the initials fallback and updates the display name", async () => {
    let current = me();
    const fetchMock = stubApi((method, url, init) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(current);
      }
      if (method === "PATCH" && url.pathname === "/api/v1/me") {
        const body = requestBody<{ displayName: string; version: number }>(init);
        expect(body.version).toBe(1);
        current = {
          ...current,
          displayName: body.displayName,
          version: current.version + 1,
          updatedAt: "2026-12-30T10:00:00Z",
        };
        return jsonResponse(current);
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    const { queryClient } = renderApp("/settings/profile");

    expect(
      await screen.findByRole("heading", { name: "My profile" }),
    ).toBeInTheDocument();
    const name = await screen.findByLabelText("Display name");
    expect(
      screen.getByRole("img", { name: "Profile photo placeholder: AA" }),
    ).toHaveTextContent("AA");
    expect(name).toHaveValue("Alice Analyst");
    expect(screen.getByLabelText("Email")).toHaveValue("analyst@example.test");
    expect(screen.getByLabelText("Email")).toHaveAttribute("readonly");
    expect(
      screen.getByRole("button", { name: "Remove photo" }),
    ).toBeDisabled();

    fireEvent.change(name, { target: { value: "   " } });
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Enter a display name.")).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(([, init]) => init?.method === "PATCH"),
    ).toBe(false);

    fireEvent.change(name, { target: { value: "  Alice Updated  " } });
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("Profile saved.")).toBeInTheDocument();
    expect(name).toHaveValue("Alice Updated");
    expect(
      screen.getByRole("button", { name: "Account: Alice Updated" }),
    ).toBeInTheDocument();
    const patchCall = fetchMock.mock.calls.find(
      ([, init]) => init?.method === "PATCH",
    );
    expect(requestBody(patchCall?.[1])).toEqual({
      displayName: "Alice Updated",
      version: 1,
    });
    expect(queryClient.getQueryData(["me"])).toMatchObject({
      displayName: "Alice Updated",
      version: 2,
      permissions: ["case:read", "detection:read"],
      avatarUpdatedAt: null,
    });
    const navigation = screen.getByRole("navigation", { name: "Main" });
    expect(
      within(navigation).getByRole("link", { name: "Detections" }),
    ).toBeInTheDocument();
  });

  it("keeps the draft and explains a failed profile save", async () => {
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "PATCH" && url.pathname === "/api/v1/me") {
        return jsonResponse(
          { error: { code: "INTERNAL_ERROR", message: "boom" } },
          500,
        );
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    renderApp("/settings/profile");
    const name = await screen.findByLabelText("Display name");
    fireEvent.change(name, { target: { value: "Draft Name" } });
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));

    expect(
      await screen.findByText("Could not save your profile. Try again."),
    ).toBeInTheDocument();
    expect(name).toHaveValue("Draft Name");
  });

  it("validates photo files, uploads, displays and removes the avatar", async () => {
    let current = me();
    const avatarBytes = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
    const fetchMock = stubApi(async (method, url, init) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(current);
      }
      if (method === "PUT" && url.pathname === "/api/v1/me/avatar") {
        const body = requestBody<{ image: string }>(init);
        expect(body.image).toBe(btoa(String.fromCharCode(...avatarBytes)));
        current = { ...current, avatarUpdatedAt: "2026-12-30T12:00:00Z" };
        return jsonResponse(current);
      }
      if (method === "GET" && url.pathname === "/api/v1/me/avatar") {
        return new Response(avatarBytes, {
          status: 200,
          headers: { "Content-Type": "image/png" },
        });
      }
      if (method === "DELETE" && url.pathname === "/api/v1/me/avatar") {
        current = { ...current, avatarUpdatedAt: null };
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    const { queryClient } = renderApp("/settings/profile");
    await screen.findByRole("heading", { name: "My profile" });
    await screen.findByLabelText("Display name");

    const fileInput = document.querySelector<HTMLInputElement>(
      'input[type="file"]',
    );
    expect(fileInput).not.toBeNull();
    expect(
      screen.getByRole("img", { name: "Profile photo placeholder: AA" }),
    ).toBeInTheDocument();

    fireEvent.change(fileInput as HTMLInputElement, {
      target: {
        files: [new File(["hello"], "note.txt", { type: "text/plain" })],
      },
    });
    expect(
      await screen.findByText("Photo must be a PNG, JPEG, or GIF image."),
    ).toBeInTheDocument();

    fireEvent.change(fileInput as HTMLInputElement, {
      target: {
        files: [
          new File([new Uint8Array(1024 * 1024 + 1)], "large.png", {
            type: "image/png",
          }),
        ],
      },
    });
    expect(
      await screen.findByText("Photo must be 1 MB or smaller."),
    ).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(([, init]) => init?.method === "PUT"),
    ).toBe(false);

    fireEvent.change(fileInput as HTMLInputElement, {
      target: {
        files: [
          new File([avatarBytes], "photo.png", { type: "image/png" }),
        ],
      },
    });
    expect(await screen.findByText("Photo updated.")).toBeInTheDocument();
    const image = await screen.findByRole("img", { name: "Profile photo" });
    expect(image).toHaveAttribute(
      "src",
      `data:image/png;base64,${btoa(String.fromCharCode(...avatarBytes))}`,
    );
    expect(
      screen.queryByRole("img", { name: "Profile photo placeholder: AA" }),
    ).not.toBeInTheDocument();
    expect(queryClient.getQueryData(["me"])).toMatchObject({
      permissions: ["case:read", "detection:read"],
      avatarUpdatedAt: "2026-12-30T12:00:00Z",
    });

    const remove = screen.getByRole("button", { name: "Remove photo" });
    expect(remove).toBeEnabled();
    fireEvent.click(remove);
    expect(await screen.findByText("Photo removed.")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByRole("img", { name: "Profile photo" })).not.toBeInTheDocument();
    });
    expect(
      screen.getByRole("img", { name: "Profile photo placeholder: AA" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove photo" })).toBeDisabled();
    expect(queryClient.getQueryData(["me"])).toMatchObject({
      permissions: ["case:read", "detection:read"],
      avatarUpdatedAt: null,
    });
  });
});

describe("account security", () => {
  it("shows the current session, revokes another and changes the password", async () => {
    let sessions = [SESSION_A, SESSION_B];
    const fetchMock = stubApi((method, url, init) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/sessions") {
        return jsonResponse({ data: sessions });
      }
      if (
        method === "POST" &&
        url.pathname === "/api/v1/me/sessions/session-b/revoke"
      ) {
        sessions = sessions.filter((session) => session.id !== "session-b");
        return new Response(null, { status: 204 });
      }
      if (method === "POST" && url.pathname === "/api/v1/me/password") {
        requestBody(init);
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    renderApp("/settings/security");
    expect(
      await screen.findByRole("heading", { name: "Account security" }),
    ).toBeInTheDocument();

    const list = await screen.findByRole("list", { name: "Active sessions" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent("Safari / macOS");
    expect(items[0]).toHaveTextContent("192.0.2.10");
    expect(within(items[0]).getByText("Current")).toBeInTheDocument();
    expect(
      within(items[0]).queryByRole("button", { name: "Revoke session" }),
    ).not.toBeInTheDocument();
    expect(items[1]).toHaveTextContent(
      "Chrome / Windows with a deliberately long user agent string",
    );
    expect(items[1]).toHaveTextContent("192.0.2.24");

    fireEvent.click(
      within(items[1]).getByRole("button", { name: "Revoke session" }),
    );
    expect(await screen.findByText("Session revoked.")).toBeInTheDocument();
    await waitFor(() => {
      expect(
        within(screen.getByRole("list", { name: "Active sessions" })).getAllByRole(
          "listitem",
        ),
      ).toHaveLength(1);
    });

    const current = screen.getByLabelText("Current password");
    const newPassword = screen.getByLabelText("New password");
    const confirm = screen.getByLabelText("Confirm new password");
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(
      await screen.findByText("Enter your current password."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("New password must be at least 12 characters."),
    ).toBeInTheDocument();

    fireEvent.change(current, { target: { value: "old password" } });
    fireEvent.change(newPassword, { target: { value: "a whole new password" } });
    fireEvent.change(confirm, { target: { value: "different password" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(
      await screen.findByText("New passwords do not match."),
    ).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(
        ([, init]) => init?.method === "POST" && init.body?.toString().includes("newPassword"),
      ),
    ).toBe(false);

    fireEvent.change(confirm, { target: { value: "a whole new password" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(
      await screen.findByText("Password changed. Other sessions were signed out."),
    ).toBeInTheDocument();
    expect(current).toHaveValue("");
    expect(newPassword).toHaveValue("");
    const passwordCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        init?.method === "POST" && String(input).endsWith("/api/v1/me/password"),
    );
    expect(requestBody(passwordCall?.[1])).toEqual({
      currentPassword: "old password",
      newPassword: "a whole new password",
    });
  });

  it("shows the server message for a wrong current password", async () => {
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/sessions") {
        return jsonResponse({ data: [SESSION_A] });
      }
      if (method === "POST" && url.pathname === "/api/v1/me/password") {
        return jsonResponse(
          {
            error: {
              code: "VALIDATION_ERROR",
              message: "current password is incorrect",
            },
          },
          400,
        );
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    renderApp("/settings/security");
    await screen.findByRole("heading", { name: "Account security" });
    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "wrong password" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "a whole new password" },
    });
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "a whole new password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    expect(
      await screen.findByText("Current password is incorrect."),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Current password")).toHaveValue(
      "wrong password",
    );
  });
});

interface HistoryEntry {
  id: string;
  createdAt: string;
  outcome: "SUCCESS" | "FAILED";
  clientIp: string | null;
  userAgent: string | null;
}

function historyPage(
  data: HistoryEntry[],
  page: number,
  totalItems: number,
  totalPages: number,
) {
  return {
    data,
    pagination: { page, pageSize: 20, totalItems, totalPages },
  };
}

const LONG_AGENT =
  "Mozilla/5.0 (X11; Linux x86_64) " +
  "A".repeat(140) +
  " <img src=x onerror=alert(1)>";

describe("login history", () => {
  it("renders legacy gaps as unavailable, text agents, and pages with URLs", async () => {
    const firstPage = [
      {
        id: "entry-1",
        createdAt: "2026-12-30T14:32:00Z",
        outcome: "SUCCESS" as const,
        clientIp: "192.0.2.10",
        userAgent: "Safari / macOS",
      },
      {
        id: "entry-2",
        createdAt: "2026-12-30T14:28:00Z",
        outcome: "FAILED" as const,
        clientIp: null,
        userAgent: null,
      },
    ];
    const secondPage = [
      {
        id: "entry-3",
        createdAt: "2026-12-30T09:00:00Z",
        outcome: "FAILED" as const,
        clientIp: "198.51.100.5",
        userAgent: LONG_AGENT,
      },
    ];
    const fetchMock = stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/login-history") {
        const page = Number(url.searchParams.get("page") ?? "1");
        expect(url.searchParams.get("pageSize")).toBe("20");
        return jsonResponse(
          page === 2
            ? historyPage(secondPage, 2, 3, 2)
            : historyPage(firstPage, 1, 3, 2),
        );
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    const { router } = renderApp("/settings/history");
    expect(
      await screen.findByRole("heading", { name: "My login history" }),
    ).toBeInTheDocument();

    const table = await screen.findByRole("table", { name: "Login history" });
    expect(within(table).getByRole("columnheader", { name: "Time" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Outcome" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "IP address" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "User agent" })).toBeInTheDocument();
    expect(within(table).getByText("Success")).toBeInTheDocument();
    expect(within(table).getByText("Failed")).toBeInTheDocument();
    expect(within(table).getByText("192.0.2.10")).toBeInTheDocument();
    expect(within(table).getByText("Safari / macOS")).toBeInTheDocument();
    expect(within(table).getAllByText("Unavailable")).toHaveLength(2);
    expect(within(table).queryByRole("img")).not.toBeInTheDocument();
    expect(screen.getByText(/Page 1 of 2/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("?page=2");
    });
    expect(await screen.findByText(LONG_AGENT)).toBeInTheDocument();
    expect(within(table).queryByText("Safari / macOS")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next page" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Previous page" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("");
    });
    expect(await screen.findByText("Safari / macOS")).toBeInTheDocument();
    const historyCalls = fetchMock.mock.calls
      .filter(([input]) => String(input).includes("/api/v1/me/login-history"))
      .map(([input]) => String(input));
    expect(historyCalls.filter((url) => url.includes("page=2"))).toHaveLength(1);
    expect(historyCalls.filter((url) => !url.includes("page=2")).length).toBeGreaterThanOrEqual(2);
  });

  it("labels compact entries and keeps long IP and user agent values as text", async () => {
    const longIpv6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/login-history") {
        return jsonResponse(
          historyPage(
            [
              {
                id: "entry-1",
                createdAt: "2026-12-30T14:32:00Z",
                outcome: "SUCCESS",
                clientIp: longIpv6,
                userAgent: LONG_AGENT,
              },
            ],
            1,
            1,
            1,
          ),
        );
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    renderApp("/settings/history");
    const table = await screen.findByRole("table", { name: "Login history" });
    const value = await within(table).findByText(longIpv6);
    const row = value.closest("tr");
    expect(row).not.toBeNull();
    if (row === null) {
      throw new Error("login history entry is not in a row");
    }
    expect(within(row).getByText("Time:")).toBeInTheDocument();
    expect(within(row).getByText("Outcome:")).toBeInTheDocument();
    expect(within(row).getByText("IP address")).toBeInTheDocument();
    expect(within(row).getByText("User agent")).toBeInTheDocument();
    expect(within(row).getByText("Success")).toBeInTheDocument();
    expect(within(row).getByText(LONG_AGENT)).toBeInTheDocument();
    expect(within(row).queryByRole("img")).not.toBeInTheDocument();
  });

  it("shows loading and empty states", async () => {
    let resolveHistory: ((response: Response) => void) | undefined;
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/login-history") {
        return new Promise<Response>((resolve) => {
          resolveHistory = resolve;
        });
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    renderApp("/settings/history");
    await screen.findByRole("heading", { name: "My login history" });
    const table = await screen.findByRole("table", { name: "Login history" });
    expect(table).toHaveAttribute("aria-busy", "true");
    expect(document.querySelectorAll(".skeleton").length).toBeGreaterThan(0);
    resolveHistory?.(jsonResponse(historyPage([], 1, 0, 0)));
    expect(
      await screen.findByText("No login activity recorded yet."),
    ).toBeInTheDocument();
  });

  it("retries login history after a failure", async () => {
    let historyCalls = 0;
    stubApi((method, url) => {
      if (method === "GET" && url.pathname === "/api/v1/me") {
        return jsonResponse(me());
      }
      if (method === "GET" && url.pathname === "/api/v1/me/login-history") {
        historyCalls += 1;
        if (historyCalls === 1) {
          return jsonResponse(
            { error: { code: "INTERNAL_ERROR", message: "boom" } },
            500,
          );
        }
        return jsonResponse(
          historyPage(
            [
              {
                id: "entry-1",
                createdAt: "2026-12-30T14:32:00Z",
                outcome: "SUCCESS",
                clientIp: "192.0.2.10",
                userAgent: "Safari / macOS",
              },
            ],
            1,
            1,
            1,
          ),
        );
      }
      throw new Error(`unexpected ${method} ${url.pathname}`);
    });
    renderApp("/settings/history");
    expect(
      await screen.findByText("Could not load login history."),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Safari / macOS")).toBeInTheDocument();
  });
});
