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
import type { MeResponse, Role, User, UserStatus } from "../../api/types";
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

interface RoleDefinition {
  name: string;
  description: string;
  permissions: string[];
  builtIn?: boolean;
  grants?: { accessTag: string; permissions: string[] }[];
}

interface StubOptions {
  me?: MeResponse;
  users?: User[];
  roles?: RoleDefinition[];
}

type StubResponse = Response | Promise<Response>;

const ADMIN_ID = "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e01";
const SAM_ID = "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e02";
const JO_ID = "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e03";
const USER_51_ID = "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e33";

const ADMIN_ME: MeResponse = {
  id: ADMIN_ID,
  email: "admin@example.test",
  displayName: "Ada Admin",
  status: "ACTIVE",
  onCall: false,
  roles: ["ADMIN"],
  permissions: [
    "audit:read",
    "case:read",
    "role:assign",
    "user:read",
    "user:write",
  ],
  createdAt: "2026-12-30T10:00:00Z",
  updatedAt: "2026-12-30T10:00:00Z",
  version: 1,
  avatarUpdatedAt: null,
};

const ROLE_DEFINITIONS: RoleDefinition[] = [
  {
    name: "ADMIN",
    description: "Full system administration",
    permissions: [
      "audit:read",
      "case:read",
      "role:assign",
      "user:read",
      "user:write",
    ],
  },
  {
    name: "ANALYST",
    description: "Work alerts and cases",
    permissions: ["alert:read", "case:close", "case:read", "case:write"],
  },
  {
    name: "READ_ONLY",
    description: "View alerts and cases",
    permissions: ["alert:read", "case:read"],
  },
  {
    name: "SECURITY_ENGINEER",
    description: "Manage detections and pipelines",
    permissions: ["audit:read", "detection:read"],
  },
  {
    name: "SERVICE",
    description: "Automation identity",
    permissions: [],
  },
];

function user(partial: Partial<User> & Pick<User, "id" | "email" | "displayName">): User {
  return {
    status: "ACTIVE",
    onCall: false,
    roles: [],
    createdAt: "2026-12-30T10:00:00Z",
    updatedAt: "2026-12-30T10:00:00Z",
    version: 1,
    ...partial,
  };
}

const USERS: User[] = [
  user({
    id: ADMIN_ID,
    email: "admin@example.test",
    displayName: "Ada Admin",
    roles: ["ADMIN"],
  }),
  user({
    id: SAM_ID,
    email: "sam@example.test",
    displayName: "Sam Rivera",
    status: "INVITED",
    roles: ["ANALYST", "READ_ONLY"],
    version: 2,
  }),
  user({
    id: JO_ID,
    email: "jo@example.test",
    displayName: "Jo Reader",
    status: "DISABLED",
    roles: ["READ_ONLY"],
  }),
];

function manyUsers(count: number): User[] {
  return Array.from({ length: count }, (_, index) => {
    const number = index + 1;
    return user({
      id: `0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e${number.toString(16).padStart(2, "0")}`,
      email: `user${number}@example.test`,
      displayName: number === 1 ? "Ada Admin" : `User ${number}`,
      roles: number === 1 ? ["ADMIN"] : ["READ_ONLY"],
    });
  });
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse({ error: { code, message, details: {} } }, status);
}

function stubAdminApi(options: StubOptions = {}) {
  const me = options.me ?? ADMIN_ME;
  const state = {
    me: {
      ...me,
      roles: [...me.roles],
      permissions: [...me.permissions],
    },
    users: (options.users ?? USERS).map((item) => ({
      ...item,
      roles: [...item.roles],
    })),
    roles: (options.roles ?? ROLE_DEFINITIONS).map((role) => ({
      ...role,
      permissions: [...role.permissions],
    })),
  };
  const requests: RecordedRequest[] = [];
  let override:
    | ((request: RecordedRequest) => StubResponse | undefined)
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
    if (url.pathname === "/api/v1/roles" && method === "GET") {
      return jsonResponse({ data: state.roles });
    }
    if (url.pathname === "/api/v1/users" && method === "GET") {
      const page = Number(url.searchParams.get("page") ?? "1");
      const pageSize = Number(url.searchParams.get("pageSize") ?? "50");
      const data = state.users.slice((page - 1) * pageSize, page * pageSize);
      return jsonResponse({
        data,
        pagination: {
          page,
          pageSize,
          totalItems: state.users.length,
          totalPages: Math.ceil(state.users.length / pageSize),
        },
      });
    }
    if (url.pathname === "/api/v1/users" && method === "POST") {
      const request = body as {
        email: string;
        displayName: string;
        roles?: string[];
      };
      const created = user({
        id: "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e09",
        email: request.email.toLowerCase(),
        displayName: request.displayName,
        status: "INVITED",
        roles: (request.roles ?? []) as Role[],
      });
      state.users.push(created);
      return jsonResponse(created, 201);
    }

    const roleMatch = /^\/api\/v1\/users\/([^/]+)\/roles(?:\/([^/]+))?$/.exec(
      url.pathname,
    );
    if (roleMatch !== null) {
      const target = state.users.find((item) => item.id === roleMatch[1]);
      if (target === undefined) {
        return errorResponse(404, "NOT_FOUND", "user not found");
      }
      const roleName = roleMatch[2] === undefined
        ? (body as { role: string }).role
        : decodeURIComponent(roleMatch[2]);
      if (method === "POST") {
        if (!target.roles.includes(roleName as Role)) {
          target.roles = [...target.roles, roleName as Role].sort();
          target.version += 1;
        }
        return jsonResponse(target);
      }
      if (method === "DELETE") {
        if (roleName === "ADMIN" && target.roles.includes("ADMIN")) {
          const activeAdmins = state.users.filter(
            (item) => item.status === "ACTIVE" && item.roles.includes("ADMIN"),
          );
          if (activeAdmins.length <= 1) {
            return errorResponse(
              409,
              "STATE_CONFLICT",
              "the last active admin cannot be removed",
            );
          }
        }
        target.roles = target.roles.filter((role) => role !== roleName);
        target.version += 1;
        return jsonResponse(target);
      }
    }

    const statusMatch = /^\/api\/v1\/users\/([^/]+)\/(disable|enable)$/.exec(
      url.pathname,
    );
    if (statusMatch !== null && method === "POST") {
      const target = state.users.find((item) => item.id === statusMatch[1]);
      if (target === undefined) {
        return errorResponse(404, "NOT_FOUND", "user not found");
      }
      const version = (body as { version: number }).version;
      if (version !== target.version) {
        return errorResponse(
          409,
          "VERSION_CONFLICT",
          "the user was changed by someone else",
        );
      }
      if (statusMatch[2] === "disable" && target.id === state.me.id) {
        return errorResponse(
          409,
          "STATE_CONFLICT",
          "cannot disable your own account",
        );
      }
      const status: UserStatus =
        statusMatch[2] === "disable" ? "DISABLED" : "ACTIVE";
      target.status = status;
      target.version += 1;
      return jsonResponse(target);
    }

    const detailMatch = /^\/api\/v1\/users\/([^/]+)$/.exec(url.pathname);
    if (detailMatch !== null && method === "GET") {
      const target = state.users.find((item) => item.id === detailMatch[1]);
      if (target === undefined) {
        return errorResponse(404, "NOT_FOUND", "user not found");
      }
      return jsonResponse(target);
    }

    throw new Error(`unexpected request ${method} ${url.pathname}`);
  });

  vi.stubGlobal("fetch", fetchMock);

  return {
    state,
    requests,
    setOverride(
      handler:
        | ((request: RecordedRequest) => StubResponse | undefined)
        | undefined,
    ) {
      override = handler;
    },
  };
}

function renderAdmin(path = "/admin/users") {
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

async function chooseOption(
  trigger: HTMLElement,
  optionName: string,
): Promise<void> {
  fireEvent.pointerDown(trigger, { button: 0, pointerType: "mouse" });
  fireEvent.click(await screen.findByRole("option", { name: optionName }));
}

async function openDetail(name: string): Promise<HTMLElement> {
  const detail = await screen.findByRole("region", { name: "User details" });
  await within(detail).findByRole("heading", { name });
  return detail;
}

const ResizeObserverStub = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

beforeEach(() => {
  vi.stubGlobal("ResizeObserver", ResizeObserverStub);
  Element.prototype.scrollIntoView = vi.fn();
  HTMLElement.prototype.hasPointerCapture = vi.fn(() => false);
  HTMLElement.prototype.setPointerCapture = vi.fn();
  HTMLElement.prototype.releasePointerCapture = vi.fn();
  window.localStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  window.localStorage.clear();
});

describe("admin users access and navigation", () => {
  it("shows the Users link and command to a session with user:read", async () => {
    stubAdminApi();
    renderAdmin();

    await screen.findByRole("heading", { name: "Users" });
    const navigation = screen.getByRole("navigation", { name: "Main" });
    expect(
      within(navigation).getByRole("link", { name: "Users" }),
    ).toHaveAttribute("href", "/admin/users");

    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByPlaceholderText("Type a command…");
    fireEvent.change(input, { target: { value: "users" } });
    expect(await screen.findByText("Go to Users")).toBeInTheDocument();
  });

  it("navigates to Users from the command palette and clears the selection", async () => {
    stubAdminApi();
    const { router } = renderAdmin(`/admin/users?user=${SAM_ID}`);

    await screen.findByRole("heading", { name: "Sam Rivera" });
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByPlaceholderText("Type a command…");
    fireEvent.change(input, { target: { value: "go to users" } });
    fireEvent.keyDown(input, { key: "Enter" });

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/admin/users");
      expect(router.state.location.search).toBe("");
    });
  });

  it("denies the route without user:read and hides the navigation and command", async () => {
    const api = stubAdminApi({
      me: {
        ...ADMIN_ME,
        id: "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e05",
        email: "analyst@example.test",
        displayName: "Alice Analyst",
        roles: ["ANALYST"],
        permissions: ["alert:read", "case:read", "case:write"],
      },
    });
    renderAdmin();

    expect(
      await screen.findByText("You do not have permission to view users."),
    ).toBeVisible();
    const navigation = screen.getByRole("navigation", { name: "Main" });
    expect(
      within(navigation).queryByRole("link", { name: "Users" }),
    ).not.toBeInTheDocument();

    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByPlaceholderText("Type a command…");
    fireEvent.change(input, { target: { value: "users" } });
    await waitFor(() => {
      expect(screen.queryByText("Go to Users")).not.toBeInTheDocument();
    });
    expect(api.requests.some((request) => request.path.startsWith("/api/v1/users"))).toBe(false);
    expect(api.requests.some((request) => request.path === "/api/v1/roles")).toBe(false);
  });

  it("lists users and shows a selected user's effective permissions", async () => {
    const api = stubAdminApi();
    const { router } = renderAdmin();

    const table = await screen.findByRole("table", { name: "Users" });
    expect(await within(table).findByText("Ada Admin")).toBeVisible();
    expect(await within(table).findByText("Sam Rivera")).toBeVisible();
    expect(await within(table).findByText("Jo Reader")).toBeVisible();

    fireEvent.click(within(table).getByRole("link", { name: "Sam Rivera" }));

    expect(
      await screen.findByRole("heading", { name: "Sam Rivera" }),
    ).toBeVisible();
    expect(router.state.location.search).toBe(`?user=${SAM_ID}`);
    const detail = screen.getByRole("region", { name: "User details" });
    expect(within(detail).getByText("Sam Rivera")).toBeVisible();
    expect(within(detail).getByText("sam@example.test")).toBeVisible();
    expect(within(detail).getByText("Invited")).toBeVisible();
    expect(within(detail).getByText("ANALYST")).toBeVisible();
    expect(within(detail).getByText("READ_ONLY")).toBeVisible();

    const effective = within(detail).getByRole("list", {
      name: "Effective permissions",
    });
    expect(
      within(effective)
        .getAllByRole("listitem")
        .map((item) => item.textContent),
    ).toEqual(["alert:read", "case:close", "case:read", "case:write"]);
    expect(within(effective).queryByText("user:read")).not.toBeInTheDocument();
    expect(api.requests).toContainEqual({
      method: "GET",
      path: "/api/v1/roles",
      body: undefined,
    });
  });

  it("shows effective scoped access from a custom role's grants", async () => {
    stubAdminApi({
      users: [
        user({
          id: ADMIN_ID,
          email: "admin@example.test",
          displayName: "Ada Admin",
          roles: ["ADMIN"],
        }),
        user({
          id: SAM_ID,
          email: "sam@example.test",
          displayName: "Sam Rivera",
          roles: ["IDENTITY_ANALYST"],
        }),
      ],
      roles: [
        ...ROLE_DEFINITIONS,
        {
          name: "IDENTITY_ANALYST",
          description: "Custom access role",
          permissions: ["alert:read", "case:read", "case:write"],
          builtIn: false,
          grants: [
            {
              accessTag: "identity",
              permissions: ["alert:read", "case:read", "case:write"],
            },
          ],
        },
      ],
    });
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const detail = await openDetail("Sam Rivera");
    const scoped = within(detail).getByRole("list", {
      name: "Effective scoped access",
    });
    expect(scoped).toHaveTextContent(
      "identity · alert:read, case:read, case:write",
    );
    expect(
      within(detail).getByRole("list", { name: "Effective permissions" }),
    ).toHaveTextContent("case:write");
  });

  it("qualifies effective permissions for invited and disabled accounts", async () => {
    stubAdminApi();
    renderAdmin(`/admin/users?user=${SAM_ID}`);

    const invited = await openDetail("Sam Rivera");
    expect(
      within(invited).getByText(
        "This account is invited. Assigned role permissions apply after the account is activated.",
      ),
    ).toBeVisible();
    expect(
      within(invited).getByRole("list", { name: "Effective permissions" }),
    ).toBeVisible();

    fireEvent.click(
      within(screen.getByRole("table", { name: "Users" })).getByRole("link", {
        name: "Jo Reader",
      }),
    );
    const disabled = await openDetail("Jo Reader");
    expect(
      within(disabled).getByText(
        "This account is disabled. Assigned role permissions do not apply until the account is enabled.",
      ),
    ).toBeVisible();
    expect(
      within(disabled).getByRole("list", { name: "Effective permissions" }),
    ).toBeVisible();

    fireEvent.click(
      within(screen.getByRole("table", { name: "Users" })).getByRole("link", {
        name: "Ada Admin",
      }),
    );
    const active = await openDetail("Ada Admin");
    expect(
      within(active).queryByText(/This account is (invited|disabled)\./),
    ).not.toBeInTheDocument();
  });
});

describe("user pagination", () => {
  it("loads every page with explicit page and pageSize parameters", async () => {
    const api = stubAdminApi({ users: manyUsers(51) });
    const { router } = renderAdmin();

    const table = await screen.findByRole("table", { name: "Users" });
    expect(await within(table).findByText("Ada Admin")).toBeVisible();
    expect(within(table).queryByText("User 51")).not.toBeInTheDocument();
    expect(screen.getByText("51 users")).toBeVisible();
    expect(screen.getByText("Page 1 of 2")).toBeVisible();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Next page" })).toBeEnabled();
    expect(api.requests).toContainEqual({
      method: "GET",
      path: "/api/v1/users?page=1&pageSize=50",
      body: undefined,
    });

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));

    await waitFor(() => {
      expect(router.state.location.search).toBe("?page=2");
    });
    expect(await within(table).findByText("User 51")).toBeVisible();
    expect(within(table).queryByText("Ada Admin")).not.toBeInTheDocument();
    expect(screen.getByText("Page 2 of 2")).toBeVisible();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Next page" })).toBeDisabled();
    expect(api.requests).toContainEqual({
      method: "GET",
      path: "/api/v1/users?page=2&pageSize=50",
      body: undefined,
    });

    fireEvent.click(screen.getByRole("button", { name: "Previous page" }));

    await waitFor(() => {
      expect(router.state.location.search).toBe("");
    });
    expect(await within(table).findByText("Ada Admin")).toBeVisible();
    expect(within(table).queryByText("User 51")).not.toBeInTheDocument();
  });

  it("preserves the selected user and current page on back from details", async () => {
    stubAdminApi({ users: manyUsers(51) });
    const { router } = renderAdmin();

    const table = await screen.findByRole("table", { name: "Users" });
    expect(await within(table).findByText("Ada Admin")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    const user51 = await screen.findByRole("link", { name: "User 51" });
    fireEvent.click(user51);

    await openDetail("User 51");
    expect(router.state.location.search).toBe(`?page=2&user=${USER_51_ID}`);
    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "User 51" }),
      ).toHaveFocus();
    });

    fireEvent.keyDown(screen.getByRole("heading", { name: "User 51" }), {
      key: "Escape",
    });

    await waitFor(() => {
      expect(router.state.location.search).toBe("?page=2");
    });
    expect(
      screen.queryByRole("region", { name: "User details" }),
    ).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole("link", { name: "User 51" })).toHaveFocus();
    });

    fireEvent.click(screen.getByRole("link", { name: "User 51" }));
    await openDetail("User 51");
    fireEvent.click(screen.getByRole("button", { name: "Back to users" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("?page=2");
    });
    expect(screen.getByRole("link", { name: "User 51" })).toBeVisible();
  });

  it("keeps the selected user when moving between pages", async () => {
    stubAdminApi({ users: manyUsers(51) });
    const { router } = renderAdmin(`/admin/users?user=${ADMIN_ID}`);

    await openDetail("Ada Admin");
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));

    await waitFor(() => {
      expect(router.state.location.search).toBe(
        `?page=2&user=${ADMIN_ID}`,
      );
    });
    expect(await screen.findByText("User 51")).toBeVisible();
    expect(
      screen.getByRole("heading", { name: "Ada Admin" }),
    ).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Back to users" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("?page=2");
    });
    expect(screen.getByRole("link", { name: "User 51" })).toBeVisible();
  });

  it("recovers from an out-of-range page through a valid page control", async () => {
    const api = stubAdminApi({ users: manyUsers(51) });
    const { router } = renderAdmin("/admin/users?page=5");

    expect(await screen.findByText("No users on this page.")).toBeVisible();
    expect(screen.getByText("Available pages: 1 to 2.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Next page" })).toBeDisabled();
    expect(api.requests).toContainEqual({
      method: "GET",
      path: "/api/v1/users?page=5&pageSize=50",
      body: undefined,
    });

    fireEvent.click(screen.getByRole("button", { name: "Go to first page" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("");
    });
    expect(await screen.findByText("Ada Admin")).toBeVisible();

    await act(async () => {
      await router.navigate("/admin/users?page=5");
    });
    expect(await screen.findByText("No users on this page.")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Previous page" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("?page=2");
    });
    expect(await screen.findByText("User 51")).toBeVisible();
    expect(
      api.requests.some((request) => request.path.includes("page=4")),
    ).toBe(false);
  });

  it("shows a retryable error for a failed page and retries the same page", async () => {
    const api = stubAdminApi({ users: manyUsers(51) });
    let pageTwoFails = true;
    api.setOverride((request) =>
      request.method === "GET" &&
      request.path === "/api/v1/users?page=2&pageSize=50" &&
      pageTwoFails
        ? errorResponse(400, "VALIDATION_ERROR", "page unavailable")
        : undefined,
    );
    const { router } = renderAdmin();
    const table = await screen.findByRole("table", { name: "Users" });
    expect(await within(table).findByText("Ada Admin")).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));

    expect(await screen.findByText("Could not load users.")).toBeVisible();
    expect(within(table).queryByText("Ada Admin")).not.toBeInTheDocument();
    expect(router.state.location.search).toBe("?page=2");

    pageTwoFails = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    expect(await within(table).findByText("User 51")).toBeVisible();
    expect(api.requests).toContainEqual({
      method: "GET",
      path: "/api/v1/users?page=2&pageSize=50",
      body: undefined,
    });
  });

  it("removes cached pages on revocation and does not reveal them after access returns", async () => {
    const api = stubAdminApi({ users: manyUsers(51) });
    const { router, queryClient } = renderAdmin();
    const table = await screen.findByRole("table", { name: "Users" });
    expect(await within(table).findByText("Ada Admin")).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("User 51")).toBeVisible();
    expect(
      queryClient.getQueryCache().findAll({
        queryKey: ["admin", "users", "list"],
      }),
    ).toHaveLength(2);

    api.state.me = {
      ...ADMIN_ME,
      roles: [],
      permissions: ["case:read"],
    };
    api.setOverride((request) =>
      request.method === "GET" &&
      (request.path === "/api/v1/roles" ||
        request.path.startsWith("/api/v1/users"))
        ? errorResponse(403, "FORBIDDEN", "permission denied")
        : undefined,
    );
    fireEvent.click(screen.getByRole("button", { name: "Refresh users" }));

    expect(
      await screen.findByText("You do not have permission to view users."),
    ).toBeVisible();
    expect(screen.queryByText("User 51")).not.toBeInTheDocument();
    expect(screen.queryByText("Ada Admin")).not.toBeInTheDocument();
    expect(
      queryClient.getQueryCache().findAll({ queryKey: ["admin"] }),
    ).toHaveLength(0);

    api.state.me = {
      ...ADMIN_ME,
      roles: [...ADMIN_ME.roles],
      permissions: [...ADMIN_ME.permissions],
    };
    api.setOverride(undefined);
    await act(async () => {
      await router.navigate("/cases");
    });
    await waitFor(() => {
      expect(
        within(screen.getByRole("navigation", { name: "Main" })).getByRole(
          "link",
          { name: "Users" },
        ),
      ).toBeVisible();
    });

    let resolvePageTwo: ((response: Response) => void) | undefined;
    api.setOverride((request) => {
      if (
        request.method === "GET" &&
        request.path === "/api/v1/users?page=2&pageSize=50"
      ) {
        return new Promise<Response>((resolve) => {
          resolvePageTwo = resolve;
        });
      }
      return undefined;
    });
    await act(async () => {
      await router.navigate("/admin/users?page=2");
    });

    expect(screen.queryByText("User 51")).not.toBeInTheDocument();
    await waitFor(() => expect(resolvePageTwo).toBeDefined());
    await act(async () => {
      resolvePageTwo!(
        jsonResponse({
          data: [manyUsers(51)[50]],
          pagination: {
            page: 2,
            pageSize: 50,
            totalItems: 51,
            totalPages: 2,
          },
        }),
      );
    });
    expect(await screen.findByText("User 51")).toBeVisible();
  });
});

describe("provisioning and built-in role changes", () => {
  it("creates an invited analyst with the chosen role and selects the account", async () => {
    const api = stubAdminApi();
    renderAdmin();
    await screen.findByRole("table", { name: "Users" });

    fireEvent.click(screen.getByRole("button", { name: "Create user" }));
    const dialog = await screen.findByRole("dialog", { name: "Create user" });
    fireEvent.change(within(dialog).getByLabelText("Email"), {
      target: { value: "new.analyst@example.test" },
    });
    fireEvent.change(within(dialog).getByLabelText("Display name"), {
      target: { value: "New Analyst" },
    });
    fireEvent.click(within(dialog).getByRole("checkbox", { name: "ANALYST" }));
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Create user" }),
    );

    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Create user" }),
      ).not.toBeInTheDocument();
    });
    const detail = await openDetail("New Analyst");
    expect(within(detail).getByText("new.analyst@example.test")).toBeVisible();
    expect(within(detail).getByText("ANALYST")).toBeVisible();
    const effective = within(detail).getByRole("list", {
      name: "Effective permissions",
    });
    expect(
      within(effective)
        .getAllByRole("listitem")
        .map((item) => item.textContent),
    ).toEqual(["alert:read", "case:close", "case:read", "case:write"]);
    expect(api.requests).toContainEqual({
      method: "POST",
      path: "/api/v1/users",
      body: {
        email: "new.analyst@example.test",
        displayName: "New Analyst",
        roles: ["ANALYST"],
      },
    });
    expect(screen.getByRole("status")).toHaveTextContent("Created New Analyst.");
  });

  it("keeps the create dialog open with field errors on invalid and duplicate input", async () => {
    const api = stubAdminApi();
    renderAdmin();
    await screen.findByRole("table", { name: "Users" });

    fireEvent.click(screen.getByRole("button", { name: "Create user" }));
    const dialog = await screen.findByRole("dialog", { name: "Create user" });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Create user" }),
    );
    expect(
      await within(dialog).findByText("Enter a valid email address."),
    ).toBeVisible();
    expect(within(dialog).getByText("Enter a display name.")).toBeVisible();

    api.setOverride((request) =>
      request.method === "POST" && request.path === "/api/v1/users"
        ? errorResponse(409, "STATE_CONFLICT", "email already in use")
        : undefined,
    );
    fireEvent.change(within(dialog).getByLabelText("Email"), {
      target: { value: "taken@example.test" },
    });
    fireEvent.change(within(dialog).getByLabelText("Display name"), {
      target: { value: "Taken Name" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Create user" }),
    );

    expect(
      await within(dialog).findByText("A user with this email already exists."),
    ).toBeVisible();
    expect(within(dialog).getByLabelText("Email")).toHaveValue(
      "taken@example.test",
    );
    expect(within(dialog).getByLabelText("Display name")).toHaveValue(
      "Taken Name",
    );
    expect(screen.getByRole("dialog", { name: "Create user" })).toBeVisible();
  });

  it("clears a failed draft and selected roles when the create dialog reopens", async () => {
    const api = stubAdminApi();
    renderAdmin();
    await screen.findByRole("table", { name: "Users" });

    fireEvent.click(screen.getByRole("button", { name: "Create user" }));
    const dialog = await screen.findByRole("dialog", { name: "Create user" });
    fireEvent.change(within(dialog).getByLabelText("Email"), {
      target: { value: "draft@example.test" },
    });
    fireEvent.change(within(dialog).getByLabelText("Display name"), {
      target: { value: "Draft User" },
    });
    fireEvent.click(within(dialog).getByRole("checkbox", { name: "ANALYST" }));
    api.setOverride((request) =>
      request.method === "POST" && request.path === "/api/v1/users"
        ? errorResponse(409, "STATE_CONFLICT", "email already in use")
        : undefined,
    );
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Create user" }),
    );
    expect(
      await within(dialog).findByText("A user with this email already exists."),
    ).toBeVisible();

    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Create user" }),
      ).not.toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Create user" }));
    const reopened = await screen.findByRole("dialog", { name: "Create user" });
    expect(within(reopened).getByLabelText("Email")).toHaveValue("");
    expect(within(reopened).getByLabelText("Display name")).toHaveValue("");
    expect(
      within(reopened).queryByText("A user with this email already exists."),
    ).not.toBeInTheDocument();
    expect(
      within(reopened).getByRole("checkbox", { name: "ANALYST" }),
    ).not.toBeChecked();
  });

  it("assigns and removes a built-in role and updates effective access", async () => {
    const api = stubAdminApi({
      users: [
        user({
          id: ADMIN_ID,
          email: "admin@example.test",
          displayName: "Ada Admin",
          roles: ["ADMIN"],
        }),
        user({
          id: SAM_ID,
          email: "sam@example.test",
          displayName: "Sam Rivera",
          status: "INVITED",
          roles: ["READ_ONLY"],
          version: 2,
        }),
      ],
    });
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const detail = await openDetail("Sam Rivera");

    expect(
      within(detail).getByRole("button", { name: "Remove READ_ONLY role" }),
    ).toBeVisible();
    const roleSelect = within(detail).getByRole("combobox", {
      name: "Assign role",
    });
    await chooseOption(roleSelect, "ANALYST");
    fireEvent.click(
      within(detail).getByRole("button", { name: "Assign role" }),
    );

    await waitFor(() => {
      expect(api.requests).toContainEqual({
        method: "POST",
        path: `/api/v1/users/${SAM_ID}/roles`,
        body: { role: "ANALYST" },
      });
    });
    expect(
      await within(detail).findByText("Assigned ANALYST to Sam Rivera."),
    ).toBeVisible();
    expect(
      within(detail).getByRole("button", { name: "Remove ANALYST role" }),
    ).toBeVisible();
    expect(
      within(detail)
        .getByRole("list", { name: "Effective permissions" })
        .textContent,
    ).toContain("case:close");

    fireEvent.click(
      within(detail).getByRole("button", { name: "Remove ANALYST role" }),
    );

    await waitFor(() => {
      expect(api.requests).toContainEqual({
        method: "DELETE",
        path: `/api/v1/users/${SAM_ID}/roles/ANALYST`,
        body: undefined,
      });
    });
    expect(
      await within(detail).findByText("Removed ANALYST from Sam Rivera."),
    ).toBeVisible();
    expect(
      within(detail).queryByRole("button", { name: "Remove ANALYST role" }),
    ).not.toBeInTheDocument();
    expect(
      within(detail)
        .getByRole("list", { name: "Effective permissions" })
        .textContent,
    ).toBe("alert:readcase:read");
  });

  it("disables and enables an account and protects the current account", async () => {
    const api = stubAdminApi();
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const detail = await openDetail("Sam Rivera");

    fireEvent.click(
      within(detail).getByRole("button", { name: "Disable account" }),
    );
    await waitFor(() => {
      expect(api.requests).toContainEqual({
        method: "POST",
        path: `/api/v1/users/${SAM_ID}/disable`,
        body: { version: 2 },
      });
    });
    expect(
      await within(detail).findByText("Disabled Sam Rivera."),
    ).toBeVisible();
    expect(within(detail).getByText("Disabled")).toBeVisible();

    fireEvent.click(
      within(detail).getByRole("button", { name: "Enable account" }),
    );
    await waitFor(() => {
      expect(api.requests).toContainEqual({
        method: "POST",
        path: `/api/v1/users/${SAM_ID}/enable`,
        body: { version: 3 },
      });
    });
    expect(await within(detail).findByText("Enabled Sam Rivera.")).toBeVisible();
    expect(within(detail).getByText("Active")).toBeVisible();

    fireEvent.click(
      within(screen.getByRole("table", { name: "Users" })).getByRole("link", {
        name: "Ada Admin",
      }),
    );
    const ownDetail = await openDetail("Ada Admin");
    expect(
      within(ownDetail).getByRole("button", { name: "Disable account" }),
    ).toBeDisabled();
    expect(
      within(ownDetail).getByText("You cannot disable your own account."),
    ).toBeVisible();
  });

  it("explains the last-admin rejection and keeps the role", async () => {
    const api = stubAdminApi();
    renderAdmin(`/admin/users?user=${ADMIN_ID}`);
    const detail = await openDetail("Ada Admin");

    fireEvent.click(
      within(detail).getByRole("button", { name: "Remove ADMIN role" }),
    );

    expect(await within(detail).findByRole("alert")).toHaveTextContent(
      "The last active admin cannot be removed or disabled. Assign ADMIN to another active user first.",
    );
    expect(
      within(detail).getByRole("button", { name: "Remove ADMIN role" }),
    ).toBeVisible();
    expect(
      within(detail)
        .getByRole("list", { name: "Effective permissions" })
        .textContent,
    ).toContain("user:read");
    expect(api.requests).toContainEqual({
      method: "DELETE",
      path: `/api/v1/users/${ADMIN_ID}/roles/ADMIN`,
      body: undefined,
    });
  });
});

describe("distinct admin permissions", () => {
  it("shows a read-only view for a session with only user:read", async () => {
    stubAdminApi({
      me: {
        ...ADMIN_ME,
        roles: [],
        permissions: ["user:read"],
      },
    });
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const detail = await openDetail("Sam Rivera");

    expect(
      screen.getByText(
        "Read-only access: you can view users and their effective permissions.",
      ),
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Create user" }),
    ).not.toBeInTheDocument();
    expect(
      within(detail).queryByRole("button", { name: "Disable account" }),
    ).not.toBeInTheDocument();
    expect(
      within(detail).queryByRole("button", { name: /^Remove .* role$/ }),
    ).not.toBeInTheDocument();
    expect(
      within(detail).queryByRole("combobox", { name: "Assign role" }),
    ).not.toBeInTheDocument();
    expect(
      within(detail).getByText("Role changes require role:assign."),
    ).toBeVisible();
    expect(
      within(detail).getByText("Account changes require user:write."),
    ).toBeVisible();
    expect(
      within(detail).getByRole("list", { name: "Effective permissions" }),
    ).toBeVisible();
  });

  it("creates accounts without roles when user:write lacks role:assign", async () => {
    const api = stubAdminApi({
      me: {
        ...ADMIN_ME,
        roles: [],
        permissions: ["user:read", "user:write"],
      },
    });
    renderAdmin();
    await screen.findByRole("table", { name: "Users" });

    expect(
      screen.getByText(
        "You can create, disable, and enable accounts, but changing roles requires role:assign.",
      ),
    ).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Create user" }));
    const dialog = await screen.findByRole("dialog", { name: "Create user" });
    expect(
      within(dialog).queryByRole("checkbox", { name: "ANALYST" }),
    ).not.toBeInTheDocument();
    expect(
      within(dialog).getByText(/do not include role:assign/),
    ).toBeVisible();
    fireEvent.change(within(dialog).getByLabelText("Email"), {
      target: { value: "roleless@example.test" },
    });
    fireEvent.change(within(dialog).getByLabelText("Display name"), {
      target: { value: "Roleless User" },
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Create user" }),
    );

    await waitFor(() => {
      expect(api.requests).toContainEqual({
        method: "POST",
        path: "/api/v1/users",
        body: { email: "roleless@example.test", displayName: "Roleless User" },
      });
    });
    const detail = await openDetail("Roleless User");
    expect(within(detail).queryByRole("button", { name: "Disable account" })).toBeVisible();
    expect(
      within(detail).queryByRole("button", { name: /^Remove .* role$/ }),
    ).not.toBeInTheDocument();
    expect(
      within(detail).queryByRole("combobox", { name: "Assign role" }),
    ).not.toBeInTheDocument();
  });

  it("changes roles without account controls when role:assign lacks user:write", async () => {
    stubAdminApi({
      me: {
        ...ADMIN_ME,
        roles: [],
        permissions: ["user:read", "role:assign"],
      },
    });
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const detail = await openDetail("Sam Rivera");

    expect(
      screen.getByText(
        "You can assign and remove roles, but creating, disabling, or enabling accounts requires user:write.",
      ),
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Create user" }),
    ).not.toBeInTheDocument();
    expect(
      within(detail).getByRole("button", { name: "Remove ANALYST role" }),
    ).toBeVisible();
    expect(
      within(detail).getByRole("combobox", { name: "Assign role" }),
    ).toBeVisible();
    expect(
      within(detail).queryByRole("button", { name: "Disable account" }),
    ).not.toBeInTheDocument();
    expect(
      within(detail).getByText("Account changes require user:write."),
    ).toBeVisible();
  });
});

describe("stale state, denial, and recovery", () => {
  it("reloads a user after a version conflict and applies the change with the fresh version", async () => {
    const api = stubAdminApi();
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const detail = await openDetail("Sam Rivera");
    const target = api.state.users.find((item) => item.id === SAM_ID);
    if (target === undefined) {
      throw new Error("missing Sam fixture");
    }
    // Another session changed the account after this page loaded version 2.
    target.version = 3;

    fireEvent.click(
      within(detail).getByRole("button", { name: "Disable account" }),
    );
    const alert = await within(detail).findByRole("alert");
    expect(alert).toHaveTextContent(
      "This user changed in another session. Reload the user before trying again.",
    );
    fireEvent.click(within(alert).getByRole("button", { name: "Reload user" }));

    await waitFor(() => {
      expect(
        api.requests.filter(
          (request) =>
            request.method === "GET" &&
            request.path === `/api/v1/users/${SAM_ID}`,
        ).length,
      ).toBeGreaterThan(1);
    });
    await waitFor(() => {
      expect(within(detail).queryByRole("alert")).not.toBeInTheDocument();
    });

    fireEvent.click(
      within(detail).getByRole("button", { name: "Disable account" }),
    );
    await waitFor(() => {
      expect(api.requests).toContainEqual({
        method: "POST",
        path: `/api/v1/users/${SAM_ID}/disable`,
        body: { version: 3 },
      });
    });
    expect(
      await within(detail).findByText("Disabled Sam Rivera."),
    ).toBeVisible();
  });

  it("shows a not-found state for an unknown selected user and returns to the list", async () => {
    const unknownId = "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e99";
    stubAdminApi();
    const { router } = renderAdmin(`/admin/users?user=${unknownId}`);

    expect(await screen.findByText("User not found.")).toBeVisible();
    const back = screen.getByRole("button", { name: "Back to users" });
    fireEvent.click(back);

    await waitFor(() => {
      expect(router.state.location.search).toBe("");
    });
    expect(
      await screen.findByRole("table", { name: "Users" }),
    ).toBeInTheDocument();
  });

  it("clears cached users and hides the Users navigation when access is revoked during refresh", async () => {
    const api = stubAdminApi();
    const { queryClient } = renderAdmin();
    await screen.findByRole("table", { name: "Users" });
    expect(await screen.findByText("Sam Rivera")).toBeVisible();

    api.state.me = {
      ...ADMIN_ME,
      roles: [],
      permissions: ["case:read"],
    };
    api.setOverride((request) =>
      request.method === "GET" &&
      (request.path === "/api/v1/roles" ||
        request.path.startsWith("/api/v1/users"))
        ? errorResponse(403, "FORBIDDEN", "permission denied")
        : undefined,
    );
    fireEvent.click(screen.getByRole("button", { name: "Refresh users" }));

    expect(
      await screen.findByText("You do not have permission to view users."),
    ).toBeVisible();
    expect(screen.queryByText("Sam Rivera")).not.toBeInTheDocument();
    expect(screen.queryByText("admin@example.test")).not.toBeInTheDocument();
    const navigation = screen.getByRole("navigation", { name: "Main" });
    await waitFor(() => {
      expect(
        within(navigation).queryByRole("link", { name: "Users" }),
      ).not.toBeInTheDocument();
    });
    expect(
      queryClient.getQueryCache().findAll({ queryKey: ["admin"] }),
    ).toHaveLength(0);
  });

  it("does not show stale role denial when user:read is restored in the same session", async () => {
    const api = stubAdminApi();
    const { router, queryClient } = renderAdmin(`/admin/users?user=${SAM_ID}`);
    await openDetail("Sam Rivera");
    expect(
      await screen.findByRole("list", { name: "Effective permissions" }),
    ).toBeVisible();

    api.state.me = {
      ...ADMIN_ME,
      roles: [],
      permissions: ["case:read"],
    };
    api.setOverride((request) =>
      request.method === "GET" &&
      (request.path === "/api/v1/roles" ||
        request.path.startsWith("/api/v1/users"))
        ? errorResponse(403, "FORBIDDEN", "permission denied")
        : undefined,
    );
    fireEvent.click(screen.getByRole("button", { name: "Refresh users" }));
    expect(
      await screen.findByText("You do not have permission to view users."),
    ).toBeVisible();
    const navigation = screen.getByRole("navigation", { name: "Main" });
    await waitFor(() => {
      expect(
        within(navigation).queryByRole("link", { name: "Users" }),
      ).not.toBeInTheDocument();
    });
    expect(
      queryClient.getQueryCache().findAll({ queryKey: ["admin"] }),
    ).toHaveLength(0);

    api.state.me = {
      ...ADMIN_ME,
      roles: [...ADMIN_ME.roles],
      permissions: [...ADMIN_ME.permissions],
    };
    api.setOverride(undefined);
    await act(async () => {
      await router.navigate("/cases");
    });
    await waitFor(() => {
      expect(
        within(navigation).getByRole("link", { name: "Users" }),
      ).toBeVisible();
    });

    let resolveRoles: ((response: Response) => void) | undefined;
    api.setOverride((request) => {
      if (request.method === "GET" && request.path === "/api/v1/roles") {
        return new Promise<Response>((resolve) => {
          resolveRoles = resolve;
        });
      }
      return undefined;
    });
    await act(async () => {
      await router.navigate(`/admin/users?user=${SAM_ID}`);
    });

    expect(
      await screen.findByRole("heading", { name: "Sam Rivera" }),
    ).toBeVisible();
    expect(
      screen.queryByText("You do not have permission to view users."),
    ).not.toBeInTheDocument();
    expect(resolveRoles).toBeDefined();
    await act(async () => {
      resolveRoles!(jsonResponse({ data: ROLE_DEFINITIONS }));
    });
    expect(
      await screen.findByRole("list", { name: "Effective permissions" }),
    ).toBeVisible();
  });

  it("keeps the denial visible without refetching admin queries after a 403", async () => {
    const api = stubAdminApi();
    const { queryClient } = renderAdmin(`/admin/users?user=${SAM_ID}`);
    await openDetail("Sam Rivera");
    expect(
      await screen.findByRole("list", { name: "Effective permissions" }),
    ).toBeVisible();

    let meVersion = 1;
    api.setOverride((request) => {
      if (request.method === "GET" && request.path === "/api/v1/me") {
        meVersion += 1;
        return jsonResponse({
          ...api.state.me,
          version: meVersion,
          updatedAt: `2026-12-30T10:00:0${meVersion}Z`,
        });
      }
      if (
        request.method === "GET" &&
        (request.path === "/api/v1/roles" ||
          request.path.startsWith("/api/v1/users"))
      ) {
        return errorResponse(403, "FORBIDDEN", "permission denied");
      }
      return undefined;
    });
    fireEvent.click(screen.getByRole("button", { name: "Refresh users" }));

    const denied = await screen.findByText(
      "You do not have permission to view users.",
    );
    expect(denied).toBeVisible();
    const adminReadCount = () =>
      api.requests.filter(
        (request) =>
          request.method === "GET" &&
          (request.path === "/api/v1/users" ||
            request.path.startsWith("/api/v1/users?") ||
            request.path === "/api/v1/roles" ||
            request.path === `/api/v1/users/${SAM_ID}`),
      ).length;
    await waitFor(() => expect(adminReadCount()).toBe(6));
    await waitFor(() =>
      expect(api.requests.some((request) => request.path === "/api/v1/me"))
        .toBe(true),
    );

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(adminReadCount()).toBe(6);
    expect(
      screen.getByText("You do not have permission to view users."),
    ).toBeVisible();
    expect(
      queryClient.getQueryCache().findAll({ queryKey: ["admin"] }),
    ).toHaveLength(0);
  });

  it("keeps a pending status result out of a newly selected user's detail panel", async () => {
    const api = stubAdminApi();
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const samDetail = await openDetail("Sam Rivera");

    let resolveDisable: ((response: Response) => void) | undefined;
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === `/api/v1/users/${SAM_ID}/disable`
      ) {
        return new Promise<Response>((resolve) => {
          resolveDisable = resolve;
        });
      }
      return undefined;
    });
    fireEvent.click(
      within(samDetail).getByRole("button", { name: "Disable account" }),
    );
    await waitFor(() => expect(resolveDisable).toBeDefined());

    fireEvent.click(
      within(screen.getByRole("table", { name: "Users" })).getByRole("link", {
        name: "Jo Reader",
      }),
    );
    const joDetail = await openDetail("Jo Reader");
    const sam = api.state.users.find((item) => item.id === SAM_ID);
    if (sam === undefined) {
      throw new Error("missing Sam fixture");
    }
    await act(async () => {
      resolveDisable!(
        jsonResponse({
          ...sam,
          status: "DISABLED" as UserStatus,
          version: sam.version + 1,
        }),
      );
    });

    expect(within(joDetail).queryByRole("status")).not.toBeInTheDocument();
    expect(
      within(joDetail).queryByText("Disabled Sam Rivera."),
    ).not.toBeInTheDocument();
  });

  it("keeps a pending role assignment out of a newly selected user's controls", async () => {
    const api = stubAdminApi();
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const samDetail = await openDetail("Sam Rivera");

    let resolveAssign: ((response: Response) => void) | undefined;
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === `/api/v1/users/${SAM_ID}/roles`
      ) {
        return new Promise<Response>((resolve) => {
          resolveAssign = resolve;
        });
      }
      return undefined;
    });
    await chooseOption(
      within(samDetail).getByRole("combobox", { name: "Assign role" }),
      "SECURITY_ENGINEER",
    );
    fireEvent.click(
      within(samDetail).getByRole("button", { name: "Assign role" }),
    );
    await waitFor(() => expect(resolveAssign).toBeDefined());

    fireEvent.click(
      within(screen.getByRole("table", { name: "Users" })).getByRole("link", {
        name: "Jo Reader",
      }),
    );
    const joDetail = await openDetail("Jo Reader");
    const sam = api.state.users.find((item) => item.id === SAM_ID);
    if (sam === undefined) {
      throw new Error("missing Sam fixture");
    }
    await act(async () => {
      resolveAssign!(
        jsonResponse({
          ...sam,
          roles: [...sam.roles, "SECURITY_ENGINEER"],
          version: sam.version + 1,
        }),
      );
    });

    expect(within(joDetail).queryByRole("status")).not.toBeInTheDocument();
    expect(
      within(joDetail).queryByText(
        "Assigned SECURITY_ENGINEER to Sam Rivera.",
      ),
    ).not.toBeInTheDocument();
    expect(
      within(joDetail).getByRole("button", { name: "Assign role" }),
    ).toBeDisabled();
  });

  it("keeps a pending action failure out of a newly selected user's detail panel", async () => {
    const api = stubAdminApi();
    renderAdmin(`/admin/users?user=${SAM_ID}`);
    const samDetail = await openDetail("Sam Rivera");

    let resolveDisable: ((response: Response) => void) | undefined;
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === `/api/v1/users/${SAM_ID}/disable`
      ) {
        return new Promise<Response>((resolve) => {
          resolveDisable = resolve;
        });
      }
      return undefined;
    });
    fireEvent.click(
      within(samDetail).getByRole("button", { name: "Disable account" }),
    );
    await waitFor(() => expect(resolveDisable).toBeDefined());

    fireEvent.click(
      within(screen.getByRole("table", { name: "Users" })).getByRole("link", {
        name: "Jo Reader",
      }),
    );
    const joDetail = await openDetail("Jo Reader");
    await act(async () => {
      resolveDisable!(
        errorResponse(
          409,
          "VERSION_CONFLICT",
          "the user was changed by someone else",
        ),
      );
    });

    expect(within(joDetail).queryByRole("alert")).not.toBeInTheDocument();
    expect(
      within(joDetail).queryByRole("button", { name: "Reload user" }),
    ).not.toBeInTheDocument();
  });

  it("redirects a stale session to login with the current path on 401", async () => {
    const api = stubAdminApi();
    let expired = false;
    api.setOverride((request) => {
      if (request.method === "POST" && request.path.endsWith("/disable")) {
        expired = true;
        return errorResponse(
          401,
          "AUTHENTICATION_REQUIRED",
          "authentication required",
        );
      }
      if (expired && request.method === "GET" && request.path === "/api/v1/me") {
        return errorResponse(
          401,
          "AUTHENTICATION_REQUIRED",
          "authentication required",
        );
      }
      return undefined;
    });
    const { router } = renderAdmin(`/admin/users?user=${SAM_ID}`);
    const detail = await openDetail("Sam Rivera");

    fireEvent.click(
      within(detail).getByRole("button", { name: "Disable account" }),
    );

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
    });
    const parameters = new URLSearchParams(router.state.location.search);
    expect(parameters.get("reason")).toBe("expired");
    expect(parameters.get("next")).toBe(`/admin/users?user=${SAM_ID}`);
    expect(
      await screen.findByRole("heading", { name: "Sign in to Simple SIEM" }),
    ).toBeVisible();
  });

  it("shows a retryable error when the list cannot load", async () => {
    const api = stubAdminApi();
    api.setOverride((request) =>
      request.method === "GET" &&
      (request.path === "/api/v1/users" ||
        request.path.startsWith("/api/v1/users?"))
        ? errorResponse(400, "VALIDATION_ERROR", "invalid list request")
        : undefined,
    );
    renderAdmin();

    expect(await screen.findByText("Could not load users.")).toBeVisible();
    api.setOverride(undefined);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    expect(await screen.findByText("Ada Admin")).toBeVisible();
  });
});
