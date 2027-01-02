import "@testing-library/jest-dom/vitest";
import { QueryClientProvider } from "@tanstack/react-query";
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
import type { MeResponse } from "../../api/types";
import type { RoleDefinition } from "../admin/types";
import { createQueryClient, loginPath } from "../auth/session";
import type {
  HistoricalMappingApplyResult,
  HistoricalMappingPreview,
  PolicyDocument,
  PolicyPreview,
  PolicySnapshot,
} from "./types";

type FetchFunction = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

interface RecordedRequest {
  method: string;
  path: string;
  body: unknown;
}

interface StubOptions {
  me?: MeResponse;
  snapshot?: PolicySnapshot;
  roles?: RoleDefinition[];
}

type StubResponse = Response | Promise<Response>;

const ADMIN_ME: MeResponse = {
  id: "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e01",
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

const BASE_POLICY: PolicyDocument = {
  version: 1,
  roles: [
    {
      name: "IDENTITY_ANALYST",
      grants: [
        {
          accessTag: "identity",
          permissions: ["alert:read", "case:read"],
        },
      ],
    },
    {
      name: "READ_ONLY",
      grants: [{ accessTag: "identity", permissions: ["case:read"] }],
    },
  ],
};

const BASE_YAML = `version: 1
roles:
  - name: IDENTITY_ANALYST
    grants:
      - accessTag: identity
        permissions:
          - alert:read
          - case:read
  - name: READ_ONLY
    grants:
      - accessTag: identity
        permissions:
          - case:read
`;

const SNAPSHOT: PolicySnapshot = {
  state: "PREVIEW",
  revision: 2,
  updatedAt: "2026-12-30T10:00:00Z",
  updatedBy: "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e01",
  activatedAt: null,
  activatedBy: null,
  activationFingerprint: null,
  policy: BASE_POLICY,
  yaml: BASE_YAML,
  activationPreview: {
    revision: 2,
    fingerprint: "review-fingerprint-1234567890",
    inventory: {
      alerts: [
        {
          detectionId: "brute-force-then-success",
          detectionVersion: "1.0.0",
          classification: "UNCLASSIFIED",
          tags: [],
          count: 1,
        },
        {
          detectionId: "brute-force-then-success",
          detectionVersion: "1.0.0",
          classification: "CLASSIFIED",
          tags: ["identity"],
          count: 2,
        },
      ],
      cases: [
        {
          detectionId: "brute-force-then-success",
          classification: "UNCLASSIFIED",
          tags: [],
          count: 1,
        },
      ],
    },
    unresolvedAlerts: 1,
    unresolvedCases: 1,
    affectedAccounts: [
      {
        userId: "user-2",
        displayName: "Alex Morgan",
        roles: ["IDENTITY_ANALYST"],
        deniedActions: ["case:read", "alert:read"],
      },
    ],
  },
};

const ROLES: RoleDefinition[] = [
  {
    name: "ADMIN",
    description: "Full system administration",
    permissions: ["audit:read", "case:read", "user:read"],
    builtIn: true,
    grants: [],
  },
  {
    name: "ANALYST",
    description: "Work alerts and cases",
    permissions: ["alert:read", "case:close", "case:read", "case:write"],
    builtIn: true,
    grants: [],
  },
  {
    name: "IDENTITY_ANALYST",
    description: "Custom access role",
    permissions: ["alert:read", "case:read"],
    builtIn: false,
    grants: [
      {
        accessTag: "identity",
        permissions: ["alert:read", "case:read"],
      },
    ],
  },
  {
    name: "READ_ONLY",
    description: "View alerts and cases",
    permissions: ["alert:read", "case:read"],
    builtIn: true,
    grants: [{ accessTag: "identity", permissions: ["case:read"] }],
  },
];

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse({ error: { code, message, details: {} } }, status);
}

function deferredJsonResponse(): {
  promise: Promise<Response>;
  resolve: (response: Response) => void;
} {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>((resolver) => {
    resolve = resolver;
  });
  return { promise, resolve };
}

function previewFixture(
  overrides: Partial<PolicyPreview> = {},
): PolicyPreview {
  return {
    status: "applicable",
    revision: 2,
    expectedRevision: 2,
    proposed: BASE_POLICY,
    yaml: BASE_YAML,
    diff: {
      addedRoles: [],
      removedRoles: [],
      addedGrants: [],
      removedGrants: [],
    },
    affectedAccounts: [],
    fingerprint: "preview-fingerprint-1",
    ...overrides,
  };
}

function stubPolicyApi(options: StubOptions = {}) {
  const me = options.me ?? ADMIN_ME;
  const state = {
    snapshot: structuredClone(options.snapshot ?? SNAPSHOT),
    roles: structuredClone(options.roles ?? ROLES),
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
      return jsonResponse(me);
    }
    if (url.pathname === "/api/v1/roles" && method === "GET") {
      return jsonResponse({ data: state.roles });
    }
    if (url.pathname === "/api/v1/access-policy" && method === "GET") {
      return jsonResponse(state.snapshot);
    }
    if (
      url.pathname === "/api/v1/access-policy/preview" &&
      method === "POST"
    ) {
      const request = body as {
        expectedRevision: number;
        policy?: PolicyDocument;
        yaml?: string;
      };
      return jsonResponse(
        previewFixture({
          revision: request.expectedRevision,
          expectedRevision: request.expectedRevision,
          proposed: request.policy ?? BASE_POLICY,
          yaml: request.policy ? BASE_YAML : (request.yaml ?? BASE_YAML),
          fingerprint: `preview-fingerprint-${request.expectedRevision}`,
        }),
      );
    }
    if (url.pathname === "/api/v1/access-policy/apply" && method === "POST") {
      const request = body as {
        expectedRevision: number;
        policy?: PolicyDocument;
        yaml?: string;
      };
      const next: PolicySnapshot = {
        ...state.snapshot,
        revision: request.expectedRevision + 1,
        policy: request.policy ?? state.snapshot.policy,
        yaml: request.yaml ?? state.snapshot.yaml,
        activationPreview: {
          ...state.snapshot.activationPreview,
          revision: request.expectedRevision + 1,
        },
      };
      state.snapshot = next;
      return jsonResponse(next);
    }
    if (url.pathname === "/api/v1/access-policy/activate" && method === "POST") {
      const request = body as { expectedRevision: number };
      const next: PolicySnapshot = {
        ...state.snapshot,
        state: "ACTIVE",
        revision: request.expectedRevision + 1,
        activatedAt: "2026-12-30T11:00:00Z",
        activatedBy: me.id,
        activationFingerprint: state.snapshot.activationPreview.fingerprint,
        activationPreview: {
          ...state.snapshot.activationPreview,
          revision: request.expectedRevision + 1,
        },
      };
      state.snapshot = next;
      return jsonResponse(next);
    }
    if (
      url.pathname === "/api/v1/access-policy/historical-mappings/preview" &&
      method === "POST"
    ) {
      const request = body as {
        rules: {
          detectionId: string;
          detectionVersion: string;
          accessTags: string[];
        }[];
      };
      const result: HistoricalMappingPreview = {
        state: state.snapshot.state,
        revision: state.snapshot.revision,
        fingerprint: `mapping-fingerprint-${state.snapshot.revision}`,
        rules: request.rules.map((rule) => ({
          ...rule,
          unresolvedAlerts: 1,
          unresolvedCases: 1,
          excludedAlerts: 2,
        })),
        uncoveredAlerts: 0,
        resolvableCases: 1,
        remainingUnresolvedCases: 0,
      };
      return jsonResponse(result);
    }
    if (
      url.pathname === "/api/v1/access-policy/historical-mappings/apply" &&
      method === "POST"
    ) {
      const request = body as {
        expectedRevision: number;
        previewFingerprint: string;
        rules: { detectionId: string; detectionVersion: string; accessTags: string[] }[];
        confirmClassification: boolean;
      };
      const next: PolicySnapshot = {
        ...state.snapshot,
        activationPreview: {
          ...state.snapshot.activationPreview,
          fingerprint: "post-mapping-review-fingerprint-456",
          unresolvedAlerts: Math.max(
            0,
            state.snapshot.activationPreview.unresolvedAlerts - 1,
          ),
          unresolvedCases: Math.max(
            0,
            state.snapshot.activationPreview.unresolvedCases - 1,
          ),
        },
      };
      state.snapshot = next;
      const result: HistoricalMappingApplyResult = {
        replayed: false,
        classifiedAlerts: 1,
        rules: request.rules.map((rule) => ({
          ...rule,
          classifiedAlerts: 1,
        })),
        snapshot: next,
      };
      return jsonResponse(result);
    }
    throw new Error(`unexpected request ${method} ${url.pathname}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return {
    state,
    requests,
    setOverride(handler: typeof override) {
      override = handler;
    },
  };
}

function renderPolicy(path: string) {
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

describe("policy navigation and access", () => {
  it("shows Roles and Policy links and commands for an administrator", async () => {
    stubPolicyApi();
    renderPolicy("/admin/roles");
    await screen.findByRole("heading", { name: "Roles & access tags" });
    expect(document.title).toBe("Roles & access tags · Simple SIEM");
    const navigation = screen.getByRole("navigation", { name: "Main" });
    expect(within(navigation).getByRole("link", { name: "Roles" })).toHaveAttribute(
      "href",
      "/admin/roles",
    );
    expect(within(navigation).getByRole("link", { name: "Policy" })).toHaveAttribute(
      "href",
      "/admin/policy",
    );
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    const input = await screen.findByPlaceholderText("Type a command…");
    fireEvent.change(input, { target: { value: "roles" } });
    expect(await screen.findByText("Go to Roles")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "policy" } });
    expect(await screen.findByText("Go to Policy")).toBeInTheDocument();
  });

  it("denies non-administrators without requesting policy data", async () => {
    const api = stubPolicyApi({
      me: {
        ...ADMIN_ME,
        roles: ["ANALYST"],
        permissions: ["case:read", "user:read"],
      },
    });
    renderPolicy("/admin/policy");
    expect(
      await screen.findByRole("heading", {
        name: "Administrator access is required.",
      }),
    ).toBeVisible();
    expect(
      screen.getByText(
        "Roles and policy are restricted to the ADMIN role.",
      ),
    ).toBeVisible();
    const navigation = screen.getByRole("navigation", { name: "Main" });
    expect(within(navigation).queryByRole("link", { name: "Roles" })).toBeNull();
    expect(within(navigation).queryByRole("link", { name: "Policy" })).toBeNull();
    expect(api.requests.some((request) => request.path.startsWith("/api/v1/access-policy"))).toBe(false);
  });
});

describe("role grants editor", () => {
  it("creates a custom role, edits tag toggles, respects ceilings and previews the draft", async () => {
    const api = stubPolicyApi();
    const { router } = renderPolicy("/admin/roles");
    const heading = await screen.findByRole("heading", {
      name: "Roles & access tags",
    });
    expect(heading).toBeVisible();

    fireEvent.click(await screen.findByRole("button", { name: "Create role" }));
    const dialog = await screen.findByRole("dialog", { name: "Create role" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create role" }));
    expect(
      await within(dialog).findByText(/Use upper-case letters and underscores/),
    ).toBeVisible();
    fireEvent.change(within(dialog).getByLabelText("Role name"), {
      target: { value: "IDENTITY_ANALYST" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create role" }));
    expect(
      await within(dialog).findByText("A role with this name already exists."),
    ).toBeVisible();
    fireEvent.change(within(dialog).getByLabelText("Role name"), {
      target: { value: "POLICY_READER" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create role" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Create role" })).not.toBeInTheDocument();
    });
    expect(router.state.location.search).toBe("?role=POLICY_READER");
    const editor = await screen.findByRole("region", { name: "Role grants editor" });
    expect(
      await within(editor).findByRole("heading", { name: "POLICY_READER" }),
    ).toHaveFocus();

    fireEvent.change(within(editor).getByLabelText("Add access tag"), {
      target: { value: "Bad/Tag" },
    });
    fireEvent.click(within(editor).getByRole("button", { name: "Add tag" }));
    expect(
      await within(editor).findByText(/Use a lower-case tag/),
    ).toBeVisible();
    fireEvent.change(within(editor).getByLabelText("Add access tag"), {
      target: { value: "legal" },
    });
    fireEvent.click(within(editor).getByRole("button", { name: "Add tag" }));
    expect(
      await within(editor).getByRole("columnheader", { name: "legal" }),
    ).toBeVisible();
    const readCases = within(editor).getByRole("checkbox", {
      name: "Grant Read cases on identity",
    });
    fireEvent.click(readCases);
    expect(readCases).toBeChecked();
    fireEvent.click(
      within(editor).getByRole("checkbox", {
        name: "Grant Read alerts on identity",
      }),
    );
    fireEvent.click(
      within(editor).getByRole("checkbox", {
        name: "Grant Read cases on legal",
      }),
    );

    fireEvent.click(within(editor).getByRole("button", { name: "Preview change" }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/admin/policy");
    });
    const previewRequest = api.requests.find(
      (request) =>
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/preview",
    );
    expect(previewRequest?.body).toMatchObject({
      expectedRevision: 2,
      policy: {
        version: 1,
        roles: expect.arrayContaining([
          expect.objectContaining({
            name: "POLICY_READER",
            grants: expect.arrayContaining([
              expect.objectContaining({
                accessTag: "identity",
                permissions: ["alert:read", "case:read"],
              }),
              expect.objectContaining({
                accessTag: "legal",
                permissions: ["case:read"],
              }),
            ]),
          }),
        ]),
      },
    });
    expect(
      await screen.findByRole("heading", { name: "Policy preview" }),
    ).toBeVisible();
    expect(await screen.findByText("Applicable preview")).toBeVisible();
    expect(screen.getByRole("button", { name: "Apply policy" })).toBeEnabled();

    fireEvent.click(screen.getByRole("button", { name: "Apply policy" }));
    expect(
      await screen.findByText("Policy saved at revision 3."),
    ).toBeVisible();
    const applyRequest = api.requests.find(
      (request) =>
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/apply",
    );
    expect(applyRequest?.body).toMatchObject({
      expectedRevision: 2,
      previewFingerprint: "preview-fingerprint-2",
    });

    const navigation = screen.getByRole("navigation", { name: "Main" });
    fireEvent.click(within(navigation).getByRole("link", { name: "Roles" }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/admin/roles");
    });
    fireEvent.click(await screen.findByRole("link", { name: "READ_ONLY" }));
    const readOnlyEditor = await screen.findByRole("region", {
      name: "Role grants editor",
    });
    expect(
      await within(readOnlyEditor).findByRole("heading", { name: "READ_ONLY" }),
    ).toBeVisible();
    expect(
      within(readOnlyEditor).getByRole("checkbox", {
        name: "Grant Read cases on identity",
      }),
    ).toBeChecked();
    expect(
      within(readOnlyEditor).getByRole("checkbox", {
        name: "Grant Work cases on identity",
      }),
    ).toBeDisabled();
    expect(
      within(readOnlyEditor).getByText(/fixed ceilings/),
    ).toBeVisible();
  });

  it("supports keyboard navigation back from a role and Escape to the role list", async () => {
    stubPolicyApi();
    const { router } = renderPolicy("/admin/roles?role=IDENTITY_ANALYST");
    const editorHeading = await screen.findByRole("heading", {
      name: "IDENTITY_ANALYST",
    });
    await waitFor(() => expect(editorHeading).toHaveFocus());

    fireEvent.keyDown(document.body, { key: "Escape" });
    await waitFor(() => {
      expect(router.state.location.search).toBe("");
    });
    const link = await screen.findByRole("link", { name: "IDENTITY_ANALYST" });
    await waitFor(() => expect(link).toHaveFocus());
  });

  it("shows a role removal status and clears it when another role is selected", async () => {
    stubPolicyApi();
    renderPolicy("/admin/roles?role=IDENTITY_ANALYST");
    const editor = await screen.findByRole("region", {
      name: "Role grants editor",
    });
    fireEvent.click(within(editor).getByRole("button", { name: "Remove role" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Removed IDENTITY_ANALYST from the draft.",
    );
    fireEvent.click(await screen.findByRole("link", { name: "READ_ONLY" }));
    const readOnlyEditor = await screen.findByRole("region", {
      name: "Role grants editor",
    });
    expect(
      await within(readOnlyEditor).findByRole("heading", { name: "READ_ONLY" }),
    ).toBeVisible();
    expect(
      screen.queryByText("Removed IDENTITY_ANALYST from the draft."),
    ).not.toBeInTheDocument();
  });
});

describe("policy YAML preview, stale handling and apply", () => {
  it("exports YAML without identities, preserves invalid input and applies a refreshed preview", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", { name: "Policy preview" });

    const yamlField = await screen.findByLabelText("Policy YAML");
    expect(yamlField).toHaveValue(BASE_YAML);
    expect((yamlField as HTMLTextAreaElement).value).not.toContain("@example.test");

    fireEvent.change(yamlField, {
      target: { value: "version: 1\nroles:\n  - name: BAD\n" },
    });
    api.setOverride((request) =>
      request.method === "POST" &&
      request.path === "/api/v1/access-policy/preview"
        ? errorResponse(400, "VALIDATION_ERROR", "invalid access action: \"case:export\"")
        : undefined,
    );
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    expect(
      await screen.findByText("invalid access action: \"case:export\""),
    ).toBeVisible();
    expect(yamlField).toHaveValue("version: 1\nroles:\n  - name: BAD\n");

    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/preview"
      ) {
        const body = request.body as {
          expectedRevision: number;
          policy?: PolicyDocument;
        };
        if (body.expectedRevision === 2) {
          return jsonResponse(
            previewFixture({
              status: "stale",
              revision: 4,
              expectedRevision: 2,
              fingerprint: "stale-preview",
              diff: {
                addedRoles: ["POLICY_READER"],
                removedRoles: [],
                addedGrants: [
                  {
                    role: "POLICY_READER",
                    accessTag: "identity",
                    permission: "case:read",
                  },
                ],
                removedGrants: [],
              },
              affectedAccounts: [
                {
                  userId: "user-2",
                  displayName: "Alex Morgan",
                  roles: ["POLICY_READER"],
                  addedGrants: [
                    {
                      role: "POLICY_READER",
                      accessTag: "identity",
                      permission: "case:read",
                    },
                  ],
                  removedGrants: [],
                },
              ],
            }),
          );
        }
        return jsonResponse(
          previewFixture({
            revision: 4,
            expectedRevision: 4,
            fingerprint: "fresh-preview",
            proposed: body.policy ?? BASE_POLICY,
            diff: {
              addedRoles: ["POLICY_READER"],
              removedRoles: [],
              addedGrants: [
                {
                  role: "POLICY_READER",
                  accessTag: "identity",
                  permission: "case:read",
                },
              ],
              removedGrants: [],
            },
            affectedAccounts: [
              {
                userId: "user-2",
                displayName: "Alex Morgan",
                roles: ["POLICY_READER"],
                addedGrants: [
                  {
                    role: "POLICY_READER",
                    accessTag: "identity",
                    permission: "case:read",
                  },
                ],
                removedGrants: [],
              },
            ],
          }),
        );
      }
      if (
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/apply"
      ) {
        return jsonResponse({
          ...SNAPSHOT,
          revision: 5,
          policy: {
            version: 1,
            roles: [
              ...BASE_POLICY.roles,
              {
                name: "POLICY_READER",
                grants: [
                  { accessTag: "identity", permissions: ["case:read"] },
                ],
              },
            ],
          },
        });
      }
      return undefined;
    });

    const validYaml = `version: 1
roles:
  - name: POLICY_READER
    grants:
      - accessTag: identity
        permissions: [case:read]
`;
    fireEvent.change(yamlField, { target: { value: validYaml } });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    expect(await screen.findByText("Stale preview")).toBeVisible();
    expect(
      screen.getByText(/Someone saved a newer policy/),
    ).toBeVisible();
    expect(screen.getAllByText("+ POLICY_READER · identity · case:read").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Alex Morgan").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("button", { name: "Apply policy" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Refresh preview" }));
    expect(await screen.findByText("Applicable preview")).toBeVisible();
    expect(yamlField).toHaveValue(validYaml);
    const refreshed = api.requests.filter(
      (request) =>
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/preview",
    );
    expect(refreshed.at(-1)?.body).toMatchObject({ expectedRevision: 4 });
    expect(screen.getByRole("button", { name: "Apply policy" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Apply policy" }));
    expect(await screen.findByText("Policy saved at revision 5.")).toBeVisible();
    const applyRequest = api.requests.find(
      (request) =>
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/apply",
    );
    expect(applyRequest?.body).toMatchObject({
      expectedRevision: 4,
      previewFingerprint: "fresh-preview",
      yaml: validYaml,
    });
  });

  it("ignores superseded preview responses and errors after newer edits", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", { name: "Policy preview" });
    const yamlField = await screen.findByLabelText("Policy YAML");

    const stalePreview = deferredJsonResponse();
    api.setOverride((request) =>
      request.method === "POST" &&
      request.path === "/api/v1/access-policy/preview"
        ? stalePreview.promise
        : undefined,
    );
    fireEvent.change(yamlField, { target: { value: "version: 1\nroles: []\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    expect(
      screen.getByRole("button", { name: "Checking YAML…" }),
    ).toBeDisabled();
    fireEvent.change(yamlField, {
      target: {
        value: "version: 1\nroles:\n  - name: NEWER_DRAFT\n    grants: []\n",
      },
    });
    stalePreview.resolve(
      jsonResponse(
        previewFixture({
          revision: 2,
          expectedRevision: 2,
          proposed: {
            version: 1,
            roles: [{ name: "STALE_DRAFT", grants: [] }],
          },
          yaml: "version: 1\nroles:\n  - name: STALE_DRAFT\n    grants: []\n",
          fingerprint: "stale-preview",
        }),
      ),
    );
    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Preview YAML import" }),
      ).toBeEnabled();
    });
    expect(yamlField).toHaveValue(
      "version: 1\nroles:\n  - name: NEWER_DRAFT\n    grants: []\n",
    );
    expect(screen.queryByText("Applicable preview")).not.toBeInTheDocument();
    expect(screen.queryByText(/STALE_DRAFT/)).not.toBeInTheDocument();
    expect(screen.getByText(/No preview yet/)).toBeVisible();

    const staleError = deferredJsonResponse();
    api.setOverride((request) =>
      request.method === "POST" &&
      request.path === "/api/v1/access-policy/preview"
        ? staleError.promise
        : undefined,
    );
    fireEvent.change(yamlField, { target: { value: "version: 1\nroles: []\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    fireEvent.change(yamlField, {
      target: { value: "version: 1\nroles: []\n# newer\n" },
    });
    staleError.resolve(errorResponse(500, "INTERNAL_ERROR", "boom"));
    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Preview YAML import" }),
      ).toBeEnabled();
    });
    expect(
      screen.queryByText(
        "The policy request failed. Your draft is preserved; try again.",
      ),
    ).not.toBeInTheDocument();
    expect(yamlField).toHaveValue("version: 1\nroles: []\n# newer\n");
    expect(
      api.requests.filter(
        (request) => request.path === "/api/v1/access-policy/preview",
      ),
    ).toHaveLength(2);
  });

  it("keeps an applicable preview when apply rejects an assigned role or unchanged policy", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", { name: "Policy preview" });
    const yamlField = await screen.findByLabelText("Policy YAML");
    fireEvent.change(yamlField, { target: { value: "version: 1\nroles: []\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    expect(await screen.findByText("Applicable preview")).toBeVisible();

    api.setOverride((request) =>
      request.method === "POST" &&
      request.path === "/api/v1/access-policy/apply"
        ? errorResponse(409, "VERSION_CONFLICT", "role is assigned to users")
        : undefined,
    );
    fireEvent.click(screen.getByRole("button", { name: "Apply policy" }));
    expect(
      await screen.findByText(
        "A removed role is still assigned to users. Remove it from those accounts first.",
      ),
    ).toBeVisible();
    expect(screen.getByText("Applicable preview")).toBeVisible();
    expect(screen.queryByText("Stale preview")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Apply policy" })).toBeEnabled();

    api.setOverride((request) =>
      request.method === "POST" &&
      request.path === "/api/v1/access-policy/apply"
        ? errorResponse(
            409,
            "VERSION_CONFLICT",
            "the access policy has no changes to apply",
          )
        : undefined,
    );
    fireEvent.click(screen.getByRole("button", { name: "Apply policy" }));
    expect(
      await screen.findByText("There are no changes to apply."),
    ).toBeVisible();
    expect(screen.getByText("Applicable preview")).toBeVisible();
    expect(screen.queryByText("Stale preview")).not.toBeInTheDocument();
  });

  it("explains that applying an active policy takes effect immediately", async () => {
    stubPolicyApi({
      snapshot: {
        ...SNAPSHOT,
        state: "ACTIVE",
        activatedAt: "2026-12-30T11:00:00Z",
        activatedBy: ADMIN_ME.id,
        activationFingerprint: "activated-fingerprint",
      },
    });
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", { name: "Policy preview" });
    const yamlField = await screen.findByLabelText("Policy YAML");
    fireEvent.change(yamlField, { target: { value: "version: 1\nroles: []\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    expect(await screen.findByText("Applicable preview")).toBeVisible();
    expect(
      screen.getByText(
        "Saving updates the active policy immediately for existing sessions.",
      ),
    ).toBeVisible();
    expect(
      screen.queryByText(
        "Saving stages the policy in PREVIEW; activation stays separate.",
      ),
    ).not.toBeInTheDocument();
  });

  it("tells the operator to refresh when a newer revision makes a preview stale", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", { name: "Policy preview" });
    const yamlField = await screen.findByLabelText("Policy YAML");
    fireEvent.change(yamlField, { target: { value: "version: 1\nroles: []\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    expect(await screen.findByText("Applicable preview")).toBeVisible();
    api.state.snapshot = { ...api.state.snapshot, revision: 3 };
    fireEvent.click(
      screen.getByRole("button", { name: "Refresh policy review" }),
    );
    await waitFor(() => {
      expect(screen.getByText("Stale preview")).toBeVisible();
    });
    expect(
      screen.getByText("Refresh the preview to apply your preserved draft."),
    ).toBeVisible();
    expect(
      screen.queryByText(
        "Saving stages the policy in PREVIEW; activation stays separate.",
      ),
    ).not.toBeInTheDocument();
  });

  it("preserves the draft after an apply conflict and requires a fresh preview", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", { name: "Policy preview" });
    const yamlField = await screen.findByLabelText("Policy YAML");
    fireEvent.change(yamlField, {
      target: { value: "version: 1\nroles: []\n" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview YAML import" }));
    expect(await screen.findByText("Applicable preview")).toBeVisible();

    let applyAttempt = 0;
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/apply"
      ) {
        applyAttempt += 1;
        if (applyAttempt === 1) {
          return errorResponse(
            409,
            "VERSION_CONFLICT",
            "the access policy changed; refresh the preview and try again",
          );
        }
      }
      return undefined;
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply policy" }));
    expect(
      await screen.findByText(/The policy changed in another session/),
    ).toBeVisible();
    expect(yamlField).toHaveValue("version: 1\nroles: []\n");
    expect(screen.getByText("Stale preview")).toBeVisible();
    expect(screen.getByRole("button", { name: "Apply policy" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Refresh preview" }));
    await waitFor(() => {
      expect(screen.getByText("Applicable preview")).toBeVisible();
    });
    expect(yamlField).toHaveValue("version: 1\nroles: []\n");
    fireEvent.click(screen.getByRole("button", { name: "Apply policy" }));
    expect(await screen.findByText(/Policy saved at revision/)).toBeVisible();
    expect(applyAttempt).toBe(2);
  });
});

describe("scoped enforcement activation", () => {
  it("requires acknowledgements, previews historical mappings and retries activation after failure", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", { name: "Policy preview" });
    expect(
      await screen.findByRole("heading", { name: "Scoped enforcement activation" }),
    ).toBeVisible();
    expect(screen.getAllByText("UNCLASSIFIED").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("brute-force-then-success").length).toBeGreaterThanOrEqual(3);
    expect(screen.getAllByText("Alex Morgan").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("case:read, alert:read")).toBeVisible();

    fireEvent.change(screen.getByLabelText("Detection ID"), {
      target: { value: "brute-force-then-success" },
    });
    fireEvent.change(screen.getByLabelText("Detection version"), {
      target: { value: "1.0.0" },
    });
    fireEvent.change(screen.getByLabelText("Access tags"), {
      target: { value: "identity, hr" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview mapping" }));
    expect(
      await screen.findByText(/1 alerts · 1 cases/),
    ).toBeVisible();
    expect(
      api.requests.find(
        (request) =>
          request.method === "POST" &&
          request.path === "/api/v1/access-policy/historical-mappings/preview",
      )?.body,
    ).toEqual({
      rules: [
        {
          detectionId: "brute-force-then-success",
          detectionVersion: "1.0.0",
          accessTags: ["identity", "hr"],
        },
      ],
    });

    const review = screen.getByRole("button", { name: "Review activation" });
    expect(review).toBeDisabled();
    const loss = screen.getByRole("checkbox", {
      name: /I acknowledge that the accounts shown above/,
    });
    const writers = screen.getByRole("checkbox", {
      name: /I confirm every running writer/,
    });
    fireEvent.click(loss);
    expect(review).toBeDisabled();
    fireEvent.click(writers);
    expect(review).toBeEnabled();
    review.focus();
    fireEvent.click(review);
    const dialog = await screen.findByRole("dialog", {
      name: "Activate scoped enforcement",
    });
    expect(within(dialog).getByText("review-fingerprint-1234567890")).toBeVisible();
    expect(
      within(dialog).getByText("1 alerts · 1 cases"),
    ).toBeVisible();

    let attempts = 0;
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path === "/api/v1/access-policy/activate"
      ) {
        attempts += 1;
        if (attempts === 1) {
          return errorResponse(
            503,
            "AUDIT_UNAVAILABLE",
            "policy audit is unavailable",
          );
        }
      }
      return undefined;
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Activate scoped enforcement" }),
    );
    expect(
      await within(dialog).findByText(
        "Policy audit is unavailable. No changes were saved. Try again.",
      ),
    ).toBeVisible();
    expect(dialog).toBeVisible();
    expect(loss).toBeChecked();
    expect(writers).toBeChecked();
    expect(
      within(dialog).getByRole("button", { name: "Try activation again" }),
    ).toBeEnabled();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Try activation again" }),
    );
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Activate scoped enforcement" }),
      ).not.toBeInTheDocument();
    });
    expect(
      await screen.findByText("Scoped enforcement activated at revision 3."),
    ).toBeVisible();
    expect(
      screen.getByText(/Scoped enforcement is active/),
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Review activation" }),
    ).not.toBeInTheDocument();
    expect(
      api.requests.filter(
        (request) =>
          request.method === "POST" &&
          request.path === "/api/v1/access-policy/activate",
      ),
    ).toHaveLength(2);
    expect(
      api.requests.find(
        (request) =>
          request.method === "POST" &&
          request.path === "/api/v1/access-policy/activate",
      )?.body,
    ).toMatchObject({
      expectedRevision: 2,
      previewFingerprint: "review-fingerprint-1234567890",
      confirmAccessLoss: true,
      confirmWritersUpgraded: true,
    });
  });

  it("clears activation acknowledgements when the reviewed fingerprint changes", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", {
      name: "Scoped enforcement activation",
    });
    const loss = await screen.findByRole("checkbox", {
      name: /I acknowledge that the accounts shown above/,
    });
    const writers = screen.getByRole("checkbox", {
      name: /I confirm every running writer/,
    });
    const review = screen.getByRole("button", { name: "Review activation" });
    fireEvent.click(loss);
    fireEvent.click(writers);
    expect(loss).toBeChecked();
    expect(writers).toBeChecked();
    expect(review).toBeEnabled();

    api.state.snapshot = {
      ...api.state.snapshot,
      revision: 3,
      activationPreview: {
        ...api.state.snapshot.activationPreview,
        revision: 3,
        fingerprint: "fresh-review-fingerprint-999",
      },
    };
    fireEvent.click(
      screen.getByRole("button", { name: "Refresh activation review" }),
    );
    expect(await screen.findByText(/fresh-review/)).toBeVisible();
    expect(loss).not.toBeChecked();
    expect(writers).not.toBeChecked();
    expect(review).toBeDisabled();

    fireEvent.click(loss);
    fireEvent.click(writers);
    expect(review).toBeEnabled();
  });

  it("previews, explicitly confirms and applies a reviewed mapping with refreshed activation preview", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", {
      name: "Scoped enforcement activation",
    });
    const loss = await screen.findByRole("checkbox", {
      name: /I acknowledge that the accounts shown above/,
    });
    const writers = screen.getByRole("checkbox", {
      name: /I confirm every running writer/,
    });
    fireEvent.click(loss);
    fireEvent.click(writers);
    expect(loss).toBeChecked();
    expect(writers).toBeChecked();

    fireEvent.change(screen.getByLabelText("Detection ID"), {
      target: { value: "brute-force-then-success" },
    });
    fireEvent.change(screen.getByLabelText("Detection version"), {
      target: { value: "1.0.0" },
    });
    fireEvent.change(screen.getByLabelText("Access tags"), {
      target: { value: "identity, hr" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview mapping" }));
    expect(await screen.findByText("mapping-fingerprint-2")).toBeVisible();
    expect(screen.getByText(/Policy state PREVIEW/)).toBeVisible();
    expect(
      screen.getByText(/1 alerts · 1 cases · 2 excluded/),
    ).toBeVisible();
    expect(screen.getByText(/0 uncovered alerts/)).toBeVisible();
    expect(
      api.requests.find(
        (request) =>
          request.path ===
          "/api/v1/access-policy/historical-mappings/preview",
      )?.body,
    ).toEqual({
      rules: [
        {
          detectionId: "brute-force-then-success",
          detectionVersion: "1.0.0",
          accessTags: ["identity", "hr"],
        },
      ],
    });
    expect(
      api.requests.some(
        (request) =>
          request.path ===
          "/api/v1/access-policy/historical-mappings/apply",
      ),
    ).toBe(false);

    fireEvent.click(
      screen.getByRole("button", { name: "Review historical classification" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Confirm historical classification",
    });
    expect(within(dialog).getByText("mapping-fingerprint-2")).toBeVisible();
    expect(
      within(dialog).getByText(/brute-force-then-success@1\.0\.0/),
    ).toBeVisible();
    const confirm = within(dialog).getByRole("button", {
      name: "Classify historical alerts",
    });
    expect(confirm).toBeDisabled();
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm these exact reviewed mappings/,
      }),
    );
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", {
          name: "Confirm historical classification",
        }),
      ).not.toBeInTheDocument();
    });
    expect(
      await screen.findByText(
        "Classified 1 historical alert. Activation preview refreshed; review activation again.",
      ),
    ).toBeVisible();
    expect(
      api.requests.find(
        (request) =>
          request.path ===
          "/api/v1/access-policy/historical-mappings/apply",
      )?.body,
    ).toEqual({
      expectedRevision: 2,
      previewFingerprint: "mapping-fingerprint-2",
      rules: [
        {
          detectionId: "brute-force-then-success",
          detectionVersion: "1.0.0",
          accessTags: ["identity", "hr"],
        },
      ],
      confirmClassification: true,
    });
    expect(await screen.findByText(/post-mapping/)).toBeVisible();
    expect(loss).not.toBeChecked();
    expect(writers).not.toBeChecked();
    expect(
      screen.getByRole("button", { name: "Review activation" }),
    ).toBeDisabled();
    expect(
      api.requests.some(
        (request) => request.path === "/api/v1/access-policy/activate",
      ),
    ).toBe(false);
  });

  it("preserves confirmation and retries the exact classification after an audit failure", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", {
      name: "Scoped enforcement activation",
    });
    fireEvent.change(screen.getByLabelText("Detection ID"), {
      target: { value: "brute-force-then-success" },
    });
    fireEvent.change(screen.getByLabelText("Detection version"), {
      target: { value: "1.0.0" },
    });
    fireEvent.change(screen.getByLabelText("Access tags"), {
      target: { value: "identity" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview mapping" }));
    await screen.findByText("mapping-fingerprint-2");
    fireEvent.click(
      screen.getByRole("button", { name: "Review historical classification" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Confirm historical classification",
    });
    const confirmation = within(dialog).getByRole("checkbox", {
      name: /I confirm these exact reviewed mappings/,
    });
    fireEvent.click(confirmation);
    let attempts = 0;
    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path ===
          "/api/v1/access-policy/historical-mappings/apply"
      ) {
        attempts += 1;
        if (attempts === 1) {
          return errorResponse(
            503,
            "AUDIT_UNAVAILABLE",
            "policy audit is unavailable",
          );
        }
      }
      return undefined;
    });
    fireEvent.click(
      within(dialog).getByRole("button", {
        name: "Classify historical alerts",
      }),
    );
    expect(
      await within(dialog).findByText(
        "Policy audit is unavailable. No changes were saved. Try again.",
      ),
    ).toBeVisible();
    expect(dialog).toBeVisible();
    expect(confirmation).toBeChecked();
    const retry = within(dialog).getByRole("button", {
      name: "Try classification again",
    });
    expect(retry).toBeEnabled();
    fireEvent.click(retry);
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", {
          name: "Confirm historical classification",
        }),
      ).not.toBeInTheDocument();
    });
    expect(
      await screen.findByText(
        "Classified 1 historical alert. Activation preview refreshed; review activation again.",
      ),
    ).toBeVisible();
    const attemptsSent = api.requests.filter(
      (request) =>
        request.path ===
        "/api/v1/access-policy/historical-mappings/apply",
    );
    expect(attemptsSent).toHaveLength(2);
    expect(attemptsSent[1]?.body).toEqual(attemptsSent[0]?.body);
  });

  it("reports replay, handles stale previews, and clears protected content on denial", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", {
      name: "Scoped enforcement activation",
    });
    const previewMapping = async () => {
      fireEvent.change(screen.getByLabelText("Detection ID"), {
        target: { value: "brute-force-then-success" },
      });
      fireEvent.change(screen.getByLabelText("Detection version"), {
        target: { value: "1.0.0" },
      });
      fireEvent.change(screen.getByLabelText("Access tags"), {
        target: { value: "identity" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Preview mapping" }));
      await screen.findByText("mapping-fingerprint-2");
    };
    await previewMapping();
    fireEvent.click(
      screen.getByRole("button", { name: "Review historical classification" }),
    );
    let dialog = await screen.findByRole("dialog", {
      name: "Confirm historical classification",
    });
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm these exact reviewed mappings/,
      }),
    );
    api.setOverride((request) => {
      if (request.path === "/api/v1/access-policy/historical-mappings/apply") {
        const result: HistoricalMappingApplyResult = {
          replayed: true,
          classifiedAlerts: 1,
          rules: [
            {
              detectionId: "brute-force-then-success",
              detectionVersion: "1.0.0",
              accessTags: ["identity"],
              classifiedAlerts: 1,
            },
          ],
          snapshot: api.state.snapshot,
        };
        return jsonResponse(result);
      }
      return undefined;
    });
    fireEvent.click(
      within(dialog).getByRole("button", {
        name: "Classify historical alerts",
      }),
    );
    expect(
      await screen.findByText(
        "These historical mappings were already applied. No changes were made.",
      ),
    ).toBeVisible();

    await previewMapping();
    fireEvent.click(
      screen.getByRole("button", { name: "Review historical classification" }),
    );
    dialog = await screen.findByRole("dialog", {
      name: "Confirm historical classification",
    });
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm these exact reviewed mappings/,
      }),
    );
    api.setOverride((request) => {
      if (request.path === "/api/v1/access-policy/historical-mappings/apply") {
        return errorResponse(
          409,
          "VERSION_CONFLICT",
          "the policy preview is out of date",
        );
      }
      return undefined;
    });
    fireEvent.click(
      within(dialog).getByRole("button", {
        name: "Classify historical alerts",
      }),
    );
    expect(
      await within(dialog).findByText(
        "The policy or historical records changed. Refresh the mapping preview before classifying.",
      ),
    ).toBeVisible();
    expect(
      within(dialog).getByRole("button", {
        name: "Classify historical alerts",
      }),
    ).toBeDisabled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", {
          name: "Confirm historical classification",
        }),
      ).not.toBeInTheDocument();
    });
    expect(
      screen.getByText(/Mapping preview is stale\. Preview it again/),
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Review historical classification" }),
    ).toBeDisabled();

    api.setOverride(undefined);
    await previewMapping();
    api.setOverride((request) => {
      if (request.path === "/api/v1/access-policy/historical-mappings/apply") {
        return errorResponse(403, "FORBIDDEN", "permission denied");
      }
      return undefined;
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Review historical classification" }),
    );
    dialog = await screen.findByRole("dialog", {
      name: "Confirm historical classification",
    });
    fireEvent.click(
      within(dialog).getByRole("checkbox", {
        name: /I confirm these exact reviewed mappings/,
      }),
    );
    fireEvent.click(
      within(dialog).getByRole("button", {
        name: "Classify historical alerts",
      }),
    );
    expect(
      await screen.findByRole("heading", {
        name: "Administrator access is required.",
      }),
    ).toBeVisible();
    expect(
      screen.queryByText("Scoped enforcement activation"),
    ).not.toBeInTheDocument();
  });

  it("clears mapping previews when rules change and blocks classification outside PREVIEW", async () => {
    const api = stubPolicyApi();
    renderPolicy("/admin/policy");
    await screen.findByRole("heading", {
      name: "Scoped enforcement activation",
    });
    fireEvent.change(screen.getByLabelText("Detection ID"), {
      target: { value: "brute-force-then-success" },
    });
    fireEvent.change(screen.getByLabelText("Detection version"), {
      target: { value: "1.0.0" },
    });
    fireEvent.change(screen.getByLabelText("Access tags"), {
      target: { value: "identity" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview mapping" }));
    await screen.findByText("mapping-fingerprint-2");
    fireEvent.change(screen.getByLabelText("Access tags"), {
      target: { value: "identity, hr" },
    });
    expect(screen.queryByText("mapping-fingerprint-2")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", {
        name: "Review historical classification",
      }),
    ).not.toBeInTheDocument();

    api.setOverride((request) => {
      if (
        request.method === "POST" &&
        request.path ===
          "/api/v1/access-policy/historical-mappings/preview"
      ) {
        return jsonResponse({
          state: "ACTIVE",
          revision: 2,
          fingerprint: "mapping-fingerprint-active",
          rules: [
            {
              detectionId: "brute-force-then-success",
              detectionVersion: "1.0.0",
              accessTags: ["hr", "identity"],
              unresolvedAlerts: 1,
              unresolvedCases: 1,
              excludedAlerts: 0,
            },
          ],
          uncoveredAlerts: 0,
          resolvableCases: 1,
          remainingUnresolvedCases: 0,
        });
      }
      return undefined;
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview mapping" }));
    expect(
      await screen.findByText("mapping-fingerprint-active"),
    ).toBeVisible();
    expect(
      screen.getByText(/Policy state ACTIVE/),
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Review historical classification" }),
    ).toBeDisabled();
    expect(
      screen.getByText(
        /Historical classification requires the policy to remain in PREVIEW/,
      ),
    ).toBeVisible();

    api.setOverride(undefined);
    api.state.snapshot = {
      ...api.state.snapshot,
      state: "ACTIVE",
      activationFingerprint: "active-fingerprint",
    };
    fireEvent.click(
      screen.getByRole("button", { name: "Refresh activation review" }),
    );
    await screen.findByText(/Scoped enforcement is active/);
    expect(
      screen.queryByRole("button", { name: "Preview mapping" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", {
        name: "Review historical classification",
      }),
    ).not.toBeInTheDocument();
  });

  it("returns focus to Review activation when Escape dismisses the dialog", async () => {
    stubPolicyApi();
    renderPolicy("/admin/policy");
    const review = await screen.findByRole("button", {
      name: "Review activation",
    });
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I acknowledge that the accounts shown above/,
      }),
    );
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I confirm every running writer/,
      }),
    );
    review.focus();
    fireEvent.keyDown(review, { key: "Enter" });
    fireEvent.click(review);
    const dialog = await screen.findByRole("dialog", {
      name: "Activate scoped enforcement",
    });
    expect(dialog).toBeVisible();
    fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Activate scoped enforcement" }),
      ).not.toBeInTheDocument();
    });
    await waitFor(() => expect(review).toHaveFocus());
  });
});
