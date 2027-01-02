import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import type { APIRequestContext, Page } from "@playwright/test";
import type {
  HistoricalMappingPreview,
  HistoricalMappingRule,
  PolicyDocument,
  PolicyPreview,
  PolicySnapshot,
} from "../src/features/policy/types.ts";
import { expectAccessible } from "./support/accessibility.ts";
import { ContractGuard } from "./support/api.ts";
import { API_PREFIX } from "./support/routes.ts";
import {
  SCOPE_FIXTURE_PASSWORD,
  setupScopeFixture,
  type ScopeFixture,
} from "./support/seed.ts";
import {
  APP_ORIGIN,
  BROWSER_HEADERS,
  expect,
  expectNoSideScroll,
  injectFault,
  settleTheme,
  signIn,
  test,
  VIEWPORTS,
} from "./support/test.ts";

test.setTimeout(90_000);

const VISUALS_DIR = resolve(process.cwd(), "../.make/wave-d-visuals");
const POLICY_ROLE = "POLICY_SCOPE";
const POLICY_USER_EMAIL = "policy.scope@example.test";
const POLICY_USER_PASSWORD = "policy scope horse battery";

let fixture: ScopeFixture;

async function signInFixture(
  page: Page,
  email: string,
  password: string,
): Promise<void> {
  await page.context().clearCookies();
  const response = await page.request.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email, password },
  });
  expect(response.status(), `sign in as ${email}`).toBe(200);
}

async function getPolicySnapshot(
  request: APIRequestContext,
): Promise<PolicySnapshot> {
  const response = await request.get(`${APP_ORIGIN}${API_PREFIX}/access-policy`, {
    headers: BROWSER_HEADERS,
  });
  expect(response.status(), "read access policy").toBe(200);
  return (await response.json()) as PolicySnapshot;
}

async function previewPolicy(
  request: APIRequestContext,
  expectedRevision: number,
  policy: PolicyDocument,
): Promise<PolicyPreview> {
  const response = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/access-policy/preview`,
    {
      headers: BROWSER_HEADERS,
      data: { expectedRevision, policy },
    },
  );
  expect(response.status(), "preview access policy").toBe(200);
  return (await response.json()) as PolicyPreview;
}

async function applyPolicy(
  request: APIRequestContext,
  expectedRevision: number,
  policy: PolicyDocument,
): Promise<PolicySnapshot> {
  const preview = await previewPolicy(request, expectedRevision, policy);
  const response = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/access-policy/apply`,
    {
      headers: BROWSER_HEADERS,
      data: {
        expectedRevision,
        previewFingerprint: preview.fingerprint,
        policy,
      },
    },
  );
  expect(response.status(), "apply access policy").toBe(200);
  return (await response.json()) as PolicySnapshot;
}

async function previewHistoricalMapping(
  request: APIRequestContext,
  rules: HistoricalMappingRule[],
): Promise<HistoricalMappingPreview> {
  const response = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/access-policy/historical-mappings/preview`,
    {
      headers: BROWSER_HEADERS,
      data: { rules },
    },
  );
  expect(response.status(), "preview historical mapping").toBe(200);
  return (await response.json()) as HistoricalMappingPreview;
}

async function expectRolePanesSideBySide(
  page: Page,
  state: string,
): Promise<void> {
  const rolesBox = await page
    .getByRole("region", { name: "Roles" })
    .boundingBox();
  const editorBox = await page
    .getByRole("region", { name: "Role grants editor" })
    .boundingBox();
  if (rolesBox === null || editorBox === null) {
    throw new Error(`${state}: a role pane has no bounding box`);
  }
  expect(
    editorBox.x,
    `${state}: the editor sits to the right of the roles list`,
  ).toBeGreaterThanOrEqual(rolesBox.x + rolesBox.width);
  expect(
    Math.abs(editorBox.y - rolesBox.y),
    `${state}: both role panes start at the same top`,
  ).toBeLessThanOrEqual(1);
}

async function createUserWithPassword(
  request: APIRequestContext,
  email: string,
  displayName: string,
  roles: string[],
  password: string,
): Promise<{ id: string }> {
  const created = await request.post(`${APP_ORIGIN}${API_PREFIX}/users`, {
    headers: BROWSER_HEADERS,
    data: { email, displayName, roles },
  });
  expect(created.status(), `create ${email}`).toBe(201);
  const user = (await created.json()) as { id: string };
  const reset = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/users/${user.id}/password-reset`,
    { headers: BROWSER_HEADERS },
  );
  expect(reset.status(), `reset token for ${email}`).toBe(201);
  const { resetToken } = (await reset.json()) as { resetToken: string };
  const used = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/auth/password-reset`,
    {
      headers: BROWSER_HEADERS,
      data: { token: resetToken, password },
    },
  );
  expect(used.status(), `activate ${email}`).toBe(204);
  return user;
}

test.beforeAll(async () => {
  fixture = await setupScopeFixture();
});

test("creates a custom role, previews and applies through stale recovery, and validates bounded YAML", async ({
  page,
}) => {
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page, "admin");
  await page.goto("/admin/roles");
  await expect(
    page.getByRole("heading", { name: "Roles & access tags" }),
  ).toBeVisible();
  const navigation = page.getByRole("navigation", { name: "Main" });
  await expect(navigation.getByRole("link", { name: "Roles" })).toHaveAttribute(
    "href",
    "/admin/roles",
  );
  await expect(navigation.getByRole("link", { name: "Policy" })).toHaveAttribute(
    "href",
    "/admin/policy",
  );

  await page.getByRole("button", { name: "Create role" }).click();
  const createDialog = page.getByRole("dialog", { name: "Create role" });
  await expect(createDialog).toBeVisible();
  await createDialog.getByRole("button", { name: "Create role" }).click();
  await expect(
    createDialog.getByText(/Use upper-case letters and underscores/),
  ).toBeVisible();
  await createDialog.getByLabel("Role name").fill(POLICY_ROLE);
  await createDialog.getByRole("button", { name: "Create role" }).click();
  await expect(createDialog).toBeHidden();
  const editor = page.getByRole("region", { name: "Role grants editor" });
  const editorHeading = editor.getByRole("heading", { name: POLICY_ROLE });
  await expect(editorHeading).toBeVisible();
  await expect(editorHeading).toBeFocused();

  const identityReadCases = editor.getByRole("checkbox", {
    name: "Grant Read cases on identity",
  });
  const identityReadAlerts = editor.getByRole("checkbox", {
    name: "Grant Read alerts on identity",
  });
  const hrReadCases = editor.getByRole("checkbox", {
    name: "Grant Read cases on hr",
  });
  const hrReadAlerts = editor.getByRole("checkbox", {
    name: "Grant Read alerts on hr",
  });
  await identityReadCases.click();
  await identityReadAlerts.click();
  await hrReadCases.click();
  await hrReadAlerts.click();
  await expect(identityReadCases).toBeChecked();
  await expect(hrReadCases).toBeChecked();

  await editor.getByRole("button", { name: "Preview change" }).click();
  await expect(page).toHaveURL(/\/admin\/policy$/);
  await expect(page.getByText("Applicable preview")).toBeVisible();
  await expect(
    page.getByText("+ POLICY_SCOPE · identity · case:read"),
  ).toBeVisible();
  await expect(page.getByText("+ POLICY_SCOPE · hr · alert:read")).toBeVisible();

  // Another administrator advances the revision while this preview is open.
  const before = await getPolicySnapshot(page.request);
  const temporary: PolicyDocument = {
    version: 1,
    roles: [
      ...before.policy.roles,
      { name: "EXTERNAL_ROLE", grants: [] },
    ],
  };
  await applyPolicy(page.request, before.revision, temporary);

  await page.getByRole("button", { name: "Apply policy" }).click();
  await expect(
    page.getByText(/The policy changed in another session/),
  ).toBeVisible();
  await expect(page.getByText("Stale preview")).toBeVisible();
  await expect(page.getByText("+ POLICY_SCOPE · identity · case:read")).toBeVisible();
  await expect(page.getByRole("button", { name: "Apply policy" })).toBeDisabled();

  await page.getByRole("button", { name: "Refresh preview" }).click();
  await expect(page.getByText("Applicable preview")).toBeVisible();
  await page.getByRole("button", { name: "Apply policy" }).click();
  await expect(page.getByText(/Policy saved at revision/)).toBeVisible();

  const saved = await getPolicySnapshot(page.request);
  const savedNames = saved.policy.roles.map((role) => role.name);
  expect(savedNames).toContain(POLICY_ROLE);
  expect(savedNames).not.toContain("EXTERNAL_ROLE");
  const policyScope = saved.policy.roles.find((role) => role.name === POLICY_ROLE);
  expect(policyScope?.grants).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        accessTag: "identity",
        permissions: ["alert:read", "case:read"],
      }),
      expect.objectContaining({
        accessTag: "hr",
        permissions: ["alert:read", "case:read"],
      }),
    ]),
  );

  await createUserWithPassword(
    page.request,
    POLICY_USER_EMAIL,
    "Policy Scope",
    [POLICY_ROLE],
    POLICY_USER_PASSWORD,
  );

  await page.getByRole("button", { name: "Export YAML" }).click();
  await expect(
    page.getByText("Loaded the saved policy YAML for export."),
  ).toBeVisible();
  const yamlField = page.getByLabel("Policy YAML");
  const exported = await yamlField.inputValue();
  expect(exported).toContain("version: 1");
  expect(exported).toContain(POLICY_ROLE);
  expect(exported).not.toContain("@example.test");
  expect(exported).not.toContain("Policy Scope");

  await yamlField.fill(`version: 1
roles:
  - name: ${POLICY_ROLE}
    grants:
      - accessTag: identity
        permissions: [case:export]
`);
  await page.getByRole("button", { name: "Preview YAML import" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "invalid access action" })).toBeVisible();
  await expect(yamlField).toHaveValue(/case:export/);

  await page.getByRole("button", { name: "Export YAML" }).click();
  await yamlField.fill(`version: 1
roles:
  - name: ${POLICY_ROLE}
    grants:
      - accessTag: identity
        permissions: [case:read, case:read]
`);
  await page.getByRole("button", { name: "Preview YAML import" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "duplicate grant" })).toBeVisible();
  await expect(yamlField).toHaveValue(/case:read, case:read/);

  await page.getByRole("button", { name: "Export YAML" }).click();
  const previewYaml = `${exported.trimEnd()}
- name: TEMP_PREVIEW
  grants: []
`;
  await yamlField.fill(previewYaml);
  await injectFault(
    page,
    "POST",
    "/api/v1/access-policy/preview",
    {
      status: 500,
      body: {
        error: { code: "INTERNAL_ERROR", message: "boom", details: {} },
      },
    },
    { times: 1 },
  );
  await page.getByRole("button", { name: "Preview YAML import" }).click();
  await expect(
    page.getByText("The policy request failed. Your draft is preserved; try again."),
  ).toBeVisible();
  await expect(yamlField).toHaveValue(previewYaml);
  await page.getByRole("button", { name: "Preview YAML import" }).click();
  await expect(page.getByText("Applicable preview")).toBeVisible();
  await expect(page.getByText("+ TEMP_PREVIEW")).toBeVisible();
  await page.getByRole("button", { name: "Export YAML" }).click();
  await expect(yamlField).toHaveValue(exported);
});

test("roles and policy are keyboard accessible and reviewed in both themes at 390 and 1440", async ({
  page,
}) => {
  mkdirSync(VISUALS_DIR, { recursive: true });
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page, "admin");
  await page.goto("/admin/roles");
  const roleLink = page.getByRole("link", { name: POLICY_ROLE });
  await expect(roleLink).toBeVisible();
  await roleLink.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/admin\/roles\?role=POLICY_SCOPE$/);
  const editorHeading = page.getByRole("heading", { name: POLICY_ROLE });
  await expect(editorHeading).toBeVisible();
  await expect(editorHeading).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/\/admin\/roles$/);
  await expect(roleLink).toBeFocused();

  for (const viewport of [
    { name: "390", size: VIEWPORTS.phone },
    { name: "1440", size: VIEWPORTS.desktop },
  ]) {
    await page.setViewportSize(viewport.size);
    for (const scheme of ["light", "dark"] as const) {
      await page.goto(`/admin/roles?role=${POLICY_ROLE}`);
      await expect(page.getByRole("heading", { name: POLICY_ROLE })).toBeVisible();
      await page.emulateMedia({ colorScheme: scheme });
      await settleTheme(page, scheme);
      await expectAccessible(page);
      await expectNoSideScroll(page, `roles ${viewport.name} ${scheme}`);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `policy-roles-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });

      await page.goto("/admin/policy");
      await expect(
        page.getByRole("heading", { name: "Policy preview" }),
      ).toBeVisible();
      await expect(
        page.getByRole("heading", { name: "Scoped enforcement activation" }),
      ).toBeVisible();
      await expect(page.getByText("UNCLASSIFIED").first()).toBeVisible();
      await settleTheme(page, scheme);
      await expectAccessible(page);
      await expectNoSideScroll(page, `policy ${viewport.name} ${scheme}`);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `policy-preview-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
      await page
        .getByRole("heading", { name: "Scoped enforcement activation" })
        .scrollIntoViewIfNeeded();
      await expect(
        page.getByRole("heading", { name: "Scoped enforcement activation" }),
      ).toBeInViewport();
      await expectNoSideScroll(
        page,
        `activation ${viewport.name} ${scheme}`,
      );
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `policy-activation-${viewport.name}-${scheme}.png`,
        ),
      });
    }
  }
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");
});

test("keeps the roles panes side by side on desktop and recovers from an unknown role on narrow screens", async ({
  page,
}) => {
  mkdirSync(VISUALS_DIR, { recursive: true });
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page, "admin");

  await page.goto("/admin/roles");
  await expectRolePanesSideBySide(page, "unselected role");
  await expect(page.getByText("Select a role.")).toBeVisible();

  await page.goto("/admin/roles?role=UNKNOWN_ROLE");
  await expect(page.getByText("Role not found.")).toBeVisible();
  await expectRolePanesSideBySide(page, "missing role");

  await page.setViewportSize(VIEWPORTS.phone);
  await page.goto("/admin/roles?role=UNKNOWN_ROLE");
  await expect(page.getByText("Role not found.")).toBeVisible();
  await expect(page.getByRole("region", { name: "Roles" })).toBeHidden();
  await page.getByRole("button", { name: "Back to roles" }).click();
  await expect(page).toHaveURL(/\/admin\/roles$/);
  await expect(page.getByRole("region", { name: "Roles" })).toBeVisible();
  await expect(page.getByText("Select a role.")).toBeHidden();

  for (const viewport of [
    { name: "390", size: VIEWPORTS.phone },
    { name: "1440", size: VIEWPORTS.desktop },
  ]) {
    await page.setViewportSize(viewport.size);
    for (const scheme of ["light", "dark"] as const) {
      await page.goto("/admin/roles");
      await expect(
        page.getByRole("heading", { name: "Custom roles" }),
      ).toBeVisible();
      await page.emulateMedia({ colorScheme: scheme });
      await settleTheme(page, scheme);
      await expectAccessible(page);
      await expectNoSideScroll(page, `roles empty ${viewport.name} ${scheme}`);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `policy-roles-empty-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });

      await page.goto("/admin/roles?role=UNKNOWN_ROLE");
      await expect(page.getByText("Role not found.")).toBeVisible();
      await settleTheme(page, scheme);
      await expectAccessible(page);
      await expectNoSideScroll(
        page,
        `roles missing ${viewport.name} ${scheme}`,
      );
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `policy-roles-missing-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
    }
  }
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");
});

test("applies an explicitly reviewed historical mapping in PREVIEW with stale, failure, replay and denial checks", async ({
  page,
  browser,
}) => {
  mkdirSync(VISUALS_DIR, { recursive: true });
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page, "admin");
  const rules: HistoricalMappingRule[] = [
    {
      detectionId: "historical-mapping",
      detectionVersion: "1.0.0",
      accessTags: ["general"],
    },
  ];
  const initial = await getPolicySnapshot(page.request);
  expect(initial.state).toBe("PREVIEW");
  const apiPreview = await previewHistoricalMapping(page.request, rules);
  expect(apiPreview.state).toBe("PREVIEW");
  expect(apiPreview.revision).toBe(initial.revision);
  expect(apiPreview.fingerprint).not.toBe("");
  expect(apiPreview.rules[0]?.unresolvedAlerts).toBe(1);
  expect(apiPreview.rules[0]?.unresolvedCases).toBe(1);
  expect(apiPreview.rules[0]?.excludedAlerts).toBe(1);
  expect(apiPreview.uncoveredAlerts).toBeGreaterThan(0);
  const uncoveredBefore = apiPreview.uncoveredAlerts;
  expect(apiPreview.resolvableCases).toBe(1);

  for (const viewport of [
    { name: "390", size: VIEWPORTS.phone },
    { name: "1440", size: VIEWPORTS.desktop },
  ]) {
    await page.setViewportSize(viewport.size);
    for (const scheme of ["light", "dark"] as const) {
      await page.goto("/admin/policy");
      await expect(
        page.getByRole("heading", { name: "Scoped enforcement activation" }),
      ).toBeVisible();
      await page.emulateMedia({ colorScheme: scheme });
      await settleTheme(page, scheme);
      await page.getByLabel("Detection ID").fill("historical-mapping");
      await page.getByLabel("Detection version").fill("1.0.0");
      await page.getByLabel("Access tags").fill("general");
      await page.getByRole("button", { name: "Preview mapping" }).click();
      await expect(page.getByText(apiPreview.fingerprint)).toBeVisible();
      await expect(page.getByText(/Policy state PREVIEW/)).toBeVisible();
      await expect(page.getByText(/1 eligible alerts/)).toContainText(
        "1 excluded alerts",
      );
      await expectAccessible(page);
      await expectNoSideScroll(
        page,
        `mapping preview ${viewport.name} ${scheme}`,
      );
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `policy-mapping-preview-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
      await page
        .getByRole("button", { name: "Review historical classification" })
        .click();
      const dialog = page.getByRole("dialog", {
        name: "Confirm historical classification",
      });
      await expect(dialog).toBeVisible();
      await expect(
        dialog.getByRole("button", { name: "Classify historical alerts" }),
      ).toBeDisabled();
      await expectAccessible(page);
      await dialog.screenshot({
        path: resolve(
          VISUALS_DIR,
          `policy-mapping-dialog-${viewport.name}-${scheme}.png`,
        ),
      });
      if (viewport.name === "390" && scheme === "light") {
        await page.keyboard.press("Escape");
        await expect(dialog).toBeHidden();
        await expect(
          page.getByRole("button", {
            name: "Review historical classification",
          }),
        ).toBeFocused();
      } else {
        await dialog.getByRole("button", { name: "Cancel" }).click();
        await expect(dialog).toBeHidden();
      }
    }
  }
  await page.setViewportSize(VIEWPORTS.desktop);
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");

  await page.goto("/admin/policy");
  await expect(
    page.getByRole("heading", { name: "Scoped enforcement activation" }),
  ).toBeVisible();
  await page.getByLabel("Detection ID").fill("historical-mapping");
  await page.getByLabel("Detection version").fill("1.0.0");
  await page.getByLabel("Access tags").fill("general");
  await page.getByRole("button", { name: "Preview mapping" }).click();
  await expect(page.getByText(apiPreview.fingerprint)).toBeVisible();
  await expect(page.getByText(/Policy state PREVIEW/)).toBeVisible();
  await expect(
    page.locator("li", { hasText: "historical-mapping@1.0.0" }),
  ).toContainText("1 excluded");

  const stagedBeforeChange = await getPolicySnapshot(page.request);
  await page
    .getByRole("button", { name: "Review historical classification" })
    .click();
  let dialog = page.getByRole("dialog", {
    name: "Confirm historical classification",
  });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("checkbox", {
    name: /I confirm these exact reviewed mappings/,
  }).click();
  const changedPolicy: PolicyDocument = {
    version: 1,
    roles: [
      ...stagedBeforeChange.policy.roles,
      { name: "HISTORY_PROBE", grants: [] },
    ],
  };
  const bumped = await applyPolicy(
    page.request,
    stagedBeforeChange.revision,
    changedPolicy,
  );
  expect(bumped.revision).toBe(stagedBeforeChange.revision + 1);
  await dialog
    .getByRole("button", { name: "Classify historical alerts" })
    .click();
  await expect(dialog.getByRole("alert")).toHaveText(
    "The policy or historical records changed. Refresh the mapping preview before classifying.",
  );
  await expect(
    dialog.getByRole("button", { name: "Classify historical alerts" }),
  ).toBeDisabled();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText(/Mapping preview is stale\./)).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Review historical classification" }),
  ).toBeDisabled();

  await page.getByRole("button", { name: "Refresh activation review" }).click();
  await expect(
    page.getByText(`Revision ${bumped.revision}`).first(),
  ).toBeVisible();
  await page.getByRole("button", { name: "Preview mapping" }).click();
  const freshPreview = await previewHistoricalMapping(page.request, rules);
  expect(freshPreview.revision).toBe(bumped.revision);
  expect(freshPreview.fingerprint).not.toBe(apiPreview.fingerprint);
  await expect(page.getByText(freshPreview.fingerprint)).toBeVisible();
  const staged = await getPolicySnapshot(page.request);
  expect(staged.revision).toBe(freshPreview.revision);

  await page
    .getByRole("button", { name: "Review historical classification" })
    .click();
  dialog = page.getByRole("dialog", {
    name: "Confirm historical classification",
  });
  await expect(dialog).toBeVisible();
  const confirmation = dialog.getByRole("checkbox", {
    name: /I confirm these exact reviewed mappings/,
  });
  await confirmation.click();
  await injectFault(
    page,
    "POST",
    "/api/v1/access-policy/historical-mappings/apply",
    {
      status: 503,
      body: {
        error: {
          code: "AUDIT_UNAVAILABLE",
          message: "policy audit is unavailable",
        },
      },
    },
    { times: 1 },
  );
  await dialog
    .getByRole("button", { name: "Classify historical alerts" })
    .click();
  await expect(dialog.getByRole("alert")).toHaveText(
    "Policy audit is unavailable. No changes were saved. Try again.",
  );
  await expect(dialog).toBeVisible();
  await expect(confirmation).toBeChecked();
  const afterFailure = await getPolicySnapshot(page.request);
  expect(afterFailure.activationPreview.fingerprint).toBe(
    staged.activationPreview.fingerprint,
  );
  await page.screenshot({
    path: resolve(VISUALS_DIR, "policy-mapping-failure-1440-light.png"),
  });
  const retry = dialog.getByRole("button", {
    name: "Try classification again",
  });
  await expect(retry).toBeEnabled();
  await retry.click();
  await expect(dialog).toBeHidden();
  await expect(
    page.getByText(
      "Classified 1 historical alert. Activation preview refreshed; review activation again.",
    ),
  ).toBeVisible();

  const after = await getPolicySnapshot(page.request);
  expect(after.state).toBe("PREVIEW");
  expect(after.revision).toBe(freshPreview.revision);
  expect(after.activationPreview.revision).toBe(freshPreview.revision);
  expect(after.activationPreview.fingerprint).not.toBe(
    staged.activationPreview.fingerprint,
  );
  expect(after.activationPreview.unresolvedAlerts).toBe(
    staged.activationPreview.unresolvedAlerts - 1,
  );
  expect(after.activationPreview.unresolvedCases).toBe(
    staged.activationPreview.unresolvedCases - 1,
  );
  await expect(
    page.getByText(
      `${after.activationPreview.fingerprint.slice(0, 12)}…`,
    ),
  ).toBeVisible();

  const afterPreview = await previewHistoricalMapping(page.request, rules);
  expect(afterPreview.rules[0]?.unresolvedAlerts).toBe(0);
  expect(afterPreview.rules[0]?.excludedAlerts).toBe(1);
  expect(afterPreview.uncoveredAlerts).toBe(uncoveredBefore);
  expect(afterPreview.resolvableCases).toBe(0);
  const historicalEntries = after.activationPreview.inventory.alerts.filter(
    (entry) => entry.detectionId === "historical-mapping",
  );
  expect(historicalEntries).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        classification: "CLASSIFIED",
        tags: ["general"],
        count: 1,
      }),
      expect.objectContaining({
        classification: "UNCLASSIFIED",
        tags: [],
        count: 1,
      }),
    ]),
  );

  const applyPayload = {
    expectedRevision: freshPreview.revision,
    previewFingerprint: freshPreview.fingerprint,
    rules,
    confirmClassification: true,
  };
  const replayResponse = await page.request.post(
    `${APP_ORIGIN}${API_PREFIX}/access-policy/historical-mappings/apply`,
    { headers: BROWSER_HEADERS, data: applyPayload },
  );
  expect(replayResponse.status(), "replayed mapping apply").toBe(200);
  const replayBody = (await replayResponse.json()) as {
    replayed: boolean;
    classifiedAlerts: number;
    snapshot: PolicySnapshot;
  };
  expect(replayBody.replayed).toBe(true);
  expect(replayBody.classifiedAlerts).toBe(1);
  expect(replayBody.snapshot.activationPreview.fingerprint).toBe(
    after.activationPreview.fingerprint,
  );
  const auditResponse = await page.request.get(
    `${APP_ORIGIN}${API_PREFIX}/audit-events?eventName=simple_siem.access.historical_mapping_classified&pageSize=100`,
    { headers: BROWSER_HEADERS },
  );
  expect(auditResponse.status(), "read mapping audit events").toBe(200);
  const auditBody = (await auditResponse.json()) as {
    data: unknown[];
    pagination: { totalItems: number };
  };
  expect(auditBody.pagination.totalItems).toBe(1);

  const staleActivation = await page.request.post(
    `${APP_ORIGIN}${API_PREFIX}/access-policy/activate`,
    {
      headers: BROWSER_HEADERS,
      data: {
        expectedRevision: staged.revision,
        previewFingerprint: staged.activationPreview.fingerprint,
        confirmAccessLoss: true,
        confirmWritersUpgraded: true,
      },
    },
  );
  expect(staleActivation.status(), "stale activation preview").toBe(409);
  const staleActivationBody = (await staleActivation.json()) as {
    error: { code: string };
  };
  expect(staleActivationBody.error.code).toBe("VERSION_CONFLICT");
  const stillPreview = await getPolicySnapshot(page.request);
  expect(stillPreview.state).toBe("PREVIEW");

  const userContext = await browser.newContext();
  const userPage = await userContext.newPage();
  try {
    await signInFixture(
      userPage,
      "scope-identity@example.test",
      SCOPE_FIXTURE_PASSWORD,
    );
    await userPage.goto("/admin/policy");
    await expect(
      userPage.getByRole("heading", {
        name: "Administrator access is required.",
      }),
    ).toBeVisible();
    await expect(
      userPage.getByRole("button", { name: "Preview mapping" }),
    ).toHaveCount(0);
    const denied = await userPage.request.post(
      `${APP_ORIGIN}${API_PREFIX}/access-policy/historical-mappings/apply`,
      {
        headers: BROWSER_HEADERS,
        data: {
          ...applyPayload,
          expectedRevision: after.revision,
          previewFingerprint: afterPreview.fingerprint,
        },
      },
    );
    expect(denied.status(), "non-admin mapping apply").toBe(403);
  } finally {
    await userContext.close();
  }
});

test("reviews historical mappings and activates only after acknowledgements with failure retry", async ({
  page,
}) => {
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page, "admin");
  await page.goto("/admin/policy");
  await expect(
    page.getByRole("heading", { name: "Scoped enforcement activation" }),
  ).toBeVisible();
  const before = await getPolicySnapshot(page.request);
  expect(before.state).toBe("PREVIEW");
  await expect(page.getByText("Scope Identity Reader")).toBeVisible();
  await expect(page.getByText("Policy Scope")).toBeVisible();
  await expect(page.getByText("UNCLASSIFIED").first()).toBeVisible();

  await page.getByLabel("Detection ID").fill("brute-force-then-success");
  await page.getByLabel("Detection version").fill("1.0.0");
  await page.getByLabel("Access tags").fill("identity, hr");
  await page.getByRole("button", { name: "Preview mapping" }).click();
  await expect(page.getByText(/@1\.0\.0/)).toBeVisible();
  await expect(page.getByText(/1 resolvable cases/)).toBeVisible();
  const afterMapping = await getPolicySnapshot(page.request);
  expect(afterMapping.revision).toBe(before.revision);
  expect(afterMapping.state).toBe("PREVIEW");

  const loss = page.getByRole("checkbox", {
    name: /I acknowledge that the accounts shown above/,
  });
  const writers = page.getByRole("checkbox", {
    name: /I confirm every running writer/,
  });
  const review = page.getByRole("button", { name: "Review activation" });
  await expect(review).toBeDisabled();
  await loss.click();
  await expect(review).toBeDisabled();
  await writers.click();
  await review.click();
  const dialog = page.getByRole("dialog", {
    name: "Activate scoped enforcement",
  });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(before.activationPreview.fingerprint);

  await injectFault(
    page,
    "POST",
    "/api/v1/access-policy/activate",
    {
      status: 503,
      body: {
        error: {
          code: "AUDIT_UNAVAILABLE",
          message: "policy audit is unavailable",
        },
      },
    },
    { times: 1 },
  );
  await dialog
    .getByRole("button", { name: "Activate scoped enforcement" })
    .click();
  await expect(dialog.getByRole("alert")).toHaveText(
    "Policy audit is unavailable. No changes were saved. Try again.",
  );
  await expect(dialog).toBeVisible();
  await expect(page.locator("#activation-loss-confirm")).toBeChecked();
  await expect(page.locator("#activation-writers-confirm")).toBeChecked();
  const retry = dialog.getByRole("button", { name: "Try activation again" });
  await expect(retry).toBeEnabled();
  await retry.click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText(/Scoped enforcement activated at revision/)).toBeVisible();
  await expect(page.getByText(/Scoped enforcement is active/)).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Review activation" }),
  ).toHaveCount(0);
  const activated = await getPolicySnapshot(page.request);
  expect(activated.state).toBe("ACTIVE");
  expect(activated.activatedAt).not.toBeNull();
  const activeRules: HistoricalMappingRule[] = [
    {
      detectionId: "historical-mapping",
      detectionVersion: "1.0.0",
      accessTags: ["general"],
    },
  ];
  const activePreview = await previewHistoricalMapping(
    page.request,
    activeRules,
  );
  expect(activePreview.state).toBe("ACTIVE");
  const deniedActive = await page.request.post(
    `${APP_ORIGIN}${API_PREFIX}/access-policy/historical-mappings/apply`,
    {
      headers: BROWSER_HEADERS,
      data: {
        expectedRevision: activePreview.revision,
        previewFingerprint: activePreview.fingerprint,
        rules: activeRules,
        confirmClassification: true,
      },
    },
  );
  expect(deniedActive.status(), "ACTIVE mapping apply").toBe(409);
  const deniedActiveBody = (await deniedActive.json()) as {
    error: { code: string; message: string };
  };
  expect(deniedActiveBody.error.code).toBe("STATE_CONFLICT");
  expect(deniedActiveBody.error.message).toContain("PREVIEW");
  const stillActive = await getPolicySnapshot(page.request);
  expect(stillActive.state).toBe("ACTIVE");
});

test("revoking a grant in the active policy removes access from an existing session", async ({
  page,
  browser,
}) => {
  const userContext = await browser.newContext();
  const userPage = await userContext.newPage();
  const userGuard = new ContractGuard(userPage);
  try {
    await signInFixture(userPage, POLICY_USER_EMAIL, POLICY_USER_PASSWORD);
    await userPage.goto("/cases?tab=open&scope=all");
    const userTable = userPage.getByRole("table", {
      name: "Cases: Open, All",
    });
    await expect(userTable.getByText("Identity only case")).toBeVisible();
    await expect(userTable.getByText("HR only case")).toBeVisible();
    await expect(userTable.getByText("Restricted mixed case")).toBeVisible();

    await page.setViewportSize(VIEWPORTS.desktop);
    await signIn(page, "admin");
    await page.goto(`/admin/roles?role=${POLICY_ROLE}`);
    const editor = page.getByRole("region", { name: "Role grants editor" });
    await expect(editor.getByRole("heading", { name: POLICY_ROLE })).toBeVisible();
    const identityReadCases = editor.getByRole("checkbox", {
      name: "Grant Read cases on identity",
    });
    const identityReadAlerts = editor.getByRole("checkbox", {
      name: "Grant Read alerts on identity",
    });
    await expect(identityReadCases).toBeChecked();
    await identityReadCases.click();
    await identityReadAlerts.click();
    await editor.getByRole("button", { name: "Preview change" }).click();
    await expect(page).toHaveURL(/\/admin\/policy$/);
    await expect(
      page.getByText(/POLICY_SCOPE · identity · case:read/).first(),
    ).toBeVisible();
    await expect(page.getByText("Policy Scope").first()).toBeVisible();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText(/Policy saved at revision/)).toBeVisible();
    const active = await getPolicySnapshot(page.request);
    expect(active.state).toBe("ACTIVE");

    await userPage.getByRole("button", { name: "Refresh now" }).click();
    await expect(userTable.getByText("HR only case")).toBeVisible();
    await expect(userTable.getByText("Identity only case")).toHaveCount(0);
    await expect(userTable.getByText("Restricted mixed case")).toHaveCount(0);
    await userPage.goto(
      `/cases/${fixture.cases.identity.number}?scope=all`,
    );
    await expect(
      userPage.getByText(
        `Case #${fixture.cases.identity.number} was not found.`,
      ),
    ).toBeVisible();
    await expect(userPage).not.toHaveURL(/\/login/);
    const me = await userPage.request.get(`${API_PREFIX}/me`, {
      headers: BROWSER_HEADERS,
    });
    expect(me.status(), "existing session stays valid").toBe(200);
    expect(userGuard.violations, "existing session API contract").toEqual([]);
  } finally {
    await userContext.close();
  }
});
