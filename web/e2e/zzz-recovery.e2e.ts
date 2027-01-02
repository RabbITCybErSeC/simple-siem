import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import type { APIRequestContext, Locator, Page } from "@playwright/test";
import { expectAccessible } from "./support/accessibility.ts";
import { API_PREFIX } from "./support/routes.ts";
import {
  controlScopeFixture,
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
  TEST_USERS,
  VIEWPORTS,
} from "./support/test.ts";

const VISUALS_DIR = resolve(process.cwd(), "../.make/wave-d-visuals");
const RECOVERY_REASON = "Resolve the legacy unclassified case.";
const SECOND_ADMIN_PASSWORD = "recovery admin horse battery";

let fixture: ScopeFixture;

async function signInFixture(
  page: Page,
  email: string,
  password = SCOPE_FIXTURE_PASSWORD,
): Promise<void> {
  await page.context().clearCookies();
  const response = await page.request.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email, password },
  });
  expect(response.status(), `sign in as ${email}`).toBe(200);
}

async function signInAdminRequest(request: APIRequestContext): Promise<void> {
  const response = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/auth/login`,
    {
      headers: BROWSER_HEADERS,
      data: {
        email: TEST_USERS.admin.email,
        password: TEST_USERS.admin.password,
      },
    },
  );
  expect(response.status(), "sign in admin API context").toBe(200);
}

async function openRecoveryDialog(
  page: Page,
  identifier: string,
  reason = RECOVERY_REASON,
) {
  await page.getByLabel("Case or alert identifier").fill(identifier);
  await page.getByLabel("Reason").fill(reason);
  await page.getByRole("button", { name: "Review recovery" }).click();
  const dialog = page.getByRole("dialog", { name: "Confirm recovery read" });
  await expect(dialog).toBeVisible();
  return dialog;
}

async function confirmRecovery(dialog: Locator) {
  const checkbox = dialog.getByRole("checkbox", {
    name: /I confirm this audited read is necessary/i,
  });
  await checkbox.click();
  await expect(checkbox).toBeChecked();
  await dialog.getByRole("button", { name: /^Recover (case|alert)$/ }).click();
}

test.beforeAll(async () => {
  fixture = await setupScopeFixture();
  await controlScopeFixture("restore");
  await controlScopeFixture("activate");
});

test("administrator recovery is audited, non-persistent, and scoped audit remains separate", async ({
  page,
}) => {
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page, "admin");
  await page.goto("/admin/recovery");
  await expect(
    page.getByRole("heading", { name: "Recovery read" }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Recovery" })).toHaveAttribute(
    "href",
    "/admin/recovery",
  );

  const dialog = await openRecoveryDialog(
    page,
    String(fixture.cases.unclassified.number),
  );
  await confirmRecovery(dialog);

  const result = page.getByRole("region", { name: "Recovery read result" });
  await expect(result).toBeVisible();
  await expect(result).toContainText("Legacy unclassified case");
  await expect(result).toContainText("UNCLASSIFIED");
  await expect(result).toContainText("No access tags");
  await expect(result).toContainText("did not grant access");
  await expect(result).not.toContainText("Legacy unclassified alert");
  await expect(dialog).toBeHidden();

  await page.goto(`/cases/${fixture.cases.unclassified.number}?scope=all`);
  await expect(
    page.getByText(
      `Case #${fixture.cases.unclassified.number} was not found.`,
    ),
  ).toBeVisible();

  await signInFixture(page, "scope-auditor@example.test");
  await page.goto("/admin/recovery");
  await expect(
    page.getByRole("heading", {
      name: "Administrator access is required.",
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Review recovery" }),
  ).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Recovery" })).toHaveCount(0);

  const auditResponse = await page.request.get(
    `${API_PREFIX}/audit-events?eventName=simple_siem.access.recovery_read&pageSize=100`,
    { headers: BROWSER_HEADERS },
  );
  expect(auditResponse.status()).toBe(200);
  const audit = (await auditResponse.json()) as {
    data: Array<{
      id: string;
      targetType: string;
      targetId: string;
      changes: { reason?: string };
    }>;
    pagination: { totalItems: number };
  };
  const recoveryEvent = audit.data.find(
    (event) => event.targetId === fixture.cases.unclassified.id,
  );
  expect(recoveryEvent?.targetType).toBe("CASE");
  expect(recoveryEvent?.changes.reason).toBe(RECOVERY_REASON);
  expect(audit.pagination.totalItems).toBeGreaterThanOrEqual(1);

  const eventResponse = await page.request.get(
    `${API_PREFIX}/audit-events/${recoveryEvent?.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(eventResponse.status()).toBe(200);

  for (const [method, path] of [
    ["GET", `${API_PREFIX}/cases/${fixture.cases.unclassified.id}`],
    ["GET", `${API_PREFIX}/alerts`],
    ["GET", `${API_PREFIX}/users`],
    ["GET", `${API_PREFIX}/roles`],
  ] as const) {
    const denied = await page.request.fetch(`${path}`, {
      method,
      headers: BROWSER_HEADERS,
    });
    expect(denied.status(), `auditor ${method} ${path}`).toBe(403);
  }
  const deniedRecovery = await page.request.post(
    `${API_PREFIX}/recovery/cases/${fixture.cases.unclassified.id}`,
    {
      headers: BROWSER_HEADERS,
      data: { reason: "Auditor must not recover data." },
    },
  );
  expect(deniedRecovery.status()).toBe(403);

  // Admin has audit:read but no scoped grants, so the hidden case's audit
  // event and totals stay hidden from ordinary scoped audit access.
  await page.context().clearCookies();
  await signIn(page, "admin");
  const hiddenDetail = await page.request.get(
    `${API_PREFIX}/audit-events/${recoveryEvent?.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(hiddenDetail.status()).toBe(404);
  const hiddenList = await page.request.get(
    `${API_PREFIX}/audit-events?targetType=CASE&targetId=${fixture.cases.unclassified.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(hiddenList.status()).toBe(200);
  const hiddenBody = (await hiddenList.json()) as {
    data: unknown[];
    pagination: { totalItems: number };
  };
  expect(hiddenBody.data).toHaveLength(0);
  expect(hiddenBody.pagination.totalItems).toBe(0);

  await signInFixture(page, "scope-analyst@example.test");
  await page.goto("/admin/recovery");
  await expect(
    page.getByRole("heading", {
      name: "Administrator access is required.",
    }),
  ).toBeVisible();
  const analystRecovery = await page.request.post(
    `${API_PREFIX}/recovery/cases/${fixture.cases.unclassified.id}`,
    {
      headers: BROWSER_HEADERS,
      data: { reason: "Analyst must not recover data." },
    },
  );
  expect(analystRecovery.status()).toBe(403);
});

test("recovery UI handles keyboard, audit failure retry, and role revocation", async ({
  page,
  request,
}) => {
  await page.setViewportSize(VIEWPORTS.desktop);
  await signInAdminRequest(request);
  const email = `recovery-second-admin-${Date.now()}@example.test`;
  const created = await request.post(`${APP_ORIGIN}${API_PREFIX}/users`, {
    headers: BROWSER_HEADERS,
    data: {
      email,
      displayName: "Recovery Second Admin",
      roles: ["ADMIN"],
    },
  });
  expect(created.status(), "create second administrator").toBe(201);
  const secondAdmin = (await created.json()) as { id: string };
  const reset = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/users/${secondAdmin.id}/password-reset`,
    { headers: BROWSER_HEADERS },
  );
  expect(reset.status()).toBe(201);
  const { resetToken } = (await reset.json()) as { resetToken: string };
  const used = await request.post(
    `${APP_ORIGIN}${API_PREFIX}/auth/password-reset`,
    {
      headers: BROWSER_HEADERS,
      data: { token: resetToken, password: SECOND_ADMIN_PASSWORD },
    },
  );
  expect(used.status()).toBe(204);

  await signInFixture(page, email, SECOND_ADMIN_PASSWORD);
  await page.goto("/admin/recovery");
  await expect(
    page.getByRole("heading", { name: "Recovery read" }),
  ).toBeVisible();

  const review = page.getByRole("button", { name: "Review recovery" });
  await page.getByLabel("Case or alert identifier").fill(
    fixture.cases.unclassified.id,
  );
  await page.getByLabel("Reason").fill(RECOVERY_REASON);
  await review.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Confirm recovery read" });
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(review).toBeFocused();

  await page.keyboard.press("Enter");
  await expect(dialog).toBeVisible();
  const checkbox = dialog.getByRole("checkbox", {
    name: /I confirm this audited read is necessary/i,
  });
  await checkbox.focus();
  await page.keyboard.press("Space");
  await expect(checkbox).toBeChecked();

  await injectFault(
    page,
    "POST",
    `/api/v1/recovery/cases/${fixture.cases.unclassified.id}`,
    {
      status: 503,
      body: {
        error: {
          code: "AUDIT_UNAVAILABLE",
          message: "recovery audit is unavailable",
        },
      },
    },
    { times: 1 },
  );
  const recover = dialog.getByRole("button", { name: "Recover case" });
  await recover.focus();
  await page.keyboard.press("Enter");
  const failure = dialog.getByRole("alert");
  await expect(failure).toHaveText(
    "Recovery audit is unavailable. No resource data was returned.",
  );
  await expect(
    page.getByRole("region", { name: "Recovery read result" }),
  ).toHaveCount(0);
  await expect(page.getByLabel("Reason")).toHaveValue(RECOVERY_REASON);

  await dialog.getByRole("button", { name: "Try again" }).click();
  const result = page.getByRole("region", { name: "Recovery read result" });
  await expect(result).toBeVisible();
  await expect(result).toContainText("Legacy unclassified case");

  const removed = await request.delete(
    `${APP_ORIGIN}${API_PREFIX}/users/${secondAdmin.id}/roles/ADMIN`,
    { headers: BROWSER_HEADERS },
  );
  expect(removed.status(), "remove second administrator role").toBe(200);

  await page.getByRole("button", { name: "Review recovery" }).click();
  const revokedDialog = page.getByRole("dialog", {
    name: "Confirm recovery read",
  });
  await confirmRecovery(revokedDialog);
  await expect(
    page.getByRole("heading", {
      name: "Administrator access is required.",
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Recovery read result" }),
  ).toHaveCount(0);
  await expect(page.getByText("Legacy unclassified case")).toHaveCount(0);
  await expect(page.getByText(/Results were cleared/i)).toBeVisible();
  await expect(page.getByRole("link", { name: "Recovery" })).toHaveCount(0);
});

test("recovery read is accessible and responsive at 390 and 1440 in both themes", async ({
  page,
}) => {
  mkdirSync(VISUALS_DIR, { recursive: true });
  await signIn(page, "admin");

  for (const viewport of [
    { name: "390", size: VIEWPORTS.phone },
    { name: "1440", size: VIEWPORTS.desktop },
  ]) {
    await page.setViewportSize(viewport.size);
    for (const scheme of ["light", "dark"] as const) {
      await page.goto("/admin/recovery");
      await expect(
        page.getByRole("heading", { name: "Recovery read" }),
      ).toBeVisible();
      const dialog = await openRecoveryDialog(
        page,
        String(fixture.cases.unclassified.number),
      );
      await confirmRecovery(dialog);
      await expect(
        page.getByRole("region", { name: "Recovery read result" }),
      ).toBeVisible();
      await page.emulateMedia({ colorScheme: scheme });
      await settleTheme(page, scheme);
      await expectAccessible(page);
      await expectNoSideScroll(page);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `recovery-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
    }
  }
});
