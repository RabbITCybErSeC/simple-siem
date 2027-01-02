import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import type {
  APIRequestContext,
  BrowserContext,
  Page,
} from "@playwright/test";
import type { CaseDetail } from "../src/features/cases/detail/types.ts";
import type { PolicySnapshot } from "../src/features/policy/types.ts";
import { expectAccessible } from "./support/accessibility.ts";
import { ContractGuard } from "./support/api.ts";
import { API_PREFIX } from "./support/routes.ts";
import {
  controlScopeFixture,
  SCOPE_FIXTURE_PASSWORD,
  seedLoginMatch,
  seedStartedAt,
  setupScopeFixture,
  type ScopeFixture,
} from "./support/seed.ts";
import {
  APP_ORIGIN,
  BROWSER_HEADERS,
  expect,
  expectNoSideScroll,
  settleTheme,
  signIn,
  test,
  VIEWPORTS,
} from "./support/test.ts";

const VISUALS_DIR = resolve(process.cwd(), "../.make/wave-d-visuals");
const LOGIN_DETECTION = "brute-force-then-success";
const LOGIN_TITLE = "10 failed logons, then a success";
const IDENTITY_EMAIL = "scope-identity@example.test";
const HR_EMAIL = "scope-analyst@example.test";

interface LoginCase {
  id: string;
  number: number;
  version: number;
}

interface CaseListBody {
  data: Array<{ id: string; caseNumber: number; title: string; version: number }>;
}

interface AlertListBody {
  data: Array<{ id: string; detectionId: string; title: string }>;
}

let fixture: ScopeFixture;

async function signInFixture(page: Page, email: string): Promise<void> {
  await page.context().clearCookies();
  const response = await page.request.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email, password: SCOPE_FIXTURE_PASSWORD },
  });
  expect(response.status(), `sign in as ${email}`).toBe(200);
}

async function apiJson<T>(
  request: APIRequestContext,
  path: string,
): Promise<T> {
  const response = await request.get(`${API_PREFIX}${path}`, {
    headers: BROWSER_HEADERS,
  });
  expect(response.status(), `GET ${path}`).toBe(200);
  return (await response.json()) as T;
}

async function readPolicy(request: APIRequestContext): Promise<PolicySnapshot> {
  return apiJson<PolicySnapshot>(request, "/access-policy");
}

async function findLoginCase(
  request: APIRequestContext,
): Promise<LoginCase | undefined> {
  const body = await apiJson<CaseListBody>(
    request,
    `/cases?detection=${LOGIN_DETECTION}&scope=all&limit=50`,
  );
  const found = body.data.find((item) => item.title === LOGIN_TITLE);
  return found === undefined
    ? undefined
    : { id: found.id, number: found.caseNumber, version: found.version };
}

async function loginCaseForIdentity(
  request: APIRequestContext,
): Promise<LoginCase> {
  let found = await findLoginCase(request);
  if (found === undefined) {
    await seedLoginMatch(seedStartedAt().toISOString());
    found = await findLoginCase(request);
  }
  if (found === undefined) {
    throw new Error("the scheduled login case is not visible to identity");
  }
  return found;
}

async function setAnalystIdentityGrants(
  page: Page,
  grant: boolean,
): Promise<void> {
  await page.goto("/admin/roles?role=ANALYST");
  const editor = page.getByRole("region", { name: "Role grants editor" });
  await expect(
    editor.getByRole("heading", { name: "ANALYST" }),
  ).toBeVisible();
  for (const label of [
    "Grant Read cases on identity",
    "Grant Read alerts on identity",
  ]) {
    const checkbox = editor.getByRole("checkbox", { name: label });
    if ((await checkbox.isChecked()) !== grant) {
      await checkbox.click();
    }
  }
  await editor.getByRole("button", { name: "Preview change" }).click();
  await expect(page).toHaveURL(/\/admin\/policy$/);
  const prefix = grant ? "+" : "−";
  const differences = page.getByRole("list", { name: "Grant differences" });
  await expect(
    differences.getByText(`${prefix} ANALYST · identity · case:read`, {
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    differences.getByText(`${prefix} ANALYST · identity · alert:read`, {
      exact: true,
    }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Apply policy" }).click();
  await expect(page.getByText(/Policy saved at revision/)).toBeVisible();
}

test.beforeAll(async () => {
  fixture = await setupScopeFixture();
  await controlScopeFixture("restore");
  await controlScopeFixture("activate");
});

test.setTimeout(180_000);

test("scheduled login investigation, denied paths, and grant changes across active sessions", async ({
  page,
  browser,
}) => {
  await page.setViewportSize(VIEWPORTS.desktop);
  await signInFixture(page, IDENTITY_EMAIL);
  const login = await loginCaseForIdentity(page.request);
  const detailResponse = await page.request.get(
    `${API_PREFIX}/cases/${login.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(detailResponse.status(), "identity reads login case").toBe(200);
  const loginDetail = (await detailResponse.json()) as CaseDetail;
  expect(loginDetail.title).toBe(LOGIN_TITLE);
  const alerts = await apiJson<AlertListBody>(
    page.request,
    `/cases/${login.id}/alerts?limit=50`,
  );
  const loginAlert = alerts.data.find(
    (alert) => alert.detectionId === LOGIN_DETECTION,
  );
  expect(loginAlert, "login case has its detection alert").toBeDefined();
  const alertId = loginAlert?.id ?? "";
  const timeline = await apiJson<{ data: Array<{ kind: string }> }>(
    page.request,
    `/cases/${login.id}/timeline?kind=EVIDENCE&limit=50`,
  );
  expect(timeline.data.length).toBeGreaterThanOrEqual(11);

  await page.goto(`/detections/${LOGIN_DETECTION}`);
  const detection = page.getByRole("region", {
    name: "Brute force followed by a successful login",
  });
  await expect(
    detection.getByText(
      "A successful login after repeated failures may indicate account takeover.",
    ),
  ).toBeVisible();
  await detection.getByRole("link", { name: /View related cases/ }).click();
  await expect(page).toHaveURL(
    new RegExp(`/cases\\?tab=all&scope=all&detection=${LOGIN_DETECTION}$`),
  );
  const filteredTable = page.getByRole("table", {
    name: "Cases: All, All",
  });
  await expect(filteredTable.getByText(LOGIN_TITLE)).toBeVisible();
  await expect(
    filteredTable.getByText("Restricted mixed case"),
  ).toHaveCount(0);
  await expect(filteredTable.getByRole("checkbox")).toHaveCount(0);
  const loginRow = filteredTable
    .getByRole("cell", { name: `#${login.number}`, exact: true })
    .locator("..");
  await loginRow.focus();
  await page.keyboard.press("Enter");
  const heading = page.getByRole("heading", {
    level: 2,
    name: new RegExp(`^#${login.number} ${LOGIN_TITLE}`),
  });
  await expect(heading).toBeVisible();
  await expect(heading).toBeFocused();
  await page.getByRole("tab", { name: "Timeline" }).click();
  const caseRegion = page.getByRole("region", {
    name: `Case #${login.number}`,
  });
  await expect(
    caseRegion.getByRole("table", { name: "Evidence events" }).first(),
  ).toBeVisible();
  await expect(caseRegion.getByText("e2e-login-user").first()).toBeVisible();
  await expect(caseRegion.getByText("203.0.113.7").first()).toBeVisible();
  await expect(caseRegion.getByText("Failure").first()).toBeVisible();
  await expect(caseRegion.getByText("Success").first()).toBeVisible();
  await expect(
    caseRegion.getByRole("button", { name: "Close case", exact: true }),
  ).toHaveCount(0);
  await expect(
    caseRegion.getByRole("button", { name: "Assign to me", exact: true }),
  ).toHaveCount(0);
  const identityCounts = await apiJson<{ status: { OPEN: number } }>(
    page.request,
    "/cases/counts?status=OPEN",
  );

  let adminContext: BrowserContext | undefined;
  const hrContext = await browser.newContext({ baseURL: APP_ORIGIN });
  const hrPage = await hrContext.newPage();
  const hrGuard = new ContractGuard(hrPage);
  try {
    await signInFixture(hrPage, HR_EMAIL);
    const hiddenPaths = [
      `/cases/${login.id}`,
      `/cases/${login.id}/alerts`,
      `/cases/${login.id}/timeline?kind=EVIDENCE`,
      `/alerts/${alertId}`,
      `/alerts/${alertId}/evidence`,
      `/alerts/${alertId}/occurrences`,
    ];
    for (const path of hiddenPaths) {
      const response = await hrPage.request.get(`${API_PREFIX}${path}`, {
        headers: BROWSER_HEADERS,
      });
      expect(response.status(), `HR denied GET ${path}`).toBe(404);
      expect(await response.text(), `HR hidden response ${path}`).not.toContain(
        LOGIN_TITLE,
      );
    }
    const hrList = await apiJson<CaseListBody>(
      hrPage.request,
      `/cases?detection=${LOGIN_DETECTION}&scope=all&limit=50`,
    );
    expect(hrList.data.some((item) => item.id === login.id)).toBe(false);
    const hrAlerts = await apiJson<AlertListBody>(
      hrPage.request,
      `/alerts?detection=${LOGIN_DETECTION}&limit=50`,
    );
    expect(hrAlerts.data.some((alert) => alert.id === alertId)).toBe(false);
    const hrCounts = await apiJson<{ status: { OPEN: number } }>(
      hrPage.request,
      "/cases/counts?status=OPEN",
    );
    expect(hrCounts.status.OPEN).toBeLessThan(identityCounts.status.OPEN);

    const bulkDenied = await hrPage.request.post(
      `${API_PREFIX}/cases/bulk-close`,
      {
        headers: BROWSER_HEADERS,
        data: {
          cases: [{ id: login.id, version: login.version }],
          outcome: "ACCEPTED",
          closureReason: "OTHER",
          conclusion: "Must not close a hidden login case.",
        },
      },
    );
    expect(bulkDenied.status(), "HR hidden bulk close status").toBe(200);
    expect(await bulkDenied.json()).toEqual({
      results: [{ caseId: login.id, status: "NOT_FOUND", case: null }],
    });

    await hrPage.goto(`/cases/${login.number}?scope=all`);
    await expect(
      hrPage.getByText(`Case #${login.number} was not found.`),
    ).toBeVisible();
    await expect(hrPage.getByText(LOGIN_TITLE)).toHaveCount(0);

    adminContext = await browser.newContext({ baseURL: APP_ORIGIN });
    const adminPage = await adminContext.newPage();
    const adminGuard = new ContractGuard(adminPage);
    await signIn(adminPage, "admin");
    await adminPage.setViewportSize(VIEWPORTS.desktop);
    const policyBefore = await readPolicy(adminPage.request);
    expect(policyBefore.state).toBe("ACTIVE");
    const analystBefore = policyBefore.policy.roles.find(
      (role) => role.name === "ANALYST",
    );
    expect(
      analystBefore?.grants.some((grant) => grant.accessTag === "identity"),
    ).toBe(false);
    const adminHiddenCase = await adminPage.request.get(
      `${API_PREFIX}/cases/${login.id}`,
      { headers: BROWSER_HEADERS },
    );
    expect(adminHiddenCase.status(), "admin lacks implicit data access").toBe(
      404,
    );
    const hiddenAudit = await apiJson<{
      data: unknown[];
      pagination: { totalItems: number };
    }>(
      adminPage.request,
      `/audit-events?targetType=CASE&targetId=${login.id}&pageSize=100`,
    );
    expect(hiddenAudit.data).toHaveLength(0);
    expect(hiddenAudit.pagination.totalItems).toBe(0);
    await setAnalystIdentityGrants(adminPage, true);
    const grantedList = await apiJson<CaseListBody>(
      hrPage.request,
      `/cases?detection=${LOGIN_DETECTION}&scope=all&limit=50`,
    );
    expect(grantedList.data.some((item) => item.id === login.id)).toBe(true);
    expect(
      grantedList.data.some((item) => item.id === fixture.cases.mixed.id),
    ).toBe(true);

    await hrPage.goto(
      "/cases?tab=all&scope=all&detection=brute-force-then-success",
    );
    const hrTable = hrPage.getByRole("table", { name: "Cases: All, All" });
    await expect(hrTable.getByText(LOGIN_TITLE)).toBeVisible();
    await expect(hrTable.getByText("Restricted mixed case")).toBeVisible();
    await hrPage.goto(`/cases/${login.number}?scope=all`);
    const grantedCase = hrPage.getByRole("region", {
      name: `Case #${login.number}`,
    });
    await expect(
      grantedCase.getByRole("heading", {
        level: 2,
        name: new RegExp(`^#${login.number} ${LOGIN_TITLE}`),
      }),
    ).toBeVisible();
    await grantedCase.getByRole("tab", { name: "Timeline" }).click();
    await expect(grantedCase.getByText("e2e-login-user").first()).toBeVisible();

    const closeDenied = await hrPage.request.post(
      `${API_PREFIX}/cases/${login.id}/close`,
      {
        headers: BROWSER_HEADERS,
        data: {
          outcome: "ACCEPTED",
          closureReason: "OTHER",
          conclusion: "Identity read grants do not allow close.",
          version: login.version,
        },
      },
    );
    expect(closeDenied.status(), "read-only identity mixed close").toBe(403);
    const mixedDetail = await apiJson<CaseDetail>(
      hrPage.request,
      `/cases/${fixture.cases.mixed.id}`,
    );
    const mixedBulk = await hrPage.request.post(
      `${API_PREFIX}/cases/bulk-close`,
      {
        headers: BROWSER_HEADERS,
        data: {
          cases: [{ id: mixedDetail.id, version: mixedDetail.version }],
          outcome: "ACCEPTED",
          closureReason: "OTHER",
          conclusion: "Mixed close needs close on every tag.",
        },
      },
    );
    expect(mixedBulk.status()).toBe(200);
    expect(await mixedBulk.json()).toEqual({
      results: [{ caseId: mixedDetail.id, status: "FORBIDDEN", case: null }],
    });
    const mixedAfter = await apiJson<CaseDetail>(
      hrPage.request,
      `/cases/${fixture.cases.mixed.id}`,
    );
    expect(mixedAfter.status, "denied mixed close leaves case open").toBe(
      "OPEN",
    );

    await setAnalystIdentityGrants(adminPage, false);
    await hrPage.reload();
    await expect(
      hrPage.getByText(`Case #${login.number} was not found.`),
    ).toBeVisible();
    await expect(hrPage.getByText(LOGIN_TITLE)).toHaveCount(0);
    const revokedRead = await hrPage.request.get(
      `${API_PREFIX}/cases/${login.id}`,
      { headers: BROWSER_HEADERS },
    );
    expect(revokedRead.status(), "revoked grant same URL").toBe(404);
    await hrPage.goto(
      "/cases?tab=all&scope=all&detection=brute-force-then-success",
    );
    const revokedTable = hrPage.getByRole("table", {
      name: "Cases: All, All",
    });
    await expect(revokedTable.getByText("HR only case")).toBeVisible();
    await expect(revokedTable.getByText(LOGIN_TITLE)).toHaveCount(0);
    await expect(revokedTable.getByText("Restricted mixed case")).toHaveCount(
      0,
    );
    const stillSignedIn = await hrPage.request.get(`${API_PREFIX}/me`, {
      headers: BROWSER_HEADERS,
    });
    expect(stillSignedIn.status(), "revocation keeps the session").toBe(200);
    const finalDetail = await apiJson<CaseDetail>(
      page.request,
      `/cases/${login.id}`,
    );
    expect(finalDetail.status).toBe("OPEN");
    expect(finalDetail.title).toBe(LOGIN_TITLE);
    expect(hrGuard.violations, "restricted session API contract").toEqual([]);
    expect(adminGuard.violations, "admin session API contract").toEqual([]);
  } finally {
    await adminContext?.close();
    await hrContext.close();
  }
});

test("scheduled login investigation is keyboard accessible and captured in both themes", async ({
  page,
}) => {
  mkdirSync(VISUALS_DIR, { recursive: true });
  await signInFixture(page, IDENTITY_EMAIL);
  const login = await loginCaseForIdentity(page.request);
  await page.setViewportSize(VIEWPORTS.desktop);
  await page.goto(
    `/cases?tab=all&scope=all&detection=${LOGIN_DETECTION}`,
  );
  const table = page.getByRole("table", { name: "Cases: All, All" });
  await expect(table.getByText(LOGIN_TITLE)).toBeVisible();
  const navigation = page.getByRole("navigation", { name: "Main" });
  await expect(navigation.getByRole("link", { name: "Detections" })).toBeVisible();
  await expect(navigation.getByRole("link", { name: "Users" })).toHaveCount(0);
  await expect(navigation.getByRole("link", { name: "Policy" })).toHaveCount(0);
  const row = table
    .getByRole("cell", { name: `#${login.number}`, exact: true })
    .locator("..");
  await row.focus();
  await page.keyboard.press("Enter");
  const heading = page.getByRole("heading", {
    level: 2,
    name: new RegExp(`^#${login.number} ${LOGIN_TITLE}`),
  });
  await expect(heading).toBeVisible();
  await expect(heading).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(row).toBeFocused();

  for (const viewport of [
    { name: "390", size: VIEWPORTS.phone },
    { name: "1440", size: VIEWPORTS.desktop },
  ]) {
    await page.setViewportSize(viewport.size);
    for (const scheme of ["light", "dark"] as const) {
      await page.goto(`/detections/${LOGIN_DETECTION}`);
      const detection = page.getByRole("region", {
        name: "Brute force followed by a successful login",
      });
      await expect(
        detection.getByText("A successful login after repeated failures may indicate account takeover."),
      ).toBeVisible();
      await page.emulateMedia({ colorScheme: scheme });
      await settleTheme(page, scheme);
      await expectAccessible(page);
      await expectNoSideScroll(page);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `integration-detection-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
      await page.goto(
        `/cases?tab=all&scope=all&detection=${LOGIN_DETECTION}`,
      );
      await expect(table.getByText(LOGIN_TITLE)).toBeVisible();
      await expect(table.getByText("Restricted mixed case")).toHaveCount(0);
      await expect(table.getByRole("checkbox")).toHaveCount(0);
      await expectAccessible(page);
      await expectNoSideScroll(page);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `integration-scoped-queue-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
      await page.goto(
        `/cases/${login.number}?scope=all&view=timeline&layout=full`,
      );
      const caseRegion = page.getByRole("region", {
        name: `Case #${login.number}`,
      });
      await expect(
        caseRegion.getByRole("table", { name: "Evidence events" }).first(),
      ).toBeVisible();
      await expect(
        caseRegion.getByText("e2e-login-user").first(),
      ).toBeVisible();
      await expect(
        caseRegion.getByText("203.0.113.7").first(),
      ).toBeVisible();
      await expect(
        caseRegion.getByRole("button", { name: "Close case", exact: true }),
      ).toHaveCount(0);
      await expectAccessible(page);
      await expectNoSideScroll(page);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `integration-scoped-evidence-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
    }
  }
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");
});
