import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import type { Page } from "@playwright/test";
import { expectAccessible } from "./support/accessibility.ts";
import { API_PREFIX } from "./support/routes.ts";
import {
  controlScopeFixture,
  SCOPE_FIXTURE_PASSWORD,
  setupScopeFixture,
  type ScopeFixture,
} from "./support/seed.ts";
import {
  BROWSER_HEADERS,
  expect,
  expectNoSideScroll,
  injectFault,
  settleTheme,
  signIn,
  test,
  VIEWPORTS,
} from "./support/test.ts";

const VISUALS_DIR = resolve(process.cwd(), "../.make/wave-d-visuals");

let fixture: ScopeFixture;

async function resetActiveFixture(): Promise<void> {
  await controlScopeFixture("restore");
  await controlScopeFixture("activate");
}

async function signInFixture(
  page: Page,
  email: string,
): Promise<void> {
  const response = await page.request.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email, password: SCOPE_FIXTURE_PASSWORD },
  });
  expect(response.status(), `sign in as ${email}`).toBe(200);
}

async function switchFixtureUser(
  page: Page,
  email: string,
): Promise<void> {
  await page.context().clearCookies();
  await signInFixture(page, email);
}

function caseRegion(page: Page, caseNumber: number) {
  return page.getByRole("region", { name: `Case #${caseNumber}` });
}

test.beforeAll(async () => {
  fixture = await setupScopeFixture();
  await controlScopeFixture("activate");
});

test.afterAll(async () => {
  await controlScopeFixture("preview");
  await controlScopeFixture("restore");
});

test("mixed roles and tags scope the queue, direct ids and detail actions", async ({
  page,
}) => {
  await resetActiveFixture();
  await page.setViewportSize(VIEWPORTS.desktop);

  await signInFixture(page, "scope-identity@example.test");
  await page.goto("/cases?tab=open&scope=all");
  const identityTable = page.getByRole("table", {
    name: "Cases: Open, All",
  });
  await expect(identityTable.getByText("Identity only case")).toBeVisible();
  await expect(
    identityTable.getByText("Restricted mixed case"),
  ).toHaveCount(0);
  await expect(identityTable.getByText("HR only case")).toHaveCount(0);
  await expect(
    identityTable.getByText("Legacy unclassified case"),
  ).toHaveCount(0);
  await expect(page.getByRole("tab", { name: /^Open \d+$/ })).toBeVisible();

  await page.goto(`/cases/${fixture.cases.mixed.number}?scope=all`);
  await expect(
    page.getByText(`Case #${fixture.cases.mixed.number} was not found.`),
  ).toBeVisible();
  await expect(
    caseRegion(page, fixture.cases.mixed.number).getByText(
      "Restricted mixed case",
    ),
  ).toHaveCount(0);

  await switchFixtureUser(page, "scope-analyst@example.test");
  await page.goto("/cases?tab=open&scope=all");
  const analystTable = page.getByRole("table", {
    name: "Cases: Open, All",
  });
  await expect(analystTable.getByText("HR only case")).toBeVisible();
  await expect(
    analystTable.getByText("Restricted mixed case"),
  ).toHaveCount(0);
  await expect(analystTable.getByText("Identity only case")).toHaveCount(0);
  await expect(page.getByRole("tab", { name: /^Open \d+$/ })).toBeVisible();

  await switchFixtureUser(page, "scope-both@example.test");
  await page.goto("/cases?tab=open&scope=all");
  const bothTable = page.getByRole("table", {
    name: "Cases: Open, All",
  });
  for (const title of [
    "Identity only case",
    "HR only case",
    "Restricted mixed case",
  ]) {
    await expect(bothTable.getByText(title)).toBeVisible();
  }
  await expect(bothTable.getByText("Legacy unclassified case")).toHaveCount(0);
  await expect(page.getByRole("tab", { name: /^Open \d+$/ })).toBeVisible();

  // Keyboard open and Escape return to the selected row.
  const mixedRow = page
    .getByRole("cell", {
      name: `#${fixture.cases.mixed.number}`,
      exact: true,
    })
    .locator("..");
  await mixedRow.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(
    new RegExp(`/cases/${fixture.cases.mixed.number}(\\?|$)`),
  );
  const heading = page.getByRole("heading", {
    level: 2,
    name: new RegExp(`^#${fixture.cases.mixed.number} Restricted mixed case`),
  });
  await expect(heading).toBeVisible();
  await expect(heading).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page).not.toHaveURL(
    new RegExp(`/cases/${fixture.cases.mixed.number}(\\?|$)`),
  );
  await expect(mixedRow).toBeFocused();

  await page.goto(`/cases/${fixture.cases.mixed.number}?scope=all`);
  await expect(heading).toBeVisible();
  await page.getByRole("tab", { name: "Alerts 1" }).click();
  await expect(page.getByRole("table", { name: "Alerts" })).toBeVisible();
  await page.getByRole("tab", { name: "Activity" }).click();
  await expect(page.getByRole("list", { name: "Activity" })).toBeVisible();
  await expect(
    page.getByRole("list", { name: "Activity" }).getByText("Alert added"),
  ).toBeVisible();

  const detailResponse = await page.request.get(
    `${API_PREFIX}/cases/${fixture.cases.mixed.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(detailResponse.status()).toBe(200);
  const detail = (await detailResponse.json()) as { version: number };
  const assignResponse = await page.request.patch(
    `${API_PREFIX}/cases/${fixture.cases.mixed.id}`,
    {
      headers: BROWSER_HEADERS,
      data: { assigneeId: fixture.users.both, version: detail.version },
    },
  );
  expect(assignResponse.status()).toBe(403);
  const closeResponse = await page.request.post(
    `${API_PREFIX}/cases/${fixture.cases.mixed.id}/close`,
    {
      headers: BROWSER_HEADERS,
      data: {
        outcome: "ACCEPTED",
        closureReason: "OTHER",
        conclusion: "Not allowed.",
        version: detail.version,
      },
    },
  );
  expect(closeResponse.status()).toBe(403);

  await page.goto(`/cases/${fixture.cases.unclassified.number}?scope=all`);
  await expect(
    page.getByText(
      `Case #${fixture.cases.unclassified.number} was not found.`,
    ),
  ).toBeVisible();

  await page.context().clearCookies();
  await signIn(page, "admin");
  await page.goto("/cases?tab=open&scope=all");
  await expect(
    page.getByText("Identity only case"),
  ).toHaveCount(0);
  await expect(
    page.getByText("Restricted mixed case"),
  ).toHaveCount(0);
  await page.goto(`/cases/${fixture.cases.mixed.number}?scope=all`);
  await expect(
    page.getByText(`Case #${fixture.cases.mixed.number} was not found.`),
  ).toBeVisible();
});

test("revocation clears stale detail and ignores a late response", async ({
  page,
}) => {
  await resetActiveFixture();
  await page.setViewportSize(VIEWPORTS.desktop);
  await signInFixture(page, "scope-both@example.test");
  await page.goto(`/cases/${fixture.cases.mixed.number}?scope=all`);
  const region = caseRegion(page, fixture.cases.mixed.number);
  await expect(
    region.getByRole("heading", {
      level: 2,
      name: new RegExp(`^#${fixture.cases.mixed.number} Restricted mixed case`),
    }),
  ).toBeVisible();

  let markAlertsFetched: (() => void) | undefined;
  const alertsFetched = new Promise<void>((resolve) => {
    markAlertsFetched = resolve;
  });
  let releaseAlerts: (() => void) | undefined;
  const alertsGate = new Promise<void>((resolve) => {
    releaseAlerts = resolve;
  });
  await page.route(
    `**/api/v1/cases/${fixture.cases.mixed.id}/alerts*`,
    async (route) => {
      const response = await route.fetch();
      markAlertsFetched?.();
      await alertsGate;
      await route.fulfill({ response });
    },
  );

  let released = false;
  try {
    await page.getByRole("tab", { name: "Alerts 1" }).click();
    await alertsFetched;
    await controlScopeFixture("revoke");

    await page.getByRole("tab", { name: "Timeline" }).click();
    await expect(
      region.getByText("You no longer have access to this case."),
    ).toBeVisible();
    await expect(
      region.getByText("Restricted mixed case"),
    ).toHaveCount(0);
    await expect(
      region.getByRole("button", { name: "Assign to me", exact: true }),
    ).toHaveCount(0);
    await expect(
      region.getByRole("button", { name: "Close case", exact: true }),
    ).toHaveCount(0);

    releaseAlerts?.();
    released = true;
    await page.waitForTimeout(250);
    await expect(
      region.getByText("You no longer have access to this case."),
    ).toBeVisible();
    await expect(
      region.getByRole("table", { name: "Alerts" }),
    ).toHaveCount(0);
    await expect(
      region.getByText("Restricted mixed case"),
    ).toHaveCount(0);

    await page.keyboard.press("Control+k");
    await expect(page.getByPlaceholder("Type a command…")).toBeVisible();
    await expect(page.getByText("Assign to me")).toHaveCount(0);
    await expect(page.getByText("Close case…")).toHaveCount(0);
    await page.keyboard.press("Escape");

    await controlScopeFixture("restore");
    await page.reload();
    await expect(
      region.getByRole("heading", {
        level: 2,
        name: new RegExp(`^#${fixture.cases.mixed.number} Restricted mixed case`),
      }),
    ).toBeVisible();
  } finally {
    if (!released) {
      releaseAlerts?.();
    }
    await controlScopeFixture("restore");
  }
});

test("queue refresh removes a revoked case and shows no hidden count", async ({
  page,
}) => {
  await resetActiveFixture();
  await page.setViewportSize(VIEWPORTS.desktop);
  await signInFixture(page, "scope-both@example.test");
  await page.goto("/cases?tab=open&scope=all");
  const table = page.getByRole("table", { name: "Cases: Open, All" });
  await expect(table.getByText("Restricted mixed case")).toBeVisible();
  const openTab = page.getByRole("tab", { name: /^Open \d+$/ });
  await expect(openTab).toBeVisible();
  const labelBefore = (await openTab.textContent()) ?? "";

  try {
    await controlScopeFixture("revoke");
    await page.getByRole("button", { name: "Refresh now" }).click();
    await expect(table.getByText("Restricted mixed case")).toHaveCount(0);
    await expect(table.getByText("HR only case")).toBeVisible();
    await expect(openTab).not.toHaveText(labelBefore);
    const countsResponse = await page.request.get(
      `${API_PREFIX}/cases/counts?status=OPEN`,
      { headers: BROWSER_HEADERS },
    );
    expect(countsResponse.status()).toBe(200);
    const counts = (await countsResponse.json()) as {
      status: { OPEN: number };
    };
    await expect(
      page.getByRole("tab", { name: `Open ${counts.status.OPEN}` }),
    ).toBeVisible();
  } finally {
    await controlScopeFixture("restore");
  }
});

test("counts failure shows an alert and retry recovers", async ({ page }) => {
  await resetActiveFixture();
  await page.setViewportSize(VIEWPORTS.desktop);
  await injectFault(
    page,
    "GET",
    "/api/v1/cases/counts",
    {
      status: 500,
      body: {
        error: { code: "INTERNAL_ERROR", message: "boom", details: {} },
      },
    },
    { times: 3 },
  );
  await signInFixture(page, "scope-both@example.test");
  await page.goto("/cases?tab=open&scope=all");

  const alert = page
    .getByRole("alert")
    .filter({ hasText: "Case counts could not be loaded." });
  await expect(alert).toBeVisible({ timeout: 10_000 });
  await alert.getByRole("button", { name: "Retry counts" }).click();
  await expect(page.getByRole("tab", { name: /^Open \d+$/ })).toBeVisible();
});

test("scoped console is accessible, responsive and captured in both themes", async ({
  page,
}) => {
  await resetActiveFixture();
  mkdirSync(VISUALS_DIR, { recursive: true });
  await signInFixture(page, "scope-both@example.test");

  for (const viewport of [
    { name: "390", size: VIEWPORTS.phone },
    { name: "1440", size: VIEWPORTS.desktop },
  ]) {
    await page.setViewportSize(viewport.size);
    for (const scheme of ["light", "dark"] as const) {
      await page.goto("/cases?tab=open&scope=all");
      await expect(
        page.getByRole("table", { name: "Cases: Open, All" }),
      ).toBeVisible();
      await page.emulateMedia({ colorScheme: scheme });
      await settleTheme(page, scheme);
      await expectAccessible(page);
      await expectNoSideScroll(page);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `scoped-access-queue-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });

      await page.goto(
        `/cases/${fixture.cases.mixed.number}?scope=all&layout=full`,
      );
      await expect(
        caseRegion(page, fixture.cases.mixed.number).getByRole("heading", {
          level: 2,
          name: new RegExp(
            `^#${fixture.cases.mixed.number} Restricted mixed case`,
          ),
        }),
      ).toBeVisible();
      await expectAccessible(page);
      await expectNoSideScroll(page);
      await page.screenshot({
        path: resolve(
          VISUALS_DIR,
          `scoped-access-detail-${viewport.name}-${scheme}.png`,
        ),
        fullPage: true,
      });
    }
  }

  await page.setViewportSize(VIEWPORTS.desktop);
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");
  await page.goto("/cases?tab=open&scope=all");
  const row = page
    .getByRole("cell", {
      name: `#${fixture.cases.mixed.number}`,
      exact: true,
    })
    .locator("..");
  await row.focus();
  await page.keyboard.press("Enter");
  const heading = page.getByRole("heading", {
    level: 2,
    name: new RegExp(`^#${fixture.cases.mixed.number} Restricted mixed case`),
  });
  await expect(heading).toBeVisible();
  await expect(heading).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(row).toBeFocused();
});
