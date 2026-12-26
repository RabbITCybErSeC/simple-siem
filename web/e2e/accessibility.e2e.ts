import type { Page } from "@playwright/test";
import { toSecondIso } from "../src/features/cases/timeRange.ts";
import { expectAccessible } from "./support/accessibility.ts";
import {
  seedCases,
  seedStartedAt,
  SEED_PURPOSE_COUNTS,
} from "./support/seed.ts";
import {
  expect,
  firstRowNumber,
  injectFault,
  openCaseRows,
  openCases,
  settleTheme,
  signIn,
  test,
} from "./support/test.ts";

async function expectAccessibleInBothThemes(page: Page): Promise<void> {
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");
  await expectAccessible(page);

  await page.emulateMedia({ colorScheme: "dark" });
  await settleTheme(page, "dark");
  await expectAccessible(page);
}

test("the login screen is accessible empty and with an error", async ({
  page,
}) => {
  await page.goto("/login");
  await expect(
    page.getByRole("heading", { name: "Sign in to Simple SIEM" }),
  ).toBeVisible();
  await expectAccessibleInBothThemes(page);

  await page.emulateMedia({ colorScheme: "light" });
  await page.getByLabel("Email").fill("analyst@example.test");
  await page.getByLabel("Password").fill("not the password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();

  await expectAccessibleInBothThemes(page);
});

test("the shell, palette, and shortcuts dialog are accessible", async ({
  page,
}) => {
  await openCases(page);
  await expectAccessibleInBothThemes(page);

  await page.keyboard.press("Control+k");
  await expect(page.getByPlaceholder("Type a command…")).toBeVisible();
  await expectAccessibleInBothThemes(page);

  await page.keyboard.press("Escape");
  await expect(page.getByPlaceholder("Type a command…")).toBeHidden();

  await page.keyboard.press("?");
  await expect(
    page.getByRole("dialog", { name: "Keyboard shortcuts" }),
  ).toBeVisible();
  await expectAccessibleInBothThemes(page);
});

test("the cases page is accessible empty and with the picker open", async ({
  page,
}) => {
  await signIn(page);

  const startedAt = seedStartedAt();
  const from = toSecondIso(
    new Date(startedAt.getTime() - 60 * 24 * 60 * 60 * 1000),
  );
  const to = toSecondIso(
    new Date(startedAt.getTime() - 59 * 24 * 60 * 60 * 1000),
  );
  await page.goto(
    `/cases?tab=closed&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
  );
  await expect(
    page.getByText("No closed cases assigned to you in this range."),
  ).toBeVisible();
  await expectAccessibleInBothThemes(page);

  await page.goto("/cases?tab=closed&scope=all");
  await expect(
    page.getByRole("table", { name: "Cases: Closed, All" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Quick time ranges" }).click();
  await expect(
    page.getByRole("group", { name: "Quick select" }),
  ).toBeVisible();
  await expectAccessibleInBothThemes(page);

  await page.keyboard.press("Escape");
  await expect(
    page.getByRole("group", { name: "Quick select" }),
  ).toBeHidden();
  await page.getByRole("button", { name: "Last 24 hours" }).click();
  await expect(page.getByRole("group", { name: "Endpoints" })).toBeVisible();
  await expectAccessibleInBothThemes(page);
});

test("the cases error state is accessible", async ({ page }) => {
  // The queue retries one 5xx; two 5xx answers reach the error state.
  await injectFault(
    page,
    "GET",
    "/api/v1/cases",
    {
      status: 500,
      body: { error: { code: "INTERNAL_ERROR", message: "boom", details: {} } },
    },
    { times: 2 },
  );

  await signIn(page);
  await page.goto("/cases");

  await expect(page.getByRole("alert")).toBeVisible({ timeout: 10_000 });
  await expectAccessibleInBothThemes(page);
});

test("the case detail is accessible in every section and both themes", async ({
  page,
}) => {
  const table = await openCases(page);
  const number = await firstRowNumber(table);

  await page.goto(`/cases/${number}`);
  await expect(
    page.getByRole("region", { name: `Case #${number}` }),
  ).toBeVisible();
  await expectAccessibleInBothThemes(page);

  await page.getByRole("tab", { name: /^Alerts/ }).click();
  await expect(page.getByRole("table", { name: "Alerts" })).toBeVisible();
  await expectAccessibleInBothThemes(page);

  await page.getByRole("tab", { name: "Timeline" }).click();
  await expect(
    page.getByRole("table", { name: "Evidence events" }).first(),
  ).toBeVisible();
  await expectAccessibleInBothThemes(page);

  await page.getByRole("tab", { name: "Activity" }).click();
  await expect(page.getByRole("list", { name: "Activity" })).toBeVisible();
  await expectAccessibleInBothThemes(page);
});

test("the close and bulk close dialogs are accessible in both themes", async ({
  page,
}) => {
  const dialogs = seedCases("dialogs");
  expect(
    dialogs,
    "the dialogs purpose has all its cases",
  ).toHaveLength(SEED_PURPOSE_COUNTS.dialogs);
  const [closeCase, bulkCase] = dialogs;

  await signIn(page);
  await page.goto(`/cases/${closeCase.number}`);
  await expect(
    page.getByRole("region", { name: `Case #${closeCase.number}` }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Close case", exact: true }).click();
  const closeDialog = page.getByRole("dialog", {
    name: `Close case #${closeCase.number}`,
    exact: true,
  });
  await expect(closeDialog).toBeVisible();
  // simple-siem-b9a: the per-alert dispositions list needs several alerts, and
  // one alert opens one case today, so this dialog is exercised with one alert.
  await expectAccessibleInBothThemes(page);
  await page.keyboard.press("Escape");
  await expect(closeDialog).toBeHidden();

  const rows = await openCaseRows(page, [closeCase, bulkCase]);
  for (const [index, dialogCase] of [closeCase, bulkCase].entries()) {
    await rows[index]
      .getByRole("checkbox", { name: `Select case #${dialogCase.number}` })
      .click();
  }

  await page.getByRole("button", { name: "Close selected", exact: true }).click();
  const bulkDialog = page.getByRole("dialog", {
    name: "Close selected cases",
  });
  await expect(bulkDialog).toBeVisible();
  await expectAccessibleInBothThemes(page);
  await page.keyboard.press("Escape");
  await expect(bulkDialog).toBeHidden();
});
