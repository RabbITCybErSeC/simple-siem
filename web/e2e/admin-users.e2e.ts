import type { APIRequestContext, Page } from "@playwright/test";
import type { User } from "../src/api/types.ts";
import { expectAccessible } from "./support/accessibility.ts";
import { ContractGuard } from "./support/api.ts";
import { API_PREFIX } from "./support/routes.ts";
import {
  BROWSER_HEADERS,
  chooseOption,
  expect,
  expectNoSideScroll,
  settleTheme,
  signIn,
  TEST_USERS,
  test,
  VIEWPORTS,
} from "./support/test.ts";

const TEST_PASSWORD = TEST_USERS.analyst.password;

async function expectAccessibleInBothThemes(page: Page): Promise<void> {
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");
  await expectAccessible(page);

  await page.emulateMedia({ colorScheme: "dark" });
  await settleTheme(page, "dark");
  await expectAccessible(page);
}

async function activateUser(
  request: APIRequestContext,
  userId: string,
  password: string,
): Promise<void> {
  const reset = await request.post(
    `${API_PREFIX}/users/${userId}/password-reset`,
    { headers: BROWSER_HEADERS },
  );
  expect(reset.status(), `create reset token for ${userId}`).toBe(201);
  const { resetToken } = (await reset.json()) as { resetToken: string };
  const used = await request.post(`${API_PREFIX}/auth/password-reset`, {
    headers: BROWSER_HEADERS,
    data: { token: resetToken, password },
  });
  expect(used.status(), `activate ${userId}`).toBe(204);
}

async function signInAs(
  target: Page | APIRequestContext,
  email: string,
  password: string,
): Promise<void> {
  const request = "request" in target ? target.request : target;
  const response = await request.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email, password },
  });
  expect(response.status(), `sign in as ${email}`).toBe(200);
}

test("admin provisions an analyst, revokes access across sessions, and last admin stays protected", async ({
  page,
  browser,
}) => {
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page, "admin");
  await page.goto("/admin/users");

  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
  const navigation = page.getByRole("navigation", { name: "Main" });
  await expect(navigation.getByRole("link", { name: "Users" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(
    navigation.getByRole("link", { name: "Detections" }),
  ).toBeVisible();
  const table = page.getByRole("table", { name: "Users" });
  await expect(table).toBeVisible();
  await expect(table.getByText("Ada Admin")).toBeVisible();

  await page.getByRole("button", { name: "Create user" }).click();
  const dialog = page.getByRole("dialog", { name: "Create user" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Email").fill("sam.rivera@example.test");
  await dialog.getByLabel("Display name").fill("Sam Rivera");
  await dialog.getByRole("checkbox", { name: "ANALYST" }).click();
  await dialog.getByRole("button", { name: "Create user" }).click();
  await expect(dialog).toBeHidden();

  const detail = page.getByRole("region", { name: "User details" });
  const detailHeading = detail.getByRole("heading", { name: "Sam Rivera" });
  await expect(detailHeading).toBeVisible();
  await expect(detailHeading).toBeFocused();
  await expect(detail.getByText("sam.rivera@example.test")).toBeVisible();
  await expect(detail.getByText("Invited", { exact: true })).toBeVisible();
  await expect(
    detail.getByText(
      "This account is invited. Assigned role permissions apply after the account is activated.",
    ),
  ).toBeVisible();
  await expect(detail.getByText("ANALYST")).toBeVisible();
  const effective = detail.getByRole("list", { name: "Effective permissions" });
  await expect(effective).toContainText("case:read");
  await expect(effective).toContainText("case:close");
  await expect(effective).not.toContainText("user:read");
  await expect(page.getByRole("status")).toHaveText("Created Sam Rivera.");
  const userId = new URL(page.url()).searchParams.get("user");
  expect(userId, "selected user id is in the URL").not.toBeNull();

  await activateUser(page.request, userId ?? "", TEST_PASSWORD);

  const analystContext = await browser.newContext();
  const analystPage = await analystContext.newPage();
  const analystGuard = new ContractGuard(analystPage);
  try {
    await signInAs(analystPage, "sam.rivera@example.test", TEST_PASSWORD);
    await analystPage.goto("/cases");
    await expect(
      analystPage.getByRole("heading", { name: "Cases" }),
    ).toBeVisible();
    await expect(
      analystPage
        .getByRole("navigation", { name: "Main" })
        .getByRole("link", { name: "Users" }),
    ).toHaveCount(0);

    const denied = await analystPage.request.get(`${API_PREFIX}/users`, {
      headers: BROWSER_HEADERS,
    });
    expect(denied.status(), "analyst cannot list users").toBe(403);
    await analystPage.goto("/admin/users");
    await expect(
      analystPage.getByText("You do not have permission to view users."),
    ).toBeVisible();
    await expect(analystPage.getByText("admin@example.test")).toHaveCount(0);

    await analystPage.goto("/cases");
    await expect(
      analystPage.getByRole("heading", { name: "Cases" }),
    ).toBeVisible();
    await analystPage.keyboard.press("Control+k");
    await analystPage.getByPlaceholder("Type a command…").fill("go to users");
    await expect(analystPage.getByText("Go to Users")).toHaveCount(0);
    await analystPage.keyboard.press("Escape");

    await page.bringToFront();
    await detail.getByRole("button", { name: "Remove ANALYST role" }).click();
    await expect(detail.getByText("No roles assigned.")).toBeVisible();
    await expect(detail.getByText("No permissions.")).toBeVisible();
    await expect(detail.getByRole("status")).toHaveText(
      "Removed ANALYST from Sam Rivera.",
    );

    await analystPage.goto("/cases");
    await expect(
      analystPage.getByText("You do not have permission to view this queue."),
    ).toBeVisible();

    await page.bringToFront();
    await chooseOption(
      page,
      detail.getByRole("combobox", { name: "Assign role" }),
      "READ_ONLY",
    );
    await detail.getByRole("button", { name: "Assign role" }).click();
    await expect(
      detail.getByRole("button", { name: "Remove READ_ONLY role" }),
    ).toBeVisible();
    const readOnlyEffective = detail.getByRole("list", {
      name: "Effective permissions",
    });
    await expect(readOnlyEffective).toContainText("alert:read");
    await expect(readOnlyEffective).toContainText("case:read");
    await expect(readOnlyEffective).not.toContainText("case:write");

    await detail.getByRole("button", { name: "Disable account" }).click();
    await expect(detail.getByText("Disabled", { exact: true })).toBeVisible();
    await expect(
      detail.getByText(
        "This account is disabled. Assigned role permissions do not apply until the account is enabled.",
      ),
    ).toBeVisible();
    await expect(
      detail.getByRole("button", { name: "Enable account" }),
    ).toBeVisible();

    await analystPage.goto("/cases");
    await expect(analystPage).toHaveURL(/\/login/);
    await expect(
      analystPage.getByRole("heading", { name: "Sign in to Simple SIEM" }),
    ).toBeVisible();

    await page.bringToFront();
    await detail.getByRole("button", { name: "Enable account" }).click();
    await expect(detail.getByText("Active", { exact: true })).toBeVisible();
    await expect(
      detail.getByText(
        "This account is disabled. Assigned role permissions do not apply until the account is enabled.",
      ),
    ).toHaveCount(0);
    await expect(
      detail.getByRole("button", { name: "Disable account" }),
    ).toBeVisible();

    await table.getByRole("link", { name: "Ada Admin" }).click();
    const ownDetail = page.getByRole("region", { name: "User details" });
    await expect(
      ownDetail.getByRole("heading", { name: "Ada Admin" }),
    ).toBeVisible();
    await expect(
      ownDetail.getByRole("button", { name: "Disable account" }),
    ).toBeDisabled();
    await expect(
      ownDetail.getByText("You cannot disable your own account."),
    ).toBeVisible();

    await ownDetail.getByRole("button", { name: "Remove ADMIN role" }).click();
    await expect(ownDetail.getByRole("alert")).toContainText(
      "The last active admin cannot be removed or disabled.",
    );
    await expect(
      ownDetail.getByText("ADMIN", { exact: true }),
    ).toBeVisible();
    await expect(
      ownDetail.getByRole("list", { name: "Effective permissions" }),
    ).toContainText("user:read");
    expect(analystGuard.violations, "analyst API contract").toEqual([]);
  } finally {
    await analystContext.close();
  }
});

test("users page works with keyboard on narrow screens and is accessible in both themes", async ({
  page,
}) => {
  await page.setViewportSize(VIEWPORTS.phone);
  await signIn(page, "admin");
  await page.goto("/cases");
  await expect(page.getByRole("heading", { name: "Cases" })).toBeVisible();
  await page.keyboard.press("Control+k");
  await page.getByPlaceholder("Type a command…").fill("go to users");
  await page.keyboard.press("Enter");

  const heading = page.getByRole("heading", { name: "Users", level: 1 });
  await expect(heading).toBeVisible();
  await expect(heading).toBeFocused();
  await expect(
    page.getByRole("navigation", { name: "Main" }),
  ).toHaveCSS("width", "56px");
  await expectNoSideScroll(page, "users list at 390px");
  await expectAccessibleInBothThemes(page);

  const table = page.getByRole("table", { name: "Users" });
  const alice = table.getByRole("link", { name: "Alice Analyst" });
  await alice.focus();
  await page.keyboard.press("Enter");

  const detail = page.getByRole("region", { name: "User details" });
  await expect(
    detail.getByRole("heading", { name: "Alice Analyst" }),
  ).toBeFocused();
  await expect(
    page.getByRole("region", { name: "User list" }),
  ).toBeHidden();
  await expect(
    detail.getByRole("button", { name: "Back to users" }),
  ).toBeVisible();
  await expectNoSideScroll(page, "user detail at 390px");
  await expectAccessibleInBothThemes(page);

  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/\/admin\/users$/);
  await expect(alice).toBeFocused();
  await expect(
    page.getByRole("region", { name: "User details" }),
  ).toHaveCount(0);

  const create = page.getByRole("button", { name: "Create user" });
  await create.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Create user" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByLabel("Email")).toBeFocused();
  await expectAccessibleInBothThemes(page);
  await dialog.getByRole("button", { name: "Create user" }).click();
  await expect(
    dialog.getByText("Enter a valid email address."),
  ).toBeVisible();
  await expect(dialog.getByText("Enter a display name.")).toBeVisible();
  await expectAccessibleInBothThemes(page);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(create).toBeFocused();

  await page.setViewportSize(VIEWPORTS.desktop);
  await alice.click();
  await expect(
    detail.getByRole("heading", { name: "Alice Analyst" }),
  ).toBeVisible();
  await expect(page.getByRole("region", { name: "User list" })).toBeVisible();
  await expect(
    detail.getByRole("button", { name: "Back to users" }),
  ).toBeHidden();
  await expectNoSideScroll(page, "users split at 1440px");
  await expectAccessibleInBothThemes(page);
});

test("an administrator whose role is removed loses the open users screen on refresh", async ({
  page,
  browser,
}) => {
  await signIn(page, "admin");
  const created = await page.request.post(`${API_PREFIX}/users`, {
    headers: BROWSER_HEADERS,
    data: {
      email: "second.admin@example.test",
      displayName: "Second Admin",
      roles: ["ADMIN"],
    },
  });
  expect(created.status(), "create second admin").toBe(201);
  const secondAdmin = (await created.json()) as User;
  await activateUser(page.request, secondAdmin.id, TEST_PASSWORD);

  await page.goto("/admin/users");
  const table = page.getByRole("table", { name: "Users" });
  await expect(
    table.getByRole("link", { name: "Second Admin" }),
  ).toBeVisible();

  const secondContext = await browser.newContext();
  const secondPage = await secondContext.newPage();
  const secondGuard = new ContractGuard(secondPage);
  try {
    await signInAs(secondPage, "second.admin@example.test", TEST_PASSWORD);
    await secondPage.goto("/admin/users");
    await expect(
      secondPage.getByRole("table", { name: "Users" }),
    ).toBeVisible();
    await expect(
      secondPage
        .getByRole("navigation", { name: "Main" })
        .getByRole("link", { name: "Users" }),
    ).toBeVisible();

    await table.getByRole("link", { name: "Second Admin" }).click();
    const detail = page.getByRole("region", { name: "User details" });
    await expect(
      detail.getByRole("heading", { name: "Second Admin" }),
    ).toBeVisible();
    await detail.getByRole("button", { name: "Remove ADMIN role" }).click();
    await expect(detail.getByText("No roles assigned.")).toBeVisible();

    await secondPage.getByRole("button", { name: "Refresh users" }).click();
    await expect(
      secondPage.getByText("You do not have permission to view users."),
    ).toBeVisible();
    await expect(
      secondPage.getByRole("table", { name: "Users" }),
    ).toHaveCount(0);
    await expect(
      secondPage
        .getByRole("navigation", { name: "Main" })
        .getByRole("link", { name: "Users" }),
    ).toHaveCount(0);
    expect(secondGuard.violations, "second admin API contract").toEqual([]);
  } finally {
    await secondContext.close();
  }
});
