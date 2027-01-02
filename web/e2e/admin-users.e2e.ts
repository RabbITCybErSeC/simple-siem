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
  injectFault,
  settleTheme,
  signIn,
  TEST_USERS,
  test,
  VIEWPORTS,
} from "./support/test.ts";

const TEST_PASSWORD = TEST_USERS.analyst.password;
const PAGINATION_TARGET_NAME = "Pagination User 51";
const PAGINATION_TARGET_EMAIL = "pagination.user51@example.test";

interface PaginatedUsers {
  data: User[];
  pagination: {
    page: number;
    pageSize: number;
    totalItems: number;
    totalPages: number;
  };
}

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

async function ensureUserPosition51(
  request: APIRequestContext,
): Promise<User> {
  const secondPageResponse = await request.get(
    `${API_PREFIX}/users?page=2&pageSize=50`,
    { headers: BROWSER_HEADERS },
  );
  expect(secondPageResponse.status(), "read second user page").toBe(200);
  const secondPage = (await secondPageResponse.json()) as PaginatedUsers;
  const existing = secondPage.data.find(
    (item) => item.email === PAGINATION_TARGET_EMAIL,
  );
  if (existing !== undefined) {
    return existing;
  }

  const firstPageResponse = await request.get(
    `${API_PREFIX}/users?page=1&pageSize=1`,
    { headers: BROWSER_HEADERS },
  );
  expect(firstPageResponse.status(), "read user total").toBe(200);
  const total = ((await firstPageResponse.json()) as PaginatedUsers).pagination
    .totalItems;
  expect(total, "room before user 51").toBeLessThanOrEqual(50);
  const fillersNeeded = 50 - total;
  for (let start = 0; start < fillersNeeded; start += 10) {
    const count = Math.min(10, fillersNeeded - start);
    const created = await Promise.all(
      Array.from({ length: count }, (_, offset) => {
        const position = total + start + offset + 1;
        return request.post(`${API_PREFIX}/users`, {
          headers: BROWSER_HEADERS,
          data: {
            email: `pagination.user${position}@example.test`,
            displayName: `Pagination User ${position}`,
            roles: ["READ_ONLY"],
          },
        });
      }),
    );
    for (const response of created) {
      expect(response.status(), "create pagination filler").toBe(201);
    }
  }

  const targetResponse = await request.post(`${API_PREFIX}/users`, {
    headers: BROWSER_HEADERS,
    data: {
      email: PAGINATION_TARGET_EMAIL,
      displayName: PAGINATION_TARGET_NAME,
      roles: ["READ_ONLY"],
    },
  });
  expect(targetResponse.status(), "create user 51").toBe(201);
  return (await targetResponse.json()) as User;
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

test("pages beyond 50 users with keyboard selection, recovery, and narrow layouts", async ({
  page,
  request,
}) => {
  const listRequests: URL[] = [];
  page.on("request", (outgoing) => {
    if (
      outgoing.method() === "GET" &&
      new URL(outgoing.url()).pathname === `${API_PREFIX}/users`
    ) {
      listRequests.push(new URL(outgoing.url()));
    }
  });

  await signIn(request, "admin");
  const target = await ensureUserPosition51(request);
  await signIn(page, "admin");
  await page.setViewportSize(VIEWPORTS.desktop);
  await page.goto("/admin/users");

  const table = page.getByRole("table", { name: "Users" });
  await expect(table.getByRole("link", { name: "Ada Admin" })).toBeVisible();
  await expect(
    table.getByRole("link", { name: PAGINATION_TARGET_NAME }),
  ).toHaveCount(0);
  expect(listRequests[0]?.searchParams.get("page")).toBe("1");
  expect(listRequests[0]?.searchParams.get("pageSize")).toBe("50");
  await expect(page.getByText("51 users")).toBeVisible();
  await expect(page.getByText("Page 1 of 2")).toBeVisible();
  await expect(page.getByRole("button", { name: "Previous page" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Next page" })).toBeEnabled();
  await expectNoSideScroll(page, "first user page at 1440px");
  await expectAccessibleInBothThemes(page);

  await injectFault(
    page,
    "GET",
    `${API_PREFIX}/users`,
    {
      status: 500,
      body: { error: { code: "INTERNAL_ERROR", message: "boom", details: {} } },
    },
    { times: 3 },
  );
  await page.getByRole("button", { name: "Next page" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/admin\/users\?page=2$/);
  await expect(page.getByText("Could not load users.")).toBeVisible({
    timeout: 15_000,
  });
  await expect(table.getByRole("link", { name: "Ada Admin" })).toHaveCount(0);
  const retry = page.getByRole("button", { name: "Retry" });
  await retry.focus();
  await page.keyboard.press("Enter");

  const targetLink = table.getByRole("link", { name: PAGINATION_TARGET_NAME });
  await expect(targetLink).toBeVisible();
  expect(
    listRequests.some(
      (url) =>
        url.searchParams.get("page") === "2" &&
        url.searchParams.get("pageSize") === "50",
    ),
  ).toBe(true);
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  await expect(page.getByRole("button", { name: "Previous page" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Next page" })).toBeDisabled();
  await expectNoSideScroll(page, "second user page at 1440px");
  await expectAccessibleInBothThemes(page);

  await targetLink.focus();
  await page.keyboard.press("Enter");
  const detail = page.getByRole("region", { name: "User details" });
  const detailHeading = detail.getByRole("heading", {
    name: PAGINATION_TARGET_NAME,
  });
  await expect(detailHeading).toBeFocused();
  await expect(page).toHaveURL(
    new RegExp(`/admin/users\\?page=2&user=${target.id}$`),
  );
  await expectNoSideScroll(page, "selected paged user at 1440px");
  await expectAccessibleInBothThemes(page);

  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/\/admin\/users\?page=2$/);
  await expect(page.getByRole("region", { name: "User details" })).toHaveCount(
    0,
  );
  await expect(targetLink).toBeFocused();

  await page.setViewportSize(VIEWPORTS.phone);
  await expect(targetLink).toBeVisible();
  await expectNoSideScroll(page, "second user page at 390px");
  await expectAccessibleInBothThemes(page);
  await targetLink.focus();
  await page.keyboard.press("Enter");
  await expect(detailHeading).toBeFocused();
  await expect(page.getByRole("region", { name: "User list" })).toBeHidden();
  const back = detail.getByRole("button", { name: "Back to users" });
  await expect(back).toBeVisible();
  await expectNoSideScroll(page, "paged user detail at 390px");
  await expectAccessibleInBothThemes(page);
  await back.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/admin\/users\?page=2$/);
  await expect(targetLink).toBeFocused();

  await page.setViewportSize(VIEWPORTS.desktop);
  await page.getByRole("button", { name: "Previous page" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/admin\/users$/);
  await expect(table.getByRole("link", { name: "Ada Admin" })).toBeVisible();

  await page.goto("/admin/users?page=3");
  await expect(page.getByText("No users on this page.")).toBeVisible();
  await expect(page.getByText("Available pages: 1 to 2.")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Go to first page" }),
  ).toBeVisible();
  await expectNoSideScroll(page, "out-of-range user page at 1440px");
  await expectAccessibleInBothThemes(page);
  await page.getByRole("button", { name: "Previous page" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/admin\/users\?page=2$/);
  await expect(table.getByRole("link", { name: PAGINATION_TARGET_NAME })).toBeVisible();
});

test("a revoked administrator loses cached paged users on refresh", async ({
  page,
  browser,
  request,
}) => {
  await signIn(request, "admin");
  await ensureUserPosition51(request);
  const created = await request.post(`${API_PREFIX}/users`, {
    headers: BROWSER_HEADERS,
    data: {
      email: "paged.admin@example.test",
      displayName: "Paged Admin",
      roles: ["ADMIN"],
    },
  });
  expect(created.status(), "create paged admin").toBe(201);
  const pagedAdmin = (await created.json()) as User;
  await activateUser(request, pagedAdmin.id, TEST_PASSWORD);

  await signIn(page, "admin");
  await page.goto("/admin/users");
  await expect(
    page.getByRole("table", { name: "Users" }).getByRole("link", { name: "Ada Admin" }),
  ).toBeVisible();

  const secondContext = await browser.newContext();
  const secondPage = await secondContext.newPage();
  const secondGuard = new ContractGuard(secondPage);
  try {
    await signInAs(secondPage, "paged.admin@example.test", TEST_PASSWORD);
    await secondPage.goto("/admin/users");
    await expect(
      secondPage.getByRole("link", { name: "Ada Admin" }),
    ).toBeVisible();
    await secondPage.getByRole("button", { name: "Next page" }).click();
    await expect(secondPage).toHaveURL(/\/admin\/users\?page=2$/);
    const table = secondPage.getByRole("table", { name: "Users" });
    await expect(
      table.getByRole("link", { name: PAGINATION_TARGET_NAME }),
    ).toBeVisible();
    await expect(
      table.getByRole("link", { name: "Paged Admin" }),
    ).toBeVisible();

    const removed = await request.delete(
      `${API_PREFIX}/users/${pagedAdmin.id}/roles/ADMIN`,
      { headers: BROWSER_HEADERS },
    );
    expect(removed.status(), "remove paged admin role").toBe(200);
    await secondPage.getByRole("button", { name: "Refresh users" }).click();
    await expect(
      secondPage.getByText("You do not have permission to view users."),
    ).toBeVisible();
    await expect(
      secondPage.getByRole("table", { name: "Users" }),
    ).toHaveCount(0);
    await expect(
      secondPage.getByRole("link", { name: PAGINATION_TARGET_NAME }),
    ).toHaveCount(0);
    await expect(
      secondPage
        .getByRole("navigation", { name: "Main" })
        .getByRole("link", { name: "Users" }),
    ).toHaveCount(0);
    expect(secondGuard.violations, "paged admin API contract").toEqual([]);
  } finally {
    await secondContext.close();
  }
});
