import type { APIRequestContext, Locator, Page } from "@playwright/test";
import { expectAccessible } from "./support/accessibility.ts";
import { API_PREFIX } from "./support/routes.ts";
import {
  APP_ORIGIN,
  BROWSER_HEADERS,
  expect,
  expectNoSideScroll,
  settleTheme,
  signIn,
  TEST_USERS,
  test,
  VIEWPORTS,
} from "./support/test.ts";

const PASSWORD = TEST_USERS.analyst.password;
const LONG_HISTORY_AGENT =
  "Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36 Edg/141.0.0.0 " +
  "CustomBuild/" +
  "A".repeat(120);
const LONG_IPV6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
const TINY_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAQAAAAECAYAAACp8Z5+AAAAF0lEQVR4nGNgCFjw/z8Qw2kUDggTVAEAHOsm6aTB0egAAAAASUVORK5CYII=";

async function signInAs(
  page: Page,
  email: string,
  userAgent?: string,
): Promise<void> {
  const headers =
    userAgent === undefined
      ? BROWSER_HEADERS
      : { ...BROWSER_HEADERS, "User-Agent": userAgent };
  const response = await page.request.post(`${API_PREFIX}/auth/login`, {
    headers,
    data: { email, password: PASSWORD },
  });
  expect(response.status(), `sign in as ${email}`).toBe(200);
}

async function createUser(
  request: APIRequestContext,
  email: string,
  displayName: string,
): Promise<void> {
  const created = await request.post(`${API_PREFIX}/users`, {
    headers: BROWSER_HEADERS,
    data: { email, displayName, roles: ["ANALYST"] },
  });
  expect(created.status(), `create ${email}`).toBe(201);
  const user = (await created.json()) as { id: string };
  const reset = await request.post(
    `${API_PREFIX}/users/${user.id}/password-reset`,
    { headers: BROWSER_HEADERS },
  );
  expect(reset.status(), `reset token for ${email}`).toBe(201);
  const { resetToken } = (await reset.json()) as { resetToken: string };
  const used = await request.post(`${API_PREFIX}/auth/password-reset`, {
    headers: BROWSER_HEADERS,
    data: { token: resetToken, password: PASSWORD },
  });
  expect(used.status(), `activate ${email}`).toBe(204);
}

test("updates the profile, validates photos and persists upload and removal", async ({
  page,
  request,
  browser,
}) => {
  const email = "settings-profile@example.test";
  const otherEmail = "settings-profile-other@example.test";
  await signIn(request, "admin");
  await createUser(request, email, "Pat Profile");
  await createUser(request, otherEmail, "Other Person");
  await signInAs(page, email);

  await page.goto("/settings/profile");
  await expect(
    page.getByRole("heading", { name: "My profile" }),
  ).toBeVisible();
  const navigation = page.getByRole("navigation", { name: "Main" });
  await expect(
    navigation.getByRole("link", { name: "Detections" }),
  ).toBeVisible();
  const name = page.getByLabel("Display name");
  await expect(name).toHaveValue("Pat Profile");
  await expect(page.getByLabel("Email")).toHaveValue(email);
  await expect(page.getByLabel("Email")).toHaveAttribute("readonly");
  await expect(
    page.getByRole("img", { name: "Profile photo placeholder: PP", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove photo" })).toBeDisabled();

  await name.fill("Pat Updated");
  await page.getByRole("button", { name: "Save profile" }).click();
  await expect(page.getByText("Profile saved.")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Account: Pat Updated" }),
  ).toBeVisible();
  await expect(
    navigation.getByRole("link", { name: "Detections" }),
  ).toBeVisible();
  const updatedMe = await page.request.get(`${API_PREFIX}/me`, {
    headers: BROWSER_HEADERS,
  });
  expect(updatedMe.status(), "GET /me after profile update").toBe(200);
  const updatedMeBody = (await updatedMe.json()) as {
    permissions?: string[];
    avatarUpdatedAt?: string | null;
  };
  expect(updatedMeBody.permissions).toContain("detection:read");
  expect(updatedMeBody.avatarUpdatedAt).toBeNull();

  const fileInput = page.locator('input[type="file"]');
  await fileInput.setInputFiles({
    name: "note.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("not an image"),
  });
  await expect(
    page.getByText("Photo must be a PNG, JPEG, or GIF image."),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove photo" })).toBeDisabled();

  await fileInput.setInputFiles({
    name: "large.png",
    mimeType: "image/png",
    buffer: Buffer.alloc(1024 * 1024 + 1),
  });
  await expect(page.getByText("Photo must be 1 MB or smaller.")).toBeVisible();

  await fileInput.setInputFiles({
    name: "photo.png",
    mimeType: "image/png",
    buffer: Buffer.from(TINY_PNG_BASE64, "base64"),
  });
  await expect(page.getByText("Photo updated.")).toBeVisible();
  await expect(
    navigation.getByRole("link", { name: "Detections" }),
  ).toBeVisible();
  const image = page.getByRole("img", { name: "Profile photo", exact: true });
  await expect(image).toBeVisible();
  await expect(image).toHaveJSProperty("naturalWidth", 4);
  await expect(
    page.getByRole("img", { name: "Profile photo placeholder: PU", exact: true }),
  ).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Remove photo" })).toBeEnabled();

  // Another account cannot read this user's photo.
  const otherContext = await browser.newContext({ baseURL: APP_ORIGIN });
  const otherPage = await otherContext.newPage();
  await signInAs(otherPage, otherEmail);
  const foreignAvatar = await otherPage.request.get(
    `${API_PREFIX}/me/avatar`,
    { headers: BROWSER_HEADERS },
  );
  expect(foreignAvatar.status(), "other user's avatar read").toBe(404);
  const otherMe = await otherPage.request.get(`${API_PREFIX}/me`, {
    headers: BROWSER_HEADERS,
  });
  expect(((await otherMe.json()) as { avatarUpdatedAt: unknown }).avatarUpdatedAt).toBeNull();
  await otherContext.close();

  await page.reload();
  await expect(
    page.getByRole("img", { name: "Profile photo", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("img", { name: "Profile photo", exact: true })).toHaveJSProperty(
    "naturalWidth",
    4,
  );

  await page.getByRole("button", { name: "Remove photo" }).click();
  await expect(page.getByText("Photo removed.")).toBeVisible();
  await expect(
    navigation.getByRole("link", { name: "Detections" }),
  ).toBeVisible();
  await expect(
    page.getByRole("img", { name: "Profile photo", exact: true }),
  ).toHaveCount(0);
  const fallback = page.getByRole("img", {
    name: "Profile photo placeholder: PU",
  });
  await expect(fallback).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove photo" })).toBeDisabled();

  await page.reload();
  await expect(
    page.getByRole("img", { name: "Profile photo placeholder: PU", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("img", { name: "Profile photo", exact: true }),
  ).toHaveCount(0);
});

test("revokes another session and changes the password", async ({
  page,
  request,
  playwright,
}) => {
  const email = "settings-security@example.test";
  await signIn(request, "admin");
  await createUser(request, email, "Sam Security");
  await signInAs(page, email);

  const secondSession = await playwright.request.newContext({
    baseURL: APP_ORIGIN,
  });
  const secondLogin = await secondSession.post(`${API_PREFIX}/auth/login`, {
    headers: { ...BROWSER_HEADERS, "User-Agent": "Second Device/2.0" },
    data: { email, password: PASSWORD },
  });
  expect(secondLogin.status(), "second session login").toBe(200);

  await page.goto("/settings/security");
  await expect(
    page.getByRole("heading", { name: "Account security" }),
  ).toBeVisible();
  const sessions = page.getByRole("list", { name: "Active sessions" });
  await expect(sessions.getByRole("listitem")).toHaveCount(2);
  const otherItem = sessions
    .getByRole("listitem")
    .filter({ hasText: "Second Device/2.0" });
  await expect(otherItem).toBeVisible();
  await expect(otherItem.getByText(/127\.0\.0\.1|::1/)).toBeVisible();
  const currentItem = sessions
    .getByRole("listitem")
    .filter({ hasText: "Current" });
  await expect(currentItem).toBeVisible();
  await expect(
    currentItem.getByRole("button", { name: "Revoke session" }),
  ).toHaveCount(0);

  await otherItem.getByRole("button", { name: "Revoke session" }).click();
  await expect(page.getByText("Session revoked.")).toBeVisible();
  await expect(sessions.getByRole("listitem")).toHaveCount(1);
  const revokedMe = await secondSession.get(`${API_PREFIX}/me`, {
    headers: BROWSER_HEADERS,
  });
  expect(revokedMe.status(), "revoked session /me").toBe(401);
  await secondSession.dispose();

  const newPassword = "a whole new e2e password";
  await page.getByLabel("Current password").fill(PASSWORD);
  await page.getByLabel("New password", { exact: true }).fill(newPassword);
  await page.getByLabel("Confirm new password", { exact: true }).fill(newPassword);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(
    page.getByText("Password changed. Other sessions were signed out."),
  ).toBeVisible();
  await expect(page.getByLabel("Current password")).toHaveValue("");

  const verifier = await playwright.request.newContext({
    baseURL: APP_ORIGIN,
  });
  const oldLogin = await verifier.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email, password: PASSWORD },
  });
  expect(oldLogin.status(), "login with the old password").toBe(401);
  const newLogin = await verifier.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email, password: newPassword },
  });
  expect(newLogin.status(), "login with the new password").toBe(200);
  await verifier.dispose();
});

test("shows attributed login history and isolates another account", async ({
  page,
  request,
  browser,
  playwright,
}) => {
  const email = "settings-history@example.test";
  const otherEmail = "settings-history-other@example.test";
  await signIn(request, "admin");
  await createUser(request, email, "Hana History");
  await createUser(request, otherEmail, "Other History");
  await signInAs(page, email);

  const failedSession = await playwright.request.newContext({
    baseURL: APP_ORIGIN,
  });
  const failedLogin = await failedSession.post(`${API_PREFIX}/auth/login`, {
    headers: { ...BROWSER_HEADERS, "User-Agent": "Failed Device/2.0" },
    data: { email, password: "wrong password e2e" },
  });
  expect(failedLogin.status(), "failed login").toBe(401);
  await failedSession.dispose();

  await page.goto("/settings/history");
  await expect(
    page.getByRole("heading", { name: "My login history" }),
  ).toBeVisible();
  const table = page.getByRole("table", { name: "Login history" });
  await expect(table).toBeVisible();
  const failedRow = table
    .locator("tbody tr")
    .filter({ hasText: "Failed Device/2.0" });
  await expect(failedRow).toBeVisible();
  await expect(failedRow).toContainText("Failed");
  await expect(failedRow.getByText(/127\.0\.0\.1|::1/)).toBeVisible();
  const successRow = table.locator("tbody tr").filter({ hasText: "Success" });
  await expect(successRow.first()).toBeVisible();
  await expect(table.getByText("Unavailable")).toHaveCount(0);

  const otherContext = await browser.newContext({ baseURL: APP_ORIGIN });
  const otherPage = await otherContext.newPage();
  await signInAs(otherPage, otherEmail);
  await otherPage.goto("/settings/history");
  const otherTable = otherPage.getByRole("table", { name: "Login history" });
  await expect(otherTable).toBeVisible();
  await expect(otherTable.locator("tbody tr")).toHaveCount(1);
  await expect(otherTable.getByText("Failed Device/2.0")).toHaveCount(0);
  const otherResponse = await otherPage.request.get(
    `${API_PREFIX}/me/login-history`,
    { headers: BROWSER_HEADERS },
  );
  expect(otherResponse.status(), "other user's history").toBe(200);
  const payload = (await otherResponse.json()) as {
    data: { userAgent: string | null }[];
  };
  expect(payload.data).toHaveLength(1);
  expect(payload.data[0]?.userAgent).not.toBe("Failed Device/2.0");
  await otherContext.close();
});

test("login history reflows long entries at phone width without sideways scrolling", async ({
  page,
  request,
}) => {
  const email = "settings-reflow@example.test";
  await signIn(request, "admin");
  await createUser(request, email, "Rhea Reflow");
  for (let index = 0; index < 20; index += 1) {
    const older = await page.request.post(`${API_PREFIX}/auth/login`, {
      headers: { ...BROWSER_HEADERS, "User-Agent": `Reflow Device/${index}` },
      data: { email, password: PASSWORD },
    });
    expect(older.status(), `older login ${index}`).toBe(200);
  }
  await signInAs(page, email, LONG_HISTORY_AGENT);

  await page.setViewportSize(VIEWPORTS.desktop);
  await page.goto("/settings/history");
  await expect(
    page.getByRole("heading", { name: "My login history" }),
  ).toBeVisible();
  const desktopTable = page.getByRole("table", { name: "Login history" });
  await expect(desktopTable).toBeVisible();
  await expect(
    desktopTable.getByRole("columnheader", { name: "User agent" }),
  ).toBeVisible();
  const desktopRow = desktopTable
    .locator("tbody tr")
    .filter({ hasText: LONG_HISTORY_AGENT });
  await expect(desktopRow).toBeVisible();
  await expect(
    desktopRow.getByText("User agent", { exact: true }),
  ).toBeHidden();
  await expectNoSideScroll(
    page,
    "desktop login history has no page side scroll",
  );

  await page.setViewportSize(VIEWPORTS.phone);
  await page.goto("/settings/history");
  const table = page.getByRole("table", { name: "Login history" });
  await expect(table).toBeVisible();
  const region = page.getByRole("region", { name: "Login history" });
  const row = table.locator("tbody tr").filter({ hasText: LONG_HISTORY_AGENT });
  await expect(row).toBeVisible();
  await expect(row.getByText("IP address", { exact: true })).toBeVisible();
  await expect(row.getByText("User agent", { exact: true })).toBeVisible();
  await expect(table.locator("thead")).toBeHidden();

  const checkRegion = async (message: string): Promise<void> => {
    const { scrollWidth, clientWidth } = await region.evaluate((element) => ({
      scrollWidth: element.scrollWidth,
      clientWidth: element.clientWidth,
    }));
    expect(scrollWidth, message).toBeLessThanOrEqual(clientWidth);
  };
  const checkInsideViewport = async (
    locator: Locator,
    label: string,
  ): Promise<void> => {
    const box = await locator.boundingBox();
    expect(box, `${label} has a layout box`).not.toBeNull();
    if (box === null) {
      return;
    }
    expect(box.x, `${label} starts inside the viewport`).toBeGreaterThanOrEqual(0);
    expect(
      box.x + box.width,
      `${label} ends inside the viewport`,
    ).toBeLessThanOrEqual(VIEWPORTS.phone.width);
  };

  await checkRegion("phone login history does not scroll sideways");
  await expectNoSideScroll(page, "phone login history has no page side scroll");
  const agent = row.getByText(LONG_HISTORY_AGENT, { exact: true });
  await checkInsideViewport(agent, "the complete user agent");
  const agentOverflow = await agent.evaluate((element) => ({
    scrollWidth: element.scrollWidth,
    clientWidth: element.clientWidth,
  }));
  expect(
    agentOverflow.scrollWidth,
    "the complete user agent wraps inside its cell",
  ).toBeLessThanOrEqual(agentOverflow.clientWidth);
  await checkInsideViewport(
    row.getByText("Success", { exact: true }),
    "the outcome",
  );
  await checkInsideViewport(
    row.getByText(/127\.0\.0\.1|::1/).first(),
    "the client IP",
  );

  // The e2e server listens on IPv4 loopback, so substitute a legacy long IPv6
  // value in the rendered cell to measure its wrapping in the real browser.
  const ip = row.getByText(/127\.0\.0\.1|::1/).first();
  await ip.evaluate((element, value) => {
    element.textContent = value;
  }, LONG_IPV6);
  const ipCell = row.getByText(LONG_IPV6, { exact: true });
  await expect(ipCell).toBeVisible();
  await checkInsideViewport(ipCell, "the long IPv6 address");
  const ipOverflow = await ipCell.evaluate((element) => ({
    scrollWidth: element.scrollWidth,
    clientWidth: element.clientWidth,
  }));
  expect(
    ipOverflow.scrollWidth,
    "the long IPv6 address wraps inside its cell",
  ).toBeLessThanOrEqual(ipOverflow.clientWidth);
  await checkRegion("long IPv6 does not widen the login history");
  await expectAccessible(page);

  const nextPage = page.getByRole("button", { name: "Next page" });
  await nextPage.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/settings\/history\?page=2$/);
  await expect(table.locator("tbody tr")).toHaveCount(1);
  const previousPage = page.getByRole("button", { name: "Previous page" });
  await previousPage.focus();
  await page.keyboard.press("Space");
  await expect(page).toHaveURL(/\/settings\/history$/);
  await expect(row).toBeVisible();
});

test("settings screens are accessible at desktop and phone sizes in both themes", async ({
  page,
  request,
}) => {
  const email = "settings-visual@example.test";
  await signIn(request, "admin");
  await createUser(request, email, "Vera Visual");
  await signInAs(page, email);
  await signInAs(page, email, LONG_HISTORY_AGENT);

  const screens = [
    { path: "/settings/profile", heading: "My profile", ready: "Display name" },
    { path: "/settings/security", heading: "Account security", ready: "Active sessions" },
    { path: "/settings/history", heading: "My login history", ready: "Login history" },
  ];

  for (const viewport of [
    { name: "desktop", size: VIEWPORTS.desktop },
    { name: "phone", size: VIEWPORTS.phone },
  ]) {
    await page.setViewportSize(viewport.size);
    for (const screen of screens) {
      await page.goto(screen.path);
      await expect(
        page.getByRole("heading", { name: screen.heading }),
      ).toBeVisible();
      if (screen.ready === "Display name") {
        await expect(page.getByLabel(screen.ready)).toBeVisible();
      } else if (screen.ready === "Active sessions") {
        await expect(
          page.getByRole("list", { name: screen.ready }),
        ).toBeVisible();
      } else {
        await expect(
          page.getByRole("table", { name: screen.ready }),
        ).toBeVisible();
      }
      for (const scheme of ["light", "dark"] as const) {
        await page.emulateMedia({ colorScheme: scheme });
        await settleTheme(page, scheme);
        await expectAccessible(page);
        await expectNoSideScroll(
          page,
          `${screen.path} at ${viewport.name} ${scheme} has no page side scroll`,
        );
        const slug = screen.path.split("/").filter(Boolean).at(-1);
        await page.screenshot({
          path: `test-results/settings-${slug}-${viewport.size.width}-${scheme}.png`,
          fullPage: true,
        });
        if (screen.path === "/settings/history") {
          const region = page.getByRole("region", { name: "Login history" });
          const { scrollWidth, clientWidth } = await region.evaluate(
            (element) => ({
              scrollWidth: element.scrollWidth,
              clientWidth: element.clientWidth,
            }),
          );
          expect(
            scrollWidth,
            `login history at ${viewport.name} ${scheme} does not scroll sideways`,
          ).toBeLessThanOrEqual(clientWidth);
          await page.screenshot({
            path: `test-results/history-reflow-${viewport.size.width}-${scheme}.png`,
            fullPage: true,
          });
        }
      }
    }
  }

  // Keyboard: open the account menu and follow a link, then switch settings
  // tabs with arrow keys.
  await page.setViewportSize(VIEWPORTS.desktop);
  await page.emulateMedia({ colorScheme: "light" });
  await settleTheme(page, "light");
  await page.goto("/settings/history");
  const accountButton = page.getByRole("button", { name: /^Account:/ });
  await accountButton.focus();
  await page.keyboard.press("Enter");
  const profileLink = page.getByRole("link", { name: "My profile" });
  await expect(profileLink).toBeVisible();
  for (let attempt = 0; attempt < 5; attempt += 1) {
    if (await profileLink.evaluate((element) => element === document.activeElement)) {
      break;
    }
    await page.keyboard.press("Tab");
  }
  await expect(profileLink).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/settings\/profile$/);
  await expect(
    page.getByRole("heading", { name: "My profile" }),
  ).toBeVisible();

  await page.getByRole("tab", { name: "Profile" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page).toHaveURL(/\/settings\/security$/);
  await expect(
    page.getByRole("heading", { name: "Account security" }),
  ).toBeVisible();
  await page.keyboard.press("ArrowRight");
  await expect(page).toHaveURL(/\/settings\/history$/);
  await expect(
    page.getByRole("heading", { name: "My login history" }),
  ).toBeVisible();
});
