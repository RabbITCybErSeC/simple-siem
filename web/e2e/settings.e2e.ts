import type { APIRequestContext, Page } from "@playwright/test";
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
const TINY_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAQAAAAECAYAAACp8Z5+AAAAF0lEQVR4nGNgCFjw/z8Qw2kUDggTVAEAHOsm6aTB0egAAAAASUVORK5CYII=";

async function signInAs(page: Page, email: string): Promise<void> {
  const response = await page.request.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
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

test("settings screens are accessible at desktop and phone sizes in both themes", async ({
  page,
  request,
}) => {
  const email = "settings-visual@example.test";
  await signIn(request, "admin");
  await createUser(request, email, "Vera Visual");
  await signInAs(page, email);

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
