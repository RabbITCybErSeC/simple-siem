import { expectAccessible } from "./support/accessibility.ts";
import {
  seedLoginMatch,
  seedStartedAt,
  setDetectionState,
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

const DETECTION_ID = "brute-force-then-success";
const DETECTION_NAME = "Brute force followed by a successful login";

test.describe.serial("Detections", () => {
  test("shows a detection with no runs and waiting input", async ({ page }) => {
    await signIn(page);
    await page.goto("/detections");

    await expect(
      page.getByRole("heading", { name: "Detections", level: 1 }),
    ).toBeVisible();
    const navigation = page.getByRole("navigation", { name: "Main" });
    await expect(
      navigation.getByRole("link", { name: "Detections" }),
    ).toHaveAttribute("aria-current", "page");
    const table = page.getByRole("table", { name: "Detections" });
    await expect(table).toBeVisible();
    const rowLink = table.getByRole("link", { name: DETECTION_NAME });
    await expect(rowLink).toBeVisible();
    await rowLink.click();

    await expect(page).toHaveURL(`/detections/${DETECTION_ID}`);
    const detail = page.getByRole("region", { name: DETECTION_NAME });
    await expect(detail).toBeVisible();
    await expect(detail.getByText("Enabled", { exact: true })).toBeVisible();
    await expect(detail.getByText("Idle", { exact: true })).toBeVisible();
    await expect(
      detail.getByText("auth_events · Waiting for input"),
    ).toBeVisible();
    await expect(detail.getByText("No completed runs yet")).toBeVisible();
    await expect(
      detail.getByText(
        "A successful login after repeated failures may indicate account takeover.",
      ),
    ).toBeVisible();
    await expect(
      detail.getByRole("list", { name: "Investigation steps" }),
    ).toBeVisible();
    await expect(
      detail.getByRole("link", { name: /View related cases/ }),
    ).toHaveAttribute(
      "href",
      `/cases?tab=all&scope=all&detection=${DETECTION_ID}`,
    );
  });

  test("investigates a seeded scheduled match through to case evidence", async ({
    page,
  }) => {
    const match = await seedLoginMatch(seedStartedAt().toISOString());
    expect(match.number).toBeGreaterThan(0);

    await signIn(page);
    await page.goto(`/detections/${DETECTION_ID}`);
    const detail = page.getByRole("region", { name: DETECTION_NAME });
    await expect(detail).toBeVisible();
    await expect(detail.getByText("auth_events · Ready")).toBeVisible();
    await expect(detail.getByText("Succeeded", { exact: true })).toBeVisible();
    await expect(
      detail.getByText(/Ran in Enabled mode · Scheduled/),
    ).toBeVisible();

    await detail.getByRole("link", { name: /View related cases/ }).click();
    await expect(page).toHaveURL(
      new RegExp(
        `/cases\\?tab=all&scope=all&detection=${DETECTION_ID}$`,
      ),
    );
    const casesTable = page.getByRole("table", { name: "Cases: All, All" });
    await expect(casesTable).toBeVisible();
    await expect(casesTable.locator("tbody tr[data-case-id]")).toHaveCount(1);
    const caseRow = casesTable.getByText("10 failed logons, then a success");
    await expect(caseRow).toBeVisible();
    await expect(
      page.getByText(`Detection: ${DETECTION_ID}`),
    ).toBeVisible();

    await casesTable
      .getByRole("link", { name: "10 failed logons, then a success" })
      .click();
    await expect(page).toHaveURL(
      new RegExp(`/cases/${match.number}(\\?|$)`),
    );
    const caseDetail = page.getByRole("region", {
      name: `Case #${match.number}`,
    });
    await expect(caseDetail).toBeVisible();
    await caseDetail.getByRole("tab", { name: "Timeline" }).click();
    const evidence = caseDetail
      .getByRole("table", { name: "Evidence events" })
      .first();
    await expect(evidence).toBeVisible();
    await expect(caseDetail.getByText("e2e-login-user").first()).toBeVisible();
    await expect(caseDetail.getByText("203.0.113.7").first()).toBeVisible();
    await expect(caseDetail.getByText("Failure").first()).toBeVisible();
    await expect(caseDetail.getByText("Success").first()).toBeVisible();
  });

  test("keeps the last known detection when refresh fails and retries", async ({
    page,
  }) => {
    await signIn(page);
    await page.goto(`/detections/${DETECTION_ID}`);
    const detail = page.getByRole("region", { name: DETECTION_NAME });
    await expect(detail).toBeVisible();

    await injectFault(
      page,
      "GET",
      "/api/v1/detections",
      {
        status: 500,
        body: { error: { code: "INTERNAL_ERROR", message: "boom" } },
      },
      { times: 2 },
    );
    const refresh = page.getByRole("button", { name: "Refresh" });
    await refresh.focus();
    await refresh.click();

    const stale = page.getByRole("alert");
    await expect(stale).toContainText("Showing the last known state", {
      timeout: 10_000,
    });
    await expect(detail).toBeVisible();
    await expect(refresh).toBeFocused();

    await stale.getByRole("button", { name: "Retry" }).click();
    await expect(stale).toBeHidden();
    await expect(detail).toBeVisible();
  });

  test("clears detection data when refresh loses permission", async ({
    page,
  }) => {
    await signIn(page);
    await page.goto(`/detections/${DETECTION_ID}`);
    const detail = page.getByRole("region", { name: DETECTION_NAME });
    await expect(detail).toBeVisible();

    await injectFault(page, "GET", "/api/v1/detections", {
      status: 403,
      body: { error: { code: "FORBIDDEN", message: "permission denied" } },
    });
    await page.getByRole("button", { name: "Refresh" }).click();

    await expect(
      page.getByText("You do not have permission to view detections."),
    ).toBeVisible();
    await expect(detail).toHaveCount(0);
    await expect(page.getByText(DETECTION_NAME)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
    await expect(
      page.getByText(/Showing the last known state/),
    ).toHaveCount(0);
  });

  test("shows a direct detection load failure on a narrow screen and retries", async ({
    page,
  }) => {
    await signIn(page);
    await page.setViewportSize(VIEWPORTS.phone);
    await injectFault(
      page,
      "GET",
      "/api/v1/detections",
      {
        status: 500,
        body: { error: { code: "INTERNAL_ERROR", message: "boom" } },
      },
      { times: 2 },
    );
    await page.goto(`/detections/${DETECTION_ID}`);

    await expect(
      page.getByText("Detections are unavailable. Try again."),
    ).toBeVisible();
    await expect(page.locator("[data-detection-list]")).toHaveCount(0);
    await expectNoSideScroll(page);
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(
      page.getByRole("region", { name: DETECTION_NAME }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Back to detections" }),
    ).toBeVisible();
    await expectNoSideScroll(page);
  });

  test("returns from a malformed detection URL with Escape", async ({
    page,
  }) => {
    await signIn(page);
    await page.goto(`/detections/${encodeURIComponent('bad"id')}`);
    await expect(
      page.getByRole("heading", { name: "Detection unavailable" }),
    ).toBeVisible();

    await page.keyboard.press("Escape");

    await expect(page).toHaveURL(/\/detections$/);
    await expect(
      page.getByRole("table", { name: "Detections" }),
    ).toBeVisible();
  });

  test("shows a failed last run and disabled mode distinctly", async ({
    page,
  }) => {
    await setDetectionState("failed");
    await signIn(page);
    await page.goto(`/detections/${DETECTION_ID}`);
    const detail = page.getByRole("region", { name: DETECTION_NAME });
    await expect(detail).toBeVisible();
    await expect(detail.getByText("Enabled", { exact: true })).toBeVisible();
    await expect(detail.getByText("Failed", { exact: true })).toBeVisible();
    await expect(detail.getByText("Failing", { exact: true })).toBeVisible();
    await expect(
      detail.getByText(/Ran in Enabled mode · Scheduled/),
    ).toBeVisible();
    await expect(
      detail.getByText(/Scheduled runs are failing/),
    ).toBeVisible();

    await setDetectionState("disabled");
    await page.reload();
    await expect(detail).toBeVisible();
    await expect(detail.getByText("Disabled", { exact: true })).toBeVisible();
    await expect(detail.getByText("Idle", { exact: true })).toBeVisible();
    await expect(detail.getByText("Failed", { exact: true })).toBeVisible();
    await expect(
      detail.getByText(/Ran in Enabled mode · Scheduled/),
    ).toBeVisible();
    await expect(
      detail.getByRole("button", { name: /Change mode/ }),
    ).toHaveCount(0);
  });

  test("supports keyboard, narrow layouts, both themes, and accessibility", async ({
    page,
  }) => {
    await page.setViewportSize(VIEWPORTS.phone);
    await signIn(page);
    await page.goto(`/detections/${DETECTION_ID}`);
    const detail = page.getByRole("region", { name: DETECTION_NAME });
    await expect(detail).toBeVisible();
    await expect(page.locator("[data-detection-list]")).toBeHidden();
    await expectNoSideScroll(page);

    await page.emulateMedia({ colorScheme: "light" });
    await settleTheme(page, "light");
    await expectAccessible(page);
    await page.emulateMedia({ colorScheme: "dark" });
    await settleTheme(page, "dark");
    await expectAccessible(page);

    await page.keyboard.press("Escape");
    await expect(page).toHaveURL(/\/detections$/);
    const rowLink = page
      .getByRole("table", { name: "Detections" })
      .getByRole("link", { name: DETECTION_NAME });
    await expect(rowLink).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(`/detections/${DETECTION_ID}`);
    await expect(detail).toBeVisible();
    await expect(
      page.getByRole("heading", { name: DETECTION_NAME, level: 2 }),
    ).toBeFocused();

    await page.setViewportSize(VIEWPORTS.desktop);
    await page.emulateMedia({ colorScheme: "light" });
    await settleTheme(page, "light");
    await expectAccessible(page);
    await expectNoSideScroll(page);
    await page.emulateMedia({ colorScheme: "dark" });
    await settleTheme(page, "dark");
    await expectAccessible(page);
  });

  test("denies reads without detection:read", async ({ page }) => {
    await signIn(page, "service");
    await page.goto("/detections");

    await expect(
      page.getByText("You do not have permission to view detections."),
    ).toBeVisible();
    await expect(page.getByText(DETECTION_NAME)).toHaveCount(0);
    const navigation = page.getByRole("navigation", { name: "Main" });
    await expect(
      navigation.getByRole("link", { name: "Detections" }),
    ).toHaveCount(0);

    await page.keyboard.press("Control+k");
    await page.getByPlaceholder("Type a command…").fill("detections");
    await expect(
      page.getByRole("dialog", { name: "Command palette" }).getByText(
        "Go to Detections",
      ),
    ).toHaveCount(0);
    await page.keyboard.press("Escape");

    const status = await page.evaluate(async (headers) => {
      const response = await fetch("/api/v1/detections", { headers });
      return response.status;
    }, BROWSER_HEADERS);
    expect(status).toBe(403);
  });
});
