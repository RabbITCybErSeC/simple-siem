import type { Page } from "@playwright/test";
import { expectAccessible } from "./support/accessibility.ts";
import { API_PREFIX } from "./support/routes.ts";
import {
  rewindDetection,
  seedDetectionHistory,
  seedLoginMatch,
  seedStartedAt,
  seedUsers,
  setDetectionState,
} from "./support/seed.ts";
import {
  APP_ORIGIN,
  BROWSER_HEADERS,
  chooseOption,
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

async function apiJson<T>(page: Page, path: string): Promise<T> {
  return page.evaluate(
    async ({ requestPath, headers }) => {
      const response = await fetch(requestPath, { headers });
      if (!response.ok) {
        throw new Error(`${requestPath} answered ${response.status}`);
      }
      return response.json() as Promise<unknown>;
    },
    { requestPath: `${API_PREFIX}${path}`, headers: BROWSER_HEADERS },
  ) as Promise<T>;
}

async function historyTotal(page: Page): Promise<number> {
  const response = await apiJson<{ pagination: { totalItems: number } }>(
    page,
    `/detections/${DETECTION_ID}/runs?page=1&pageSize=1`,
  );
  return response.pagination.totalItems;
}

async function detectionCaseCount(page: Page): Promise<number> {
  const response = await apiJson<{ data: unknown[] }>(
    page,
    `/cases?detection=${DETECTION_ID}&scope=all&limit=50`,
  );
  return response.data.length;
}

async function changeModeInDialog(
  page: Page,
  modeLabel: "Enabled" | "Shadow" | "Disabled",
  reason: string,
  options: { resumeFrom?: "Now" | "Last window" } = {},
): Promise<void> {
  await page.getByRole("button", { name: "Change mode" }).click();
  const dialog = page.getByRole("dialog", { name: "Change mode" });
  await expect(dialog).toBeVisible();
  await chooseOption(
    page,
    dialog.getByRole("combobox", { name: "New mode" }),
    modeLabel,
  );
  if (options.resumeFrom !== undefined) {
    await chooseOption(
      page,
      dialog.getByRole("combobox", { name: "Resume from" }),
      options.resumeFrom,
    );
  }
  const submitLabel =
    modeLabel === "Disabled"
      ? "Disable detection"
      : modeLabel === "Enabled"
        ? "Enable detection"
        : "Change to Shadow";
  const submit = dialog.getByRole("button", { name: submitLabel });
  await expect(submit).toBeDisabled();
  await dialog.getByLabel("Reason (required)").fill(reason);
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(dialog).toBeHidden();
}

async function expectNarrowRunHistoryReadable(page: Page): Promise<void> {
  const historyList = page.getByRole("list", { name: "Run history" });
  await expect(historyList).toBeVisible();
  await expect(page.getByRole("table", { name: "Run history" })).toBeHidden();

  const failedRun = historyList
    .getByRole("listitem")
    .filter({ hasText: "detection evaluation failed" });
  await expect(failedRun).toHaveCount(1);
  await expect(failedRun).toBeVisible();
  await expect(failedRun.getByText("Failed", { exact: true })).toBeVisible();
  await expect(failedRun.getByText("Shadow mode")).toBeVisible();
  await expect(failedRun.getByText("Manual", { exact: true })).toBeVisible();
  await expect(failedRun.getByText("842 ms")).toBeVisible();
  await expect(failedRun.locator("time")).toHaveText(/\d{2}:\d{2}:\d{2}/);
  await expect(
    failedRun.getByText("detection evaluation failed"),
  ).toBeVisible();

  const layout = await historyList.evaluate((element) => {
    const container = element.getBoundingClientRect();
    const clipped = Array.from(element.querySelectorAll<HTMLElement>("*"))
      .filter((child) => {
        const rect = child.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) {
          return false;
        }
        return (
          rect.left < container.left - 0.5 ||
          rect.right > container.right + 0.5
        );
      })
      .map((child) => (child.textContent ?? "").trim().slice(0, 40));
    return {
      horizontalOverflow: element.scrollWidth - element.clientWidth,
      clipped,
      right: container.right,
    };
  });
  expect(layout.horizontalOverflow).toBeLessThanOrEqual(0);
  expect(layout.clipped).toEqual([]);
  expect(layout.right).toBeLessThanOrEqual(VIEWPORTS.phone.width);
  await expectNoSideScroll(page);
}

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

  test("paginates history, sanitizes failures, and checks the mode dialog at 390 and 1440 in both themes", async ({
    page,
  }) => {
    await seedDetectionHistory(25);
    await signIn(page, "admin");
    await page.goto(`/detections/${DETECTION_ID}?tab=runs`);

    const table = page.getByRole("table", { name: "Run history" });
    await expect(table).toBeVisible();
    await expect(table.locator("tbody tr")).toHaveCount(20);
    await expect(page.getByText("Page 1 of 2")).toBeVisible();
    await expect(table.getByText("detection evaluation failed")).toBeVisible();
    await expect(page.getByText("internal e2e detail")).toHaveCount(0);

    const nextPage = page.getByRole("button", { name: "Next page" });
    await nextPage.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(new RegExp(`\\?tab=runs&page=2$`));
    await expect(page.getByText("Page 2 of 2")).toBeVisible();
    await expect(table.locator("tbody tr")).toHaveCount(6);
    await expect(nextPage).toBeDisabled();

    const previousPage = page.getByRole("button", { name: "Previous page" });
    await previousPage.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(new RegExp(`\\?tab=runs$`));
    await expect(table.locator("tbody tr")).toHaveCount(20);

    await page.goto(`/detections/${DETECTION_ID}?tab=runs&page=5`);
    await expect(page.getByText("No runs on this page.")).toBeVisible();
    await expect(
      page.getByText("Available pages: 1 to 2."),
    ).toBeVisible();
    await expect(page.getByText(/Page \d+ of \d+/)).toHaveCount(0);
    const outOfRangePrevious = page.getByRole("button", {
      name: "Previous page",
    });
    await outOfRangePrevious.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(new RegExp(`\\?tab=runs&page=2$`));
    await expect(page.getByText("Page 2 of 2")).toBeVisible();
    await expect(table.locator("tbody tr")).toHaveCount(6);
    await page.getByRole("button", { name: "Previous page" }).click();
    await expect(page).toHaveURL(new RegExp(`\\?tab=runs$`));
    await expect(table.locator("tbody tr")).toHaveCount(20);

    const changeMode = page.getByRole("button", { name: "Change mode" });
    await changeMode.focus();
    await page.keyboard.press("Enter");
    let dialog = page.getByRole("dialog", { name: "Change mode" });
    await expect(dialog).toBeVisible();
    await chooseOption(
      page,
      dialog.getByRole("combobox", { name: "New mode" }),
      "Shadow",
    );
    await expect(
      dialog.getByText(
        "Scheduled windows will run and store proposals for review. No live alerts or cases will be created.",
      ),
    ).toBeVisible();
    await expect(
      dialog.getByRole("button", { name: "Change to Shadow" }),
    ).toBeDisabled();
    await dialog.getByLabel("Reason (required)").fill("Check consequences");
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(changeMode).toBeFocused();

    for (const width of [VIEWPORTS.phone.width, VIEWPORTS.desktop.width]) {
      await page.setViewportSize(
        width === VIEWPORTS.phone.width ? VIEWPORTS.phone : VIEWPORTS.desktop,
      );
      for (const scheme of ["light", "dark"] as const) {
        await page.emulateMedia({ colorScheme: scheme });
        await settleTheme(page, scheme);
        if (width === VIEWPORTS.phone.width) {
          await expectNarrowRunHistoryReadable(page);
        } else {
          await expect(table).toBeVisible();
          await expect(
            page.getByRole("list", { name: "Run history" }),
          ).toBeHidden();
        }
        await expectNoSideScroll(page);
        await expectAccessible(page);
        await page.screenshot({
          path: `test-results/detections-history-${width}-${scheme}.png`,
          fullPage: true,
        });

        await changeMode.click();
        dialog = page.getByRole("dialog", { name: "Change mode" });
        await expect(dialog).toBeVisible();
        await chooseOption(
          page,
          dialog.getByRole("combobox", { name: "New mode" }),
          "Shadow",
        );
        await expectNoSideScroll(page);
        await expectAccessible(page);
        await page.screenshot({
          path: `test-results/detections-mode-${width}-${scheme}.png`,
        });
        await page.keyboard.press("Escape");
        await expect(dialog).toBeHidden();
        await expect(changeMode).toBeFocused();
      }
    }
  });

  test("reflows run history at 390px without clipping results or errors", async ({
    page,
  }) => {
    await page.setViewportSize(VIEWPORTS.phone);
    await seedDetectionHistory(1);
    await signIn(page, "admin");
    await page.goto(`/detections/${DETECTION_ID}?tab=runs`);

    await expectNarrowRunHistoryReadable(page);
  });

  test("makes a disabled detection stop by the next tick and a shadow run create no live case", async ({
    page,
  }) => {
    test.setTimeout(90_000);
    await signIn(page, "admin");
    await page.goto(`/detections/${DETECTION_ID}`);
    const detail = page.getByRole("region", { name: DETECTION_NAME });
    await expect(detail.getByText("Enabled", { exact: true })).toBeVisible();
    const casesBefore = await detectionCaseCount(page);

    await changeModeInDialog(page, "Disabled", "e2e stop scheduled work");
    await expect(detail.getByText("Disabled", { exact: true })).toBeVisible();
    await expect(page.getByRole("status")).toHaveText(
      "Mode changed to Disabled.",
    );

    const runsBefore = await historyTotal(page);
    await rewindDetection(10);
    await page.waitForTimeout(17_000);
    expect(await historyTotal(page)).toBe(runsBefore);
    expect(await detectionCaseCount(page)).toBe(casesBefore);

    await changeModeInDialog(
      page,
      "Shadow",
      "e2e shadow investigation",
      { resumeFrom: "Last window" },
    );
    await expect(detail.getByText("Shadow", { exact: true })).toBeVisible();
    await expect(page.getByRole("status")).toHaveText(
      "Mode changed to Shadow.",
    );

    const deadline = Date.now() + 20_000;
    let matchRun:
      | { mode: string; status: string; proposals: number }
      | undefined;
    while (matchRun === undefined && Date.now() < deadline) {
      await page.waitForTimeout(1_000);
      const history = await apiJson<{
        data: { mode: string; status: string; proposals: number }[];
      }>(page, `/detections/${DETECTION_ID}/runs?page=1&pageSize=5`);
      const newest = history.data[0];
      if (
        newest !== undefined &&
        newest.mode === "SHADOW" &&
        newest.proposals > 0
      ) {
        matchRun = newest;
      }
    }
    expect(matchRun?.mode).toBe("SHADOW");
    expect(matchRun?.status).toBe("OK");
    expect(matchRun?.proposals).toBeGreaterThan(0);
    expect(await historyTotal(page)).toBeGreaterThan(runsBefore);
    expect(await detectionCaseCount(page)).toBe(casesBefore);

    await changeModeInDialog(page, "Enabled", "e2e restore enabled");
    await expect(detail.getByText("Enabled", { exact: true })).toBeVisible();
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

  test("gates Detections navigation and palette for SERVICE", async ({
    page,
  }) => {
    await signIn(page, "service");
    await page.goto("/cases");
    await expect(
      page.getByRole("heading", { name: "Cases", level: 1 }),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: "Detections" })).toHaveCount(0);

    await page
      .getByRole("button", { name: /Search or run a command/ })
      .click();
    const input = page.getByPlaceholder("Type a command…");
    await input.fill("detections");
    await expect(page.getByText("No results.")).toBeVisible();
    await expect(page.getByText("Go to Detections")).toHaveCount(0);
    await page.keyboard.press("Escape");

    await page.goto("/detections");
    await expect(
      page.getByText("You do not have permission to view detections."),
    ).toBeVisible();
  });

  test("removes Detections navigation when permission is revoked in an open tab", async ({
    page,
    playwright,
  }) => {
    const aliceId = seedUsers().alice.id;
    const admin = await playwright.request.newContext({
      baseURL: APP_ORIGIN,
    });
    await signIn(admin, "admin");
    try {
      await signIn(page, "analyst");
      await page.goto("/detections");
      await expect(
        page.getByRole("heading", { name: "Detections", level: 1 }),
      ).toBeVisible();
      const link = page.getByRole("link", { name: "Detections" });
      await expect(link).toBeVisible();

      const removed = await admin.delete(
        `${API_PREFIX}/users/${aliceId}/roles/ANALYST`,
        { headers: BROWSER_HEADERS },
      );
      expect(removed.status()).toBe(200);

      await page.getByRole("button", { name: "Refresh" }).click();
      await expect(
        page.getByText("You do not have permission to view detections."),
      ).toBeVisible();
      await expect(link).toHaveCount(0);

      await page
        .getByRole("button", { name: /Search or run a command/ })
        .click();
      const input = page.getByPlaceholder("Type a command…");
      await input.fill("detections");
      await expect(page.getByText("No results.")).toBeVisible();
      await expect(page.getByText("Go to Detections")).toHaveCount(0);
      await page.keyboard.press("Escape");
    } finally {
      const restored = await admin.post(
        `${API_PREFIX}/users/${aliceId}/roles`,
        { headers: BROWSER_HEADERS, data: { role: "ANALYST" } },
      );
      expect(restored.status()).toBe(200);
      await admin.dispose();
    }
  });
});
