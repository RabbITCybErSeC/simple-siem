// The close dialog's several-alert layout checks (four and thirty alerts) are
// deferred to simple-siem-b9a: AlertCreated opens one case per alert, so the
// seed cannot produce several-alert cases.
import type { Locator, Page } from "@playwright/test";
import { seedCases, seedUsers, type SeededCase } from "./support/seed.ts";
import {
  APP_ORIGIN,
  BROWSER_HEADERS,
  chooseOption,
  expect,
  expectNoSideScroll,
  injectFault,
  signIn,
  storeSidebar,
  test,
  VIEWPORTS,
} from "./support/test.ts";

test.use({ caseFixture: false });

function openTable(page: Page): Locator {
  return page.getByRole("table", { name: "Cases: Open, Mine" });
}

function numberFromCell(text: string | null): number {
  const match = /^#(\d+)$/.exec((text ?? "").trim());
  if (match === null) {
    throw new Error(`not a case number cell: ${text ?? ""}`);
  }
  return Number(match[1]);
}

async function firstRowNumber(table: Locator): Promise<number> {
  return numberFromCell(
    await table.locator("tbody tr").first().locator("td:nth-child(2)").textContent(),
  );
}

function rowForNumber(page: Page, number: number): Locator {
  return page
    .getByRole("cell", { name: `#${number}`, exact: true })
    .locator("..");
}

async function waitForAnimations(locator: Locator): Promise<void> {
  await locator.evaluate((element) => {
    const animations = element.getAnimations() as {
      finished: Promise<unknown>;
    }[];
    return Promise.all(animations.map((animation) => animation.finished));
  });
}

// A queue case Alice holds, for read-only detail tests that need a real case.
function aliceQueueCase(): SeededCase {
  const target = seedCases("queue").find(
    (entry) => entry.assigneeId === seedUsers().alice.id,
  );
  if (target === undefined) {
    throw new Error("the seed has no queue case assigned to Alice");
  }
  return target;
}

test.describe("split layout", () => {
  test.use({ viewport: VIEWPORTS.wide });

  test("opens by keyboard and returns to the row with Escape", async ({
    page,
  }) => {
    await signIn(page);
    await page.goto("/cases");
    const table = openTable(page);
    await expect(table.locator("tbody tr").first()).toBeVisible();
    const rows = await table.locator("tbody tr").count();
    const number = await firstRowNumber(table);

    await table.locator("tbody tr").first().focus();
    await page.keyboard.press("Enter");

    await expect(page).toHaveURL(new RegExp(`/cases/${number}(\\?|$)`));
    const heading = page.getByRole("heading", {
      level: 2,
      name: new RegExp(`^#${number}\\b`),
    });
    await expect(heading).toBeFocused();
    await expect(page.getByRole("region", { name: `Case #${number}` })).toBeVisible();
    // The queue stays mounted with the same rows.
    await expect(table.locator("tbody tr")).toHaveCount(rows);

    await page.keyboard.press("Escape");

    await expect(page).toHaveURL(/\/cases(\?|$)/);
    await expect(rowForNumber(page, number)).toBeFocused();
  });

  test("restores a deep link with its section and queue parameters", async ({
    page,
  }) => {
    await signIn(page);
    await page.goto("/cases");
    const table = openTable(page);
    await expect(table.locator("tbody tr").first()).toBeVisible();
    const number = await firstRowNumber(table);

    await page.goto(`/cases/${number}?view=timeline&tab=all&scope=all`);

    await expect(page.getByRole("tab", { name: /^All/ })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await expect(page.getByRole("radio", { name: /^All/ })).toHaveAttribute(
      "aria-checked",
      "true",
    );
    await expect(page.getByRole("tab", { name: "Timeline" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await expect(
      page.getByRole("region", { name: `Case #${number}` }),
    ).toBeVisible();
    await expect(
      page.getByRole("table", { name: "Evidence events" }).first(),
    ).toBeVisible();

    await page
      .getByRole("heading", {
        level: 2,
        name: new RegExp(`^#${number}\\b`),
      })
      .focus();
    await page.keyboard.press("Escape");

    await expect(page).toHaveURL(/tab=all/);
    await expect(page).toHaveURL(/\/cases\?.*scope=all/);
    await expect(rowForNumber(page, number)).toBeFocused();
  });

  test("toggles the full page layout and back", async ({ page }) => {
    await signIn(page);
    await page.goto("/cases");
    const table = openTable(page);
    await expect(table.locator("tbody tr").first()).toBeVisible();
    const rows = await table.locator("tbody tr").count();
    const number = await firstRowNumber(table);

    await table.locator("tbody tr").first().focus();
    await page.keyboard.press("Enter");
    await expect(
      page.getByRole("region", { name: `Case #${number}` }),
    ).toBeVisible();

    const toggle = page.getByRole("button", { name: "Toggle full page" });
    await toggle.click();

    await expect(page).toHaveURL(/layout=full/);
    await expect(table).toBeHidden();
    await expect(
      page.getByRole("region", { name: `Case #${number}` }),
    ).toBeVisible();

    await toggle.click();

    await expect(page).not.toHaveURL(/layout=full/);
    await expect(table).toBeVisible();
    await expect(table.locator("tbody tr")).toHaveCount(rows);
    await expect(
      page.getByRole("region", { name: `Case #${number}` }),
    ).toBeVisible();
  });
});

test("the detail header actions share the control height", async ({ page }) => {
  const target = aliceQueueCase();
  await signIn(page);
  await page.goto(`/cases/${target.number}`);

  const region = page.getByRole("region", {
    name: `Case #${target.number}`,
  });
  const names: (string | RegExp)[] = [
    /^(Assign to me|Unassign)$/,
    "Close case",
    "Copy link",
    "Toggle full page",
    "Close case detail",
  ];
  for (const name of names) {
    const button = region.getByRole("button", { name, exact: true });
    await expect(button).toBeVisible();
    const box = await button.boundingBox();
    if (box === null) {
      throw new Error(`${name} has no box`);
    }
    expect(box.height, `${name} has the control height`).toBe(32);
  }
});

test("the evidence table scrolls inside its frame in the split", async ({
  page,
}) => {
  const target = seedCases("manyEvidence")[0];
  await page.setViewportSize(VIEWPORTS.desktop);
  await storeSidebar(page, true);
  await signIn(page);
  await page.goto(`/cases/${target.number}?view=timeline`);

  const frame = page.getByRole("region", { name: "Evidence events" });
  await expect(frame).toBeVisible();
  const overflow = await frame.evaluate((element) => ({
    scrollWidth: element.scrollWidth,
    clientWidth: element.clientWidth,
  }));
  expect(
    overflow.scrollWidth,
    "the evidence frame scrolls sideways",
  ).toBeGreaterThan(overflow.clientWidth);

  const widths = await page.evaluate(() => {
    const region = document.querySelector('section[aria-label^="Case #"]');
    const pane = region?.parentElement;
    const grid = pane?.parentElement;
    if (!pane || !grid) {
      return null;
    }
    const columns = getComputedStyle(grid)
      .gridTemplateColumns.split(" ")
      .map((value) => Number.parseFloat(value));
    return {
      detail: pane.getBoundingClientRect().width,
      column: columns[columns.length - 1] ?? 0,
    };
  });
  expect(widths).not.toBeNull();
  expect(
    widths?.detail,
    "the detail stays inside its grid column",
  ).toBeLessThanOrEqual((widths?.column ?? 0) + 1);
});

test("an open case does not scroll sideways on a phone", async ({ page }) => {
  const target = aliceQueueCase();
  await page.setViewportSize(VIEWPORTS.phone);
  await signIn(page);
  await page.goto(`/cases/${target.number}?view=timeline`);
  await expect(
    page.getByRole("region", { name: `Case #${target.number}` }),
  ).toBeVisible();

  await expectNoSideScroll(page);
});

test("assigns to me with a and shows the analyst at once", async ({ page }) => {
  const target = seedCases("assign")[0];
  const aliceID = seedUsers().alice.id;
  await signIn(page);

  const detailResponse = await page.request.get(
    `/api/v1/cases/${target.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(detailResponse.status(), "read the assign case").toBe(200);
  const detail = (await detailResponse.json()) as { version: number };

  await page.goto("/cases?tab=all&scope=unassigned&from=now-30d&to=now");
  const row = rowForNumber(page, target.number);
  await expect(row).toBeVisible();

  await row.focus();
  const assignment = page.waitForRequest(
    (request) =>
      request.method() === "PATCH" &&
      new URL(request.url()).pathname === `/api/v1/cases/${target.id}`,
  );
  await page.keyboard.press("a");

  const request = await assignment;
  expect(request.postDataJSON()).toEqual({
    assigneeId: aliceID,
    version: detail.version,
  });
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(
    rowForNumber(page, target.number).getByRole("cell", {
      name: "Alice Analyst",
      exact: true,
    }),
  ).toBeVisible();
});

test("reports a conflict when another analyst changed the case", async ({
  page,
}) => {
  const target = seedCases("conflict")[0];
  const aliceID = seedUsers().alice.id;
  await signIn(page);

  const initialResponse = await page.request.get(
    `/api/v1/cases/${target.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(initialResponse.status(), "read the conflict case").toBe(200);
  const initial = (await initialResponse.json()) as { version: number };

  const unassignedResponse = await page.request.patch(
    `/api/v1/cases/${target.id}`,
    {
      headers: BROWSER_HEADERS,
      data: { assigneeId: null, version: initial.version },
    },
  );
  expect(unassignedResponse.status(), "unassign before the page opens").toBe(
    200,
  );
  const unassigned = (await unassignedResponse.json()) as { version: number };

  await page.goto(`/cases/${target.number}`);
  const region = page.getByRole("region", { name: `Case #${target.number}` });
  const assign = region.getByRole("button", { name: "Assign to me" });
  await expect(assign).toBeVisible();

  // The analyst now has the detail open at unassigned.version; change the case
  // for real in a second request before the analyst acts.
  const concurrent = await page.request.patch(
    `/api/v1/cases/${target.id}`,
    {
      headers: BROWSER_HEADERS,
      data: { assigneeId: aliceID, version: unassigned.version },
    },
  );
  expect(concurrent.status(), "concurrent assign").toBe(200);

  await assign.click();

  const alert = page.getByRole("alert");
  await expect(alert).toContainText("This case changed since you opened it.");
  await expect(
    alert.getByRole("button", { name: "Reload case" }),
  ).toBeVisible();

  await alert.getByRole("button", { name: "Reload case" }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("copies the current view with absolute times", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"], {
    origin: APP_ORIGIN,
  });
  await signIn(page);
  await page.goto("/cases");
  const table = openTable(page);
  await expect(table.locator("tbody tr").first()).toBeVisible();
  const number = await firstRowNumber(table);

  await table.locator("tbody tr").first().focus();
  await page.keyboard.press("Enter");
  await expect(
    page.getByRole("region", { name: `Case #${number}` }),
  ).toBeVisible();

  const beforeCopy = Date.now();
  await page.getByRole("button", { name: "Copy link" }).click();

  await expect(
    page.getByRole("status").filter({ hasText: "Link copied" }),
  ).toHaveText("Link copied");
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  const link = new URL(copied);
  expect(link.origin).toBe(APP_ORIGIN);
  expect(link.pathname).toBe(`/cases/${number}`);

  const fromValue = link.searchParams.get("from");
  const toValue = link.searchParams.get("to");
  expect(fromValue).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  expect(toValue).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  const from = new Date(fromValue ?? "");
  const to = new Date(toValue ?? "");
  expect(to.getTime() - from.getTime()).toBe(24 * 60 * 60 * 1000);
  expect(to.getTime()).toBeGreaterThanOrEqual(beforeCopy - 2_000);
  expect(to.getTime()).toBeLessThanOrEqual(Date.now() + 2_000);
});

test("renders the seeded markup value as text", async ({ page }) => {
  const target = seedCases("markup")[0];
  await signIn(page);
  await page.goto(`/cases/${target.number}?view=timeline`);
  const detail = page.getByRole("region", { name: `Case #${target.number}` });
  const evidence = detail.getByRole("table", { name: "Evidence events" });
  await expect(evidence.first()).toBeVisible();

  await evidence
    .first()
    .getByRole("button", { name: /^Show fields for / })
    .click();

  await expect(
    detail.getByText("<img src=x onerror=alert(1)>", { exact: true }).first(),
  ).toBeVisible();
  await expect(detail.getByText("target.user.userid")).toBeVisible();
  await expect(detail.locator("img")).toHaveCount(0);
});

test("shows an expired event as no longer cached", async ({ page }) => {
  const target = seedCases("expiredEvidence")[0];
  await signIn(page);
  await page.goto(`/cases/${target.number}?view=timeline`);
  const detail = page.getByRole("region", { name: `Case #${target.number}` });
  await expect(
    detail.getByRole("table", { name: "Evidence events" }).first(),
  ).toBeVisible();

  await expect(detail.getByText("Event no longer cached")).toHaveCount(2);
});

test("starts work on my open case", async ({ page }) => {
  const target = seedCases("startWork")[0];
  const aliceID = seedUsers().alice.id;
  await signIn(page);

  const detailResponse = await page.request.get(
    `/api/v1/cases/${target.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(detailResponse.status(), "read the start-work case").toBe(200);
  const detail = (await detailResponse.json()) as { version: number };

  await page.goto(`/cases/${target.number}`);
  const region = page.getByRole("region", { name: `Case #${target.number}` });
  const start = region.getByRole("button", { name: "Start work" });
  await expect(start).toBeVisible();
  await expect(
    region.getByRole("button", { name: "Unassign" }),
  ).toBeVisible();

  const assignment = page.waitForRequest(
    (request) =>
      request.method() === "PATCH" &&
      new URL(request.url()).pathname === `/api/v1/cases/${target.id}`,
  );
  await start.click();

  const request = await assignment;
  expect(request.postDataJSON()).toEqual({
    assigneeId: aliceID,
    version: detail.version,
  });
  await expect(
    region.getByRole("tabpanel", { name: "Overview" }).getByText("In progress", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    region.getByRole("button", { name: "Unassign" }),
  ).toBeVisible();
  await expect(
    region.getByRole("button", { name: "Start work" }),
  ).toHaveCount(0);
});

test.describe("close dialogs opened on a seeded case", () => {
  test("traps focus in the close dialog and returns it on Escape", async ({
    page,
  }) => {
    const target = seedCases("dialogs")[0];
    await signIn(page);
    await page.goto(`/cases/${target.number}`);

    const opener = page.getByRole("button", {
      name: "Close case",
      exact: true,
    });
    await opener.click();
    const dialog = page.getByRole("dialog", {
      name: `Close case #${target.number}`,
      exact: true,
    });
    await expect(dialog).toBeVisible();

    for (let index = 0; index < 20; index++) {
      await page.keyboard.press("Tab");
      await expect(dialog.locator(":focus")).toHaveCount(1);
    }
    await page.keyboard.press("Shift+Tab");
    await expect(dialog.locator(":focus")).toHaveCount(1);

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(opener).toBeFocused();
  });

  test("the close dialog fits a phone", async ({ page }) => {
    const target = seedCases("dialogs")[0];
    await page.setViewportSize(VIEWPORTS.phone);
    await signIn(page);
    await page.goto(`/cases/${target.number}`);
    await page.getByRole("button", { name: "Close case", exact: true }).click();

    const dialog = page.getByRole("dialog", {
      name: `Close case #${target.number}`,
      exact: true,
    });
    // A single-alert case has no per-alert dispositions section; the
    // several-alert layout waits for simple-siem-b9a.
    await expect(dialog.getByText("Alert dispositions")).toHaveCount(0);
    await waitForAnimations(dialog);

    for (const name of ["Cancel", "Close case"]) {
      const button = dialog.getByRole("button", { name, exact: true });
      await expect(button, `${name} is shown`).toBeVisible();
      const box = await button.boundingBox();
      if (box === null) {
        throw new Error(`${name} has no box`);
      }
      expect(box.x, `${name} starts inside the viewport`).toBeGreaterThanOrEqual(0);
      expect(box.y, `${name} starts inside the viewport`).toBeGreaterThanOrEqual(0);
      expect(
        box.x + box.width,
        `${name} ends inside the viewport`,
      ).toBeLessThanOrEqual(VIEWPORTS.phone.width);
      expect(
        box.y + box.height,
        `${name} ends inside the viewport`,
      ).toBeLessThanOrEqual(VIEWPORTS.phone.height);
    }
  });

  test("the close dialog controls share one height at 1440", async ({
    page,
  }) => {
    const target = seedCases("dialogs")[0];
    await page.setViewportSize(VIEWPORTS.desktop);
    await signIn(page);
    await page.goto(`/cases/${target.number}`);
    await page.getByRole("button", { name: "Close case", exact: true }).click();

    const dialog = page.getByRole("dialog", {
      name: `Close case #${target.number}`,
      exact: true,
    });
    // The per-alert control is part of the several-alert layout and waits for
    // simple-siem-b9a; the global controls still share one height.
    await waitForAnimations(dialog);

    const controls = [
      dialog.getByRole("combobox", { name: "Closure reason", exact: true }),
      dialog.getByRole("button", { name: "Cancel", exact: true }),
    ];
    const heights: number[] = [];
    for (const control of controls) {
      const box = await control.boundingBox();
      if (box === null) {
        throw new Error("a control has no box");
      }
      heights.push(box.height);
    }

    expect(heights[0]).toBe(32);
    expect(heights[1]).toBe(heights[0]);
  });
});

async function fetchCaseVersion(page: Page, caseID: string): Promise<number> {
  const response = await page.request.get(`/api/v1/cases/${caseID}`, {
    headers: BROWSER_HEADERS,
  });
  expect(response.status(), `read case ${caseID}`).toBe(200);
  const detail = (await response.json()) as { version: number };
  return detail.version;
}

function closeDialogFor(page: Page, number: number): Locator {
  return page.getByRole("dialog", {
    name: `Close case #${number}`,
    exact: true,
  });
}

async function openCloseDialog(page: Page, number: number): Promise<Locator> {
  await page.goto(`/cases/${number}`);
  await page.getByRole("button", { name: "Close case", exact: true }).click();
  const dialog = closeDialogFor(page, number);
  await expect(dialog).toBeVisible();
  return dialog;
}

async function fillCloseDialog(
  page: Page,
  dialog: Locator,
  conclusion: string,
): Promise<void> {
  await dialog
    .getByRole("radiogroup", { name: "Outcome" })
    .getByText("Accepted", { exact: true })
    .click();
  await chooseOption(
    page,
    dialog.getByRole("combobox", { name: "Closure reason", exact: true }),
    "Authorized activity",
  );
  await dialog.getByLabel("Conclusion").fill(conclusion);
}

test("closes a case by keyboard and shows the closed row and activity", async ({
  page,
}) => {
  const target = seedCases("closeKeyboard")[0];
  await signIn(page);
  const version = await fetchCaseVersion(page, target.id);

  await page.goto("/cases?tab=all&scope=mine&from=now-30d&to=now-23d");
  const row = rowForNumber(page, target.number);
  await expect(row).toBeVisible();
  await row.focus();
  await page.keyboard.press("e");

  const conclusion = "Authorized pentest by RedTeam.";
  const dialog = closeDialogFor(page, target.number);
  await expect(dialog).toBeVisible();
  await fillCloseDialog(page, dialog, conclusion);

  const closeRequest = page.waitForRequest(
    (request) =>
      request.method() === "POST" &&
      new URL(request.url()).pathname ===
        `/api/v1/cases/${target.id}/close`,
  );
  await dialog
    .getByRole("button", { name: "Close case", exact: true })
    .click();

  const request = await closeRequest;
  expect(request.postDataJSON()).toEqual({
    outcome: "ACCEPTED",
    closureReason: "AUTHORIZED_ACTIVITY",
    conclusion,
    version,
  });
  await expect(dialog).toBeHidden();

  const detail = page.getByRole("region", { name: `Case #${target.number}` });
  await expect(detail.getByText(conclusion)).toBeVisible();
  await expect(detail.getByText("Closed", { exact: true }).first()).toBeVisible();
  await expect(
    page.getByRole("status").filter({ hasText: `Case #${target.number} closed` }),
  ).toHaveText(`Case #${target.number} closed`);

  // The close response replaces the queue row in place: no refresh is needed.
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/\/cases/);
  await expect(
    rowForNumber(page, target.number).getByText("Accepted", { exact: true }),
  ).toBeVisible();

  await page.goto(`/cases/${target.number}?view=activity`);
  await expect(
    page
      .getByRole("region", { name: `Case #${target.number}` })
      .getByRole("list", { name: "Activity" }),
  ).toContainText("Closed as Accepted: Authorized activity");
});

test("keeps the typed conclusion when the case changed", async ({ page }) => {
  const target = seedCases("closeConflict")[0];
  const aliceID = seedUsers().alice.id;
  await signIn(page);
  const version = await fetchCaseVersion(page, target.id);

  const dialog = await openCloseDialog(page, target.number);
  const conclusion = "Keep this conclusion.";
  await fillCloseDialog(page, dialog, conclusion);

  const changed = await page.request.patch(`/api/v1/cases/${target.id}`, {
    headers: BROWSER_HEADERS,
    data: { assigneeId: aliceID, version },
  });
  expect(changed.status(), "start work before the close").toBe(200);

  await dialog
    .getByRole("button", { name: "Close case", exact: true })
    .click();

  await expect(dialog.getByRole("alert")).toContainText(
    "This case changed since you opened it. Reload it and close again.",
  );
  await expect(dialog.getByLabel("Conclusion")).toHaveValue(conclusion);
  await expect(
    dialog.getByRole("combobox", { name: "Closure reason", exact: true }),
  ).toHaveText("Authorized activity");
  await expect(
    dialog.getByRole("radio", { name: "Accepted" }),
  ).toHaveAttribute("aria-checked", "true");
  await expect(
    dialog.getByRole("button", { name: "Reload case" }),
  ).toBeVisible();
});

test("shows a state conflict when the case was closed first", async ({
  page,
}) => {
  const target = seedCases("closeStateConflict")[0];
  await signIn(page);
  const version = await fetchCaseVersion(page, target.id);

  const dialog = await openCloseDialog(page, target.number);
  await fillCloseDialog(page, dialog, "Close this from the test.");

  const closed = await page.request.post(
    `/api/v1/cases/${target.id}/close`,
    {
      headers: BROWSER_HEADERS,
      data: {
        outcome: "ACCEPTED",
        closureReason: "AUTHORIZED_ACTIVITY",
        conclusion: "Closed behind the dialog.",
        version,
      },
    },
  );
  expect(closed.status(), "close the case first").toBe(200);

  await dialog
    .getByRole("button", { name: "Close case", exact: true })
    .click();

  await expect(dialog.getByRole("alert")).toContainText(
    "This case is already closed.",
  );
  await expect(dialog).toBeVisible();
});

test("bulk closes the selected cases and retries the changed one", async ({
  page,
}) => {
  const targets = seedCases("bulkClose");
  const selected = targets.slice(0, 3);
  const changed = selected[1];
  const aliceID = seedUsers().alice.id;
  await signIn(page);
  const changedVersion = await fetchCaseVersion(page, changed.id);

  await page.goto("/cases?tab=all&scope=mine&from=now-30d&to=now-23d");
  for (const target of selected) {
    await expect(rowForNumber(page, target.number)).toBeVisible();
  }
  for (const target of selected) {
    await rowForNumber(page, target.number).focus();
    await page.keyboard.press("x");
  }
  await expect(
    page.getByRole("toolbar", { name: "Selected cases" }),
  ).toContainText("3 selected");

  const change = await page.request.patch(`/api/v1/cases/${changed.id}`, {
    headers: BROWSER_HEADERS,
    data: { assigneeId: aliceID, version: changedVersion },
  });
  expect(change.status(), "start work on the changed case").toBe(200);

  await page
    .getByRole("button", { name: "Close selected", exact: true })
    .click();
  const dialog = page.getByRole("dialog", { name: "Close selected cases" });
  await expect(dialog).toBeVisible();
  await fillCloseDialog(page, dialog, "Pentest, SEC-41.");
  await dialog
    .getByRole("button", { name: "Close selected cases" })
    .click();

  await expect(dialog.getByText("2 closed, 1 not closed")).toBeVisible();
  const results = dialog.getByRole("list", { name: "Bulk close results" });
  await expect(results).toContainText("Changed since loaded");
  await expect(results).toContainText(`#${changed.number}`);

  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(dialog).toBeHidden();
  await expect(
    page.getByRole("toolbar", { name: "Selected cases" }),
  ).toContainText("1 selected");
  await expect(
    rowForNumber(page, changed.number).getByRole("checkbox"),
  ).toHaveAttribute("aria-checked", "true");
  await expect(
    rowForNumber(page, selected[0].number).getByRole("checkbox"),
  ).toHaveAttribute("aria-checked", "false");

  // The retry reads the changed case's version from the queue cache the first
  // response updated, so it closes now.
  await page
    .getByRole("button", { name: "Close selected", exact: true })
    .click();
  const retry = page.getByRole("dialog", { name: "Close selected cases" });
  await expect(retry).toBeVisible();
  await fillCloseDialog(page, retry, "Pentest, SEC-41.");
  await retry
    .getByRole("button", { name: "Close selected cases" })
    .click();
  await expect(retry.getByText("1 closed, 0 not closed")).toBeVisible();
  await retry.getByRole("button", { name: "Done" }).click();
  await expect(retry).toBeHidden();
  await expect(
    page.getByRole("toolbar", { name: "Selected cases" }),
  ).toHaveCount(0);
});

test("keeps the close dialog open on an internal error", async ({ page }) => {
  const target = seedCases("closeFault")[0];
  await signIn(page);

  const dialog = await openCloseDialog(page, target.number);
  const conclusion = "Keep this on failure.";
  await fillCloseDialog(page, dialog, conclusion);

  await injectFault(
    page,
    "POST",
    `/api/v1/cases/${target.id}/close`,
    {
      status: 500,
      body: {
        error: { code: "INTERNAL_ERROR", message: "Internal server error" },
      },
    },
  );
  await dialog
    .getByRole("button", { name: "Close case", exact: true })
    .click();

  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert")).toContainText(
    "Something went wrong. Try again.",
  );
  await expect(dialog.getByLabel("Conclusion")).toHaveValue(conclusion);
  await expect(
    dialog.getByRole("combobox", { name: "Closure reason", exact: true }),
  ).toHaveText("Authorized activity");
  await expect(
    dialog.getByRole("radio", { name: "Accepted" }),
  ).toHaveAttribute("aria-checked", "true");
});
