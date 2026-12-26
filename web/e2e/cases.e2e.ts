import type { Locator, Page } from "@playwright/test";
import type { CaseCounts } from "../src/features/cases/types.ts";
import {
  toSecondIso,
  UNIT_MILLISECONDS,
  type TimeUnit,
} from "../src/features/cases/timeRange.ts";
import { addCase, seedCases } from "./support/seed.ts";
import {
  BROWSER_HEADERS,
  expect,
  expectNoSideScroll,
  openCases,
  openCasesTable,
  signIn,
  storeSidebar,
  test,
  VIEWPORTS,
} from "./support/test.ts";

type Rgba = [number, number, number, number];

interface ScopeColour {
  label: string;
  checked: boolean;
  text: string;
  background: string;
  groupBackground: string;
}

function listRequests(page: Page): string[] {
  const requests: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/v1/cases") {
      requests.push(`${url.pathname}?${url.searchParams.toString()}`);
    }
  });
  return requests;
}

async function readCounts(
  page: Page,
  query = "status=OPEN&from=now-24h&to=now&timeField=lastEventAt",
): Promise<CaseCounts> {
  const response = await page.request.get(`/api/v1/cases/counts?${query}`, {
    headers: BROWSER_HEADERS,
  });
  expect(response.status(), "read the case counts").toBe(200);
  return (await response.json()) as CaseCounts;
}

function countLabel(value: number, cap: number): string {
  return value >= cap
    ? `${cap.toLocaleString("en-US")}+`
    : value.toLocaleString("en-US");
}

function intervalMilliseconds(interval: string): number {
  const match = /^(\d+)([mhdw])$/.exec(interval);
  if (match === null) {
    throw new Error(`unknown histogram interval ${interval}`);
  }
  return Number(match[1]) * UNIT_MILLISECONDS[match[2] as TimeUnit];
}

function lastListLimit(requests: string[]): number {
  const request = requests
    .filter((item) => item.startsWith("/api/v1/cases?"))
    .at(-1);
  if (request === undefined) {
    throw new Error("the page sent no case list request");
  }
  const limit = new URLSearchParams(request.split("?")[1]).get("limit");
  if (limit === null) {
    throw new Error("the case list request has no limit");
  }
  return Number(limit);
}

async function expectClosedTab(
  page: Page,
  requests: string[],
  tableName: string,
  query: string,
): Promise<void> {
  const counts = await readCounts(page, query);
  expect(
    counts.status.CLOSED,
    "the setup closed the closed purpose",
  ).toBeGreaterThanOrEqual(seedCases("closed").length);
  await expect(
    page.getByRole("tab", {
      name: `Closed ${countLabel(counts.status.CLOSED, counts.cap)}`,
    }),
  ).toBeVisible();
  const table = page.getByRole("table", { name: tableName });
  await expect(table.locator("tbody tr").first()).toBeVisible();
  await expect(table.locator("tbody tr")).toHaveCount(
    Math.min(counts.status.CLOSED, lastListLimit(requests)),
  );
}

async function controlHeights(page: Page): Promise<Record<string, number>> {
  const controls: Record<string, Locator> = {
    "Step back": page.getByRole("button", { name: "Step back" }),
    Range: page.getByRole("button", { name: "Last 24 hours" }),
    "Step forward": page.getByRole("button", { name: "Step forward" }),
    "Time field": page.getByRole("combobox", { name: "Time field" }),
    "Refresh now": page.getByRole("button", { name: "Refresh now" }),
    "Refresh interval": page.getByRole("combobox", {
      name: "Refresh interval",
    }),
    "Assignee scope": page.getByRole("radiogroup", {
      name: "Assignee scope",
    }),
    Sort: page.getByRole("combobox", { name: "Sort" }),
  };
  const heights: Record<string, number> = {};
  for (const [name, locator] of Object.entries(controls)) {
    const box = await locator.boundingBox();
    if (box === null) {
      throw new Error(`the ${name} control has no box`);
    }
    heights[name] = box.height;
  }
  return heights;
}

function readScopeColours(scope: Locator): Promise<ScopeColour[]> {
  return scope.evaluate((group) => {
    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const context = canvas.getContext("2d", { willReadFrequently: true });
    if (context === null) {
      throw new Error("a 2d canvas context is required");
    }
    const normalise = (colour: string): string => {
      context.clearRect(0, 0, 1, 1);
      context.fillStyle = colour;
      context.fillRect(0, 0, 1, 1);
      const [red, green, blue, alpha] = Array.from(
        context.getImageData(0, 0, 1, 1).data,
      );
      return `rgba(${red}, ${green}, ${blue}, ${alpha / 255})`;
    };
    const groupBackground = normalise(
      getComputedStyle(group).backgroundColor,
    );
    return Array.from(group.querySelectorAll('[role="radio"]')).map(
      (option) => ({
        label: (option.textContent ?? "").trim(),
        checked: option.getAttribute("aria-checked") === "true",
        text: normalise(getComputedStyle(option).color),
        background: normalise(getComputedStyle(option).backgroundColor),
        groupBackground,
      }),
    );
  });
}

function parseColour(colour: string): Rgba {
  const match = /^rgba?\(([^)]+)\)$/.exec(colour);
  if (match === null) {
    throw new Error(`unrecognised colour ${colour}`);
  }
  const parts = match[1].split(/[,/]/).map((part) => part.trim());
  return [
    Number(parts[0]),
    Number(parts[1]),
    Number(parts[2]),
    parts[3] === undefined ? 1 : Number(parts[3]),
  ];
}

function composite(foreground: Rgba, background: Rgba): Rgba {
  const alpha = foreground[3] + background[3] * (1 - foreground[3]);
  if (alpha === 0) {
    return [0, 0, 0, 0];
  }
  return [
    (foreground[0] * foreground[3] +
      background[0] * background[3] * (1 - foreground[3])) /
      alpha,
    (foreground[1] * foreground[3] +
      background[1] * background[3] * (1 - foreground[3])) /
      alpha,
    (foreground[2] * foreground[3] +
      background[2] * background[3] * (1 - foreground[3])) /
      alpha,
    alpha,
  ];
}

function relativeLuminance([red, green, blue]: Rgba): number {
  const channel = (value: number) => {
    const normalised = value / 255;
    return normalised <= 0.04045
      ? normalised / 12.92
      : ((normalised + 0.055) / 1.055) ** 2.4;
  };
  return (
    0.2126 * channel(red) +
    0.7152 * channel(green) +
    0.0722 * channel(blue)
  );
}

function contrastRatio(foreground: Rgba, background: Rgba): number {
  const blended = composite(foreground, background);
  const first = relativeLuminance(blended);
  const second = relativeLuminance(background);
  return (
    (Math.max(first, second) + 0.05) / (Math.min(first, second) + 0.05)
  );
}

function effectiveBackground(option: ScopeColour): Rgba {
  const group = parseColour(option.groupBackground);
  const own = parseColour(option.background);
  return own[3] === 0 ? group : composite(own, group);
}


test("shows my open cases, counts, and the trend chart", async ({
  page,
}) => {
  const requests = listRequests(page);
  const table = await openCases(page);

  await expect(page.getByRole("heading", { name: "Cases" })).toBeVisible();
  await expect(table).toBeVisible();
  await expect(
    page.getByText("Open work shows all dates."),
  ).toBeVisible();
  await expect(page.locator(".recharts-wrapper")).toBeVisible();

  const counts = await readCounts(page);
  await expect(
    page.getByRole("tab", {
      name: `Open ${countLabel(counts.status.OPEN, counts.cap)}`,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("tab", {
      name: `In progress ${countLabel(counts.status.IN_PROGRESS, counts.cap)}`,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("radio", {
      name: `Mine ${countLabel(counts.scope.mine, counts.cap)}`,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("radio", {
      name: `Unassigned ${countLabel(counts.scope.unassigned, counts.cap)}`,
    }),
  ).toBeVisible();

  const request = requests.find((item) => item.startsWith("/api/v1/cases?"));
  expect(request).toBeDefined();
  const parameters = new URLSearchParams(request?.split("?")[1]);
  expect(parameters.get("status")).toBe("OPEN");
  expect(parameters.get("scope")).toBe("mine");
  expect(parameters.get("sort")).toBe("lastEventAt:desc");
  expect(parameters.has("from")).toBe(false);
});

test("opens the Sort select under the real CSP", async ({ page }) => {
  await openCases(page);

  const sort = page.getByRole("combobox", { name: "Sort" });
  await sort.click();
  await expect(page.getByRole("listbox")).toBeVisible();
  await page.getByRole("option", { name: "Oldest waiting first" }).click();

  await expect(sort).toHaveText("Oldest waiting first");
  await expect(page).toHaveURL(/[?&]sort=createdAt(%3A|:)asc/);
});

test("restores a shared link and falls back for an invalid value", async ({
  page,
}) => {
  const requests = listRequests(page);
  await signIn(page);
  await page.goto("/cases?tab=closed&scope=all&from=now-7d&field=closedAt");

  await expect(page.getByRole("tab", { name: /^Closed/ })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(page.getByRole("radio", { name: /^All/ })).toHaveAttribute(
    "aria-checked",
    "true",
  );
  await expect(page.getByRole("button", { name: "Last 7 days" })).toBeVisible();
  await expect(
    page.getByRole("combobox", { name: "Time field" }),
  ).toContainText("Closed");
  const closedTable = page.getByRole("table", { name: "Cases: Closed, All" });
  await expect(closedTable).toBeVisible();

  await expectClosedTab(
    page,
    requests,
    "Cases: Closed, All",
    "status=CLOSED&from=now-7d&to=now&timeField=closedAt",
  );
  await expect(closedTable.locator("tbody tr").first()).toContainText(
    "Accepted",
  );

  await page.goto("/cases?tab=bogus&scope=unassigned");

  await expect(page.getByRole("tab", { name: /^Open/ })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(
    page.getByRole("radio", { name: /^Unassigned/ }),
  ).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("Back steps through the views", async ({ page }) => {
  await openCases(page);

  await page.getByRole("tab", { name: /^Closed/ }).click();
  await expect(new URL(page.url()).searchParams.get("tab")).toBe("closed");

  await page.goBack();
  await expect(page).toHaveURL(/\/cases$/);

  await expect(page.getByRole("tab", { name: /^Open/ })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(openCasesTable(page)).toBeVisible();
});

test("changes tabs, scopes, and rows with the keyboard", async ({ page }) => {
  const requests = listRequests(page);
  await signIn(page);
  await page.goto("/cases?field=closedAt");
  await expect(openCasesTable(page)).toBeVisible();

  const closedTab = page.getByRole("tab", { name: /^Closed/ });
  await closedTab.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("tab", { name: /^Closed/ })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(new URL(page.url()).searchParams.get("tab")).toBe("closed");

  await expectClosedTab(
    page,
    requests,
    "Cases: Closed, Mine",
    "status=CLOSED&from=now-24h&to=now&timeField=closedAt",
  );

  const unassigned = page.getByRole("radio", { name: /^Unassigned/ });
  await unassigned.focus();
  await page.keyboard.press("Enter");
  await expect(new URL(page.url()).searchParams.get("scope")).toBe(
    "unassigned",
  );

  const mine = page.getByRole("radio", { name: /^Mine/ });
  await mine.focus();
  await page.keyboard.press("Enter");
  await expect(mine).toHaveAttribute("aria-checked", "true");
  await expect
    .poll(() => new URL(page.url()).searchParams.get("scope"))
    .toBeNull();

  const openTab = page.getByRole("tab", { name: /^Open/ });
  await openTab.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("tab", { name: /^Open/ })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  const table = openCasesTable(page);
  await expect(table).toBeVisible();

  const rows = table.locator("tbody tr");
  await rows.first().focus();
  await page.keyboard.press("j");
  await page.keyboard.press("j");
  await expect(rows.nth(2)).toBeFocused();
  await page.keyboard.press("k");
  await expect(rows.nth(1)).toBeFocused();
});

test("applies a time range from the picker with the keyboard", async ({
  page,
}) => {
  await signIn(page);
  await page.goto("/cases?tab=all&scope=all");
  await expect(page.getByRole("table", { name: "Cases: All, All" })).toBeVisible();

  const trigger = page.getByRole("button", { name: "Quick time ranges" });
  await trigger.focus();
  await page.keyboard.press("Enter");
  await expect(
    page.getByRole("group", { name: "Commonly used" }),
  ).toBeVisible();

  const lastFourHours = page
    .getByRole("group", { name: "Commonly used" })
    .getByRole("button", { name: "Last 4 hours" });
  await lastFourHours.focus();
  await page.keyboard.press("Enter");

  await expect
    .poll(() => new URL(page.url()).searchParams.get("from"))
    .toBe("now-4h");
  await expect(
    page.getByRole("group", { name: "Commonly used" }),
  ).toBeHidden();
  await expect(
    page.getByRole("button", { name: "Last 4 hours" }),
  ).toBeVisible();
});

test("opens and dismisses the custom range editor with the keyboard", async ({
  page,
}) => {
  await signIn(page);
  await page.goto("/cases?tab=closed&scope=all");
  await expect(
    page.getByRole("table", { name: "Cases: Closed, All" }),
  ).toBeVisible();
  const trigger = page.getByRole("button", { name: "Last 24 hours" });
  await trigger.focus();
  await page.keyboard.press("Enter");

  await expect(page.getByRole("group", { name: "Endpoints" })).toBeVisible();
  await expect(
    page.getByRole("group", { name: "Start" }).getByRole("radio", {
      name: "Absolute",
    }),
  ).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(page.getByRole("group", { name: "Endpoints" })).toBeHidden();
  await expect(trigger).toBeFocused();
});

test("fits the time menus in desktop, laptop, phone and split views", async ({
  page,
}) => {
  const viewports = [
    { width: 1280, height: 720 },
    VIEWPORTS.desktop,
    VIEWPORTS.phone,
  ];
  await signIn(page);

  for (const viewport of viewports) {
    await page.setViewportSize(viewport);
    await page.goto("/cases?tab=closed&scope=all");
    await expect(
      page.getByRole("table", { name: "Cases: Closed, All" }),
    ).toBeVisible();
    await expectNoSideScroll(page);

    await page.getByRole("button", { name: "Quick time ranges" }).click();
    const quick = page.getByRole("dialog");
    await expect(quick).toBeVisible();
    await expectInsideViewport(quick, viewport);
    await expect(quick.getByRole("button", { name: "Apply" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(
      page.getByRole("group", { name: "Quick select" }),
    ).toBeHidden();

    await page.getByRole("button", { name: "Last 24 hours" }).click();
    const custom = page.getByRole("dialog");
    await expect(custom).toBeVisible();
    await expectInsideViewport(custom, viewport);
    await expect(custom.getByRole("button", { name: "Apply" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expectNoSideScroll(page);
  }

  await page.setViewportSize({ width: 1280, height: 720 });
  await page.goto("/cases?tab=all&scope=all");
  const table = page.getByRole("table", { name: "Cases: All, All" });
  await expect(table.locator("tbody tr").first()).toBeVisible();
  await table.locator("tbody tr").first().focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: /^Case #/ })).toBeVisible();

  await page.getByRole("button", { name: "Last 24 hours" }).click();
  const customBesideCase = page.getByRole("dialog");
  await expect(customBesideCase).toBeVisible();
  await expectInsideViewport(customBesideCase, { width: 1280, height: 720 });
  await expect(
    customBesideCase.getByRole("button", { name: "Apply" }),
  ).toBeVisible();
  await expectNoSideScroll(page);
});

async function expectInsideViewport(
  locator: Locator,
  viewport: { width: number; height: number },
): Promise<void> {
  const box = await locator.boundingBox();
  if (box === null) {
    throw new Error("the popover has no bounding box");
  }
  expect(box.x, "the popover starts inside the viewport").toBeGreaterThanOrEqual(
    -1,
  );
  expect(box.y, "the popover starts below the top edge").toBeGreaterThanOrEqual(
    -1,
  );
  expect(
    box.x + box.width,
    "the popover ends inside the right edge",
  ).toBeLessThanOrEqual(viewport.width + 1);
  expect(
    box.y + box.height,
    "the popover ends inside the bottom edge",
  ).toBeLessThanOrEqual(viewport.height + 1);
}

test("drags across the chart to set and reset an absolute range", async ({
  page,
}) => {
  await signIn(page);
  const histogramResponse = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/api/v1/cases/histogram",
  );
  await page.goto("/cases?tab=all&scope=all");
  await expect(
    page.getByRole("table", { name: "Cases: All, All" }),
  ).toBeVisible();
  const chart = page.locator(".recharts-wrapper");
  await expect(chart).toBeVisible();

  const histogram = (await (await histogramResponse).json()) as {
    interval: string;
  };
  const tickMilliseconds = intervalMilliseconds(histogram.interval);

  const chartBox = await chart.boundingBox();
  if (chartBox === null) {
    throw new Error("chart has no bounds");
  }
  const ticks = page.locator(".recharts-cartesian-axis-tick-value");
  await expect(ticks.first()).toBeVisible();
  const visibleTicks = await ticks.evaluateAll(
    (elements, box) =>
      elements.flatMap((element) => {
        const label = (element.textContent ?? "").trim();
        if (label === "") {
          return [];
        }
        const rect = element.getBoundingClientRect();
        const x = rect.x + rect.width / 2;
        return x > box.x && x < box.x + box.width ? [{ label, x }] : [];
      }),
    chartBox,
  );
  if (visibleTicks.length < 2) {
    throw new Error("chart has fewer than two visible tick labels");
  }
  const firstTick = visibleTicks[0];
  const lastTick = visibleTicks[visibleTicks.length - 1];
  const y = chartBox.y + chartBox.height / 2;
  const tooltip = page.locator(".recharts-tooltip-wrapper");

  async function bucketStartAt(
    x: number,
  ): Promise<{ start: string; label: string }> {
    await page.mouse.move(x, y);
    await expect(tooltip).toContainText(
      /[A-Z][a-z]{2} \d{1,2}, \d{4}, \d{2}:\d{2}:\d{2}/,
    );
    const text = (await tooltip.textContent()) ?? "";
    const match =
      /([A-Z][a-z]{2} \d{1,2}, \d{4}, \d{2}:\d{2}:\d{2}(?: UTC)?)/.exec(text);
    if (match === null) {
      throw new Error(`tooltip has no bucket start: ${text}`);
    }
    const label = match[1];
    const start = await page.evaluate((displayed) => {
      const date = new Date(displayed);
      if (Number.isNaN(date.getTime())) {
        throw new Error(`the tooltip time did not parse: ${displayed}`);
      }
      return date.toISOString().replace(/\.\d{3}Z$/, "Z");
    }, label);
    return { start, label };
  }

  const firstBucket = await bucketStartAt(firstTick.x);
  const lastBucket = await bucketStartAt(lastTick.x);
  expect(
    Date.parse(lastBucket.start),
    `the ${lastTick.label} tick is after the ${firstTick.label} tick`,
  ).toBeGreaterThan(Date.parse(firstBucket.start));

  await page.mouse.move(firstTick.x, y);
  await page.mouse.down();
  await page.mouse.move(lastTick.x, y, { steps: 5 });
  await expect(tooltip).toContainText(lastBucket.label);
  await page.mouse.up();

  const expectedTo = toSecondIso(
    new Date(Date.parse(lastBucket.start) + tickMilliseconds),
  );
  await expect
    .poll(() => new URL(page.url()).searchParams.get("from"))
    .toBe(firstBucket.start);
  await expect
    .poll(() => new URL(page.url()).searchParams.get("to"))
    .toBe(expectedTo);

  const reset = page.getByRole("button", { name: "Reset zoom" });
  await expect(reset).toBeVisible();
  await reset.click();
  await expect
    .poll(() => new URL(page.url()).searchParams.get("from"))
    .toBeNull();
  await expect
    .poll(() => new URL(page.url()).searchParams.get("to"))
    .toBeNull();
  await expect(reset).toBeHidden();
});

test("keeps visible rows selected while a slow manual check is running", async ({
  page,
}) => {
  const table = await openCases(page);
  await page.emulateMedia({ reducedMotion: "reduce" });
  const firstRow = table.locator("tbody tr").first();
  const checkbox = firstRow.getByRole("checkbox", { name: /^Select case/ });
  await checkbox.click();
  await expect(
    page.getByRole("toolbar", { name: "Selected cases" }),
  ).toContainText("1 selected");
  const rowCount = await table.locator("tbody tr").count();

  let release: (() => void) | undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let delayed = false;
  await page.route("**/api/v1/cases?*", async (route) => {
    if (delayed || route.request().method() !== "GET") {
      await route.fallback();
      return;
    }
    delayed = true;
    const response = await route.fetch();
    await gate;
    await route.fulfill({ response });
  });

  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(page.getByText("Checking…")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Refresh now" }),
  ).toHaveAttribute("aria-busy", "true");
  await expect(table.locator("tbody tr")).toHaveCount(rowCount);
  await expect(
    page.getByRole("toolbar", { name: "Selected cases" }),
  ).toContainText("1 selected");
  await expect(page.locator(".recharts-wrapper")).toBeVisible();
  const spin = await page
    .getByRole("button", { name: "Refresh now" })
    .locator("svg")
    .evaluate((element) => getComputedStyle(element).animationName);
  expect(spin, "reduced motion disables the spinner").toBe("none");

  release?.();
  await expect(page.getByText("Checking…")).toBeHidden();
  await expect(page.getByText(/^Checked /)).toBeVisible();
  await expect(page.getByRole("toolbar", { name: "Selected cases" })).toContainText(
    "1 selected",
  );
  await page.unroute("**/api/v1/cases?*");
});

test("announces a new case without moving the visible rows", async ({
  page,
}) => {
  const requests = listRequests(page);
  await signIn(page);
  await page.clock.install();
  await page.goto("/cases?refresh=30s&scope=all&tab=all");
  const table = page.getByRole("table", { name: "Cases: All, All" });
  const rows = table.locator("tbody tr");
  await expect(rows.first()).toBeVisible();
  const rowCount = await rows.count();
  const firstNumber = (await rows.first().locator("td:nth-child(2)").textContent())
    ?.trim();
  await rows.first().focus();

  await addCase("Refresh arrival", "HIGH");
  await page.clock.runFor(30_000);

  const banner = page.getByRole("status");
  await expect(banner).toContainText("1 new or updated case");
  await expect(page.getByText("Refresh arrival")).toBeHidden();
  await expect(rows).toHaveCount(rowCount);
  await expect(rows.first()).toBeFocused();

  await banner.getByRole("button", { name: "Show" }).click();

  await expect(page.getByText("Refresh arrival")).toBeVisible();
  await expect(banner).toBeHidden();
  await expect(rows).toHaveCount(
    Math.min(rowCount + 1, lastListLimit(requests)),
  );
  const focusedRow = page.locator("tbody tr:focus");
  await expect(focusedRow).toHaveCount(1);
  expect((await focusedRow.locator("td:nth-child(2)").textContent())?.trim()).toBe(
    firstNumber,
  );
});

test("pauses refresh while the command palette is open", async ({ page }) => {
  const requests = listRequests(page);
  await signIn(page);
  await page.clock.install();
  await page.goto("/cases?refresh=30s");
  await expect(openCasesTable(page).locator("tbody tr").first()).toBeVisible();

  await page.keyboard.press("Control+k");
  await expect(page.getByPlaceholder("Type a command…")).toBeVisible();
  const before = requests.length;

  await page.clock.runFor(30_000);

  expect(requests).toHaveLength(before);
});

test("the header and filter controls share one rendered height", async ({
  page,
}) => {
  await openCases(page);

  for (const viewport of [VIEWPORTS.desktop, VIEWPORTS.tablet]) {
    await page.setViewportSize(viewport);

    const heights = Object.entries(await controlHeights(page));
    const [referenceName, referenceHeight] = heights[0];
    for (const [name, height] of heights.slice(1)) {
      expect(
        Math.abs(height - referenceHeight),
        `at ${viewport.width}px, ${name} is as tall as ${referenceName}`,
      ).toBeLessThanOrEqual(1);
    }
  }
});

test("the time range sits with the heading and lines up with the table", async ({
  page,
}) => {
  await page.setViewportSize(VIEWPORTS.desktop);
  const table = await openCases(page);

  const heading = await page
    .getByRole("heading", { name: "Cases" })
    .boundingBox();
  const range = await page
    .getByRole("button", { name: "Last 24 hours" })
    .boundingBox();
  const refresh = await page
    .getByRole("combobox", { name: "Refresh interval" })
    .boundingBox();
  const frame = await table.boundingBox();
  if (heading === null || range === null || refresh === null || frame === null) {
    throw new Error("a header or table element has no box");
  }

  expect(
    Math.abs(
      heading.y + heading.height / 2 - (range.y + range.height / 2),
    ),
    "the time range is on the heading's row",
  ).toBeLessThanOrEqual(1);
  expect(
    Math.abs(refresh.x + refresh.width - (frame.x + frame.width)),
    "the header actions end with the table frame",
  ).toBeLessThanOrEqual(1);
});

test("the selected scope is distinct and its text passes contrast", async ({
  page,
}) => {
  await signIn(page);

  for (const theme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: theme });
    await page.goto("/cases");
    await expect(openCasesTable(page).locator("tbody tr").first()).toBeVisible();
    const html = page.locator("html");
    if (theme === "dark") {
      await expect(html).toHaveClass(/dark/);
    } else {
      await expect(html).not.toHaveClass(/dark/);
    }

    const options = await readScopeColours(
      page.getByRole("radiogroup", { name: "Assignee scope" }),
    );
    const selected = options.find((option) => option.checked);
    if (selected === undefined) {
      throw new Error(`no scope option is selected in ${theme}`);
    }
    const selectedBackground = effectiveBackground(selected).map(Math.round);

    for (const option of options) {
      expect(
        contrastRatio(parseColour(option.text), effectiveBackground(option)),
        `${theme}: ${option.label} text meets 4.5:1`,
      ).toBeGreaterThanOrEqual(4.5);
      if (!option.checked) {
        expect(
          effectiveBackground(option).map(Math.round),
          `${theme}: the selected ${selected.label} differs from ${option.label}`,
        ).not.toEqual(selectedBackground);
      }
    }
  }
});

test("the queue does not scroll sideways at 390", async ({ page }) => {
  await page.setViewportSize(VIEWPORTS.phone);
  await openCases(page);

  await expectNoSideScroll(page);
});

test("the split keeps the timeline inside the detail pane", async ({ page }) => {
  const evidenceCase = seedCases("manyEvidence")[0];
  await storeSidebar(page, false);
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page);
  await page.goto(`/cases/${evidenceCase.number}?scope=all&view=timeline`);

  await expect(
    page.getByRole("region", { name: `Case #${evidenceCase.number}` }),
  ).toBeVisible();
  await expect(page.getByRole("list", { name: "Timeline" })).toBeVisible();

  const queue = await page.locator("[data-case-list]").boundingBox();
  const detail = await page.locator("[data-case-list] + div").boundingBox();
  if (queue === null || detail === null) {
    throw new Error("a split pane has no box");
  }
  expect(
    queue.x + queue.width,
    "the detail pane starts where the queue ends",
  ).toBeLessThanOrEqual(detail.x + 1);

  await expectNoSideScroll(page, "the split does not widen the document");
});

test("the split panes scroll on their own", async ({ page }) => {
  const evidenceCase = seedCases("manyEvidence")[0];
  await storeSidebar(page, false);
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page);
  await page.goto(`/cases/${evidenceCase.number}?scope=all&view=timeline`);
  await expect(page.getByRole("list", { name: "Timeline" })).toBeVisible();

  const queuePane = page.locator("[data-case-list]");
  const detailPane = page.locator("[data-case-list] + div");
  await queuePane.evaluate((element) => {
    element.scrollTop = 120;
  });
  const queueScroll = await queuePane.evaluate(
    (element) => element.scrollTop,
  );
  expect(queueScroll, "the queue pane scrolled").toBeGreaterThan(0);

  await detailPane.evaluate((element) => {
    element.scrollTop = element.scrollHeight;
  });
  await expect
    .poll(() => detailPane.evaluate((element) => element.scrollTop))
    .toBeGreaterThan(0);
  expect(
    await queuePane.evaluate((element) => element.scrollTop),
    "scrolling the detail leaves the queue where it was",
  ).toBe(queueScroll);
  await expect(page.getByRole("heading", { name: "Cases" })).toBeInViewport();
  expect(
    await page.locator("#main").evaluate((element) => element.scrollTop),
    "main does not scroll under the split",
  ).toBe(0);
});

test("the split shows on a laptop with the sidebar expanded", async ({
  page,
}) => {
  await storeSidebar(page, false);
  await page.setViewportSize(VIEWPORTS.desktop);
  const table = await openCases(page);
  await table.locator("tbody tr").first().focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: /^Case #/ })).toBeVisible();

  await expect(page.locator("[data-case-list]")).toBeVisible();
  await expect(page.locator("[data-case-list] + div")).toBeVisible();
  await expect(page.locator(".recharts-wrapper")).toHaveCount(0);
});

test("the split shows at 1280 with the sidebar collapsed", async ({ page }) => {
  await storeSidebar(page, true);
  await page.setViewportSize({ width: 1280, height: 800 });
  const table = await openCases(page);
  await table.locator("tbody tr").first().focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: /^Case #/ })).toBeVisible();

  await expect(page.locator("[data-case-list]")).toBeVisible();
});

test("the toolbar spans both panes and the panes end at the viewport", async ({
  page,
}) => {
  const evidenceCase = seedCases("manyEvidence")[0];
  await storeSidebar(page, false);
  await page.setViewportSize(VIEWPORTS.desktop);
  await signIn(page);
  await page.goto(`/cases/${evidenceCase.number}?scope=all&view=timeline`);
  await expect(page.getByRole("list", { name: "Timeline" })).toBeVisible();

  const heading = await page.getByRole("heading", { name: "Cases" }).boundingBox();
  const sort = await page.getByRole("combobox", { name: "Sort" }).boundingBox();
  const queue = await page.locator("[data-case-list]").boundingBox();
  const detail = await page.locator("[data-case-list] + div").boundingBox();
  const main = await page.locator("#main").boundingBox();
  if (heading === null || sort === null || queue === null || detail === null || main === null) {
    throw new Error("a toolbar or pane element has no box");
  }
  expect(heading.y + heading.height, "the heading is above the queue").toBeLessThan(queue.y);
  expect(sort.y + sort.height, "the sort is above the detail").toBeLessThan(detail.y);
  expect(
    Math.abs(sort.x + sort.width - (detail.x + detail.width)),
    "the toolbar ends with the detail pane",
  ).toBeLessThanOrEqual(1);

  const mainPaddingBottom = 24;
  for (const [name, pane] of [["queue", queue], ["detail", detail]] as const) {
    expect(
      Math.abs(pane.y + pane.height - (main.y + main.height - mainPaddingBottom)),
      `the ${name} pane ends at the bottom of main`,
    ).toBeLessThanOrEqual(1);
  }
  const mainOverflow = await page
    .locator("#main")
    .evaluate((element) => element.scrollHeight - element.clientHeight);
  expect(mainOverflow, "main has no scrollbar of its own").toBeLessThanOrEqual(0);
});

test("the selection bar stays above the split while the queue scrolls", async ({
  page,
}) => {
  await storeSidebar(page, false);
  await page.setViewportSize(VIEWPORTS.desktop);
  const table = await openCases(page);
  for (let index = 0; index < 3; index += 1) {
    await table
      .locator("tbody tr")
      .nth(index)
      .getByRole("checkbox", { name: /^Select case/ })
      .click();
  }
  await table.locator("tbody tr").first().focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: /^Case #/ })).toBeVisible();

  await page.locator("[data-case-list]").evaluate((element) => {
    element.scrollTop = element.scrollHeight;
  });
  await expect(
    page.getByRole("toolbar", { name: "Selected cases" }),
  ).toBeInViewport();
});

test("an open case fills the main area below the split width", async ({
  page,
}) => {
  const table = await openCases(page);
  const viewport = VIEWPORTS.tablet;
  await page.setViewportSize(viewport);

  const row = table.locator("tbody tr").first();
  await row.focus();
  const number = (await row.locator("td").nth(1).textContent())?.trim();
  if (number === undefined) {
    throw new Error("the first row has no case number");
  }
  await page.keyboard.press("Enter");
  await expect(
    page.getByRole("region", { name: `Case ${number}` }),
  ).toBeVisible();
  await expect(
    page.locator("[data-case-list]"),
    `at ${viewport.width}px the queue makes room for the case`,
  ).toBeHidden();

  const main = await page.locator("main").boundingBox();
  const pane = await page.locator("[data-case-list] + div").boundingBox();
  if (main === null || pane === null) {
    throw new Error("the main area or detail pane has no box");
  }
  expect(
    Math.abs(pane.width - (main.width - 48)),
    `at ${viewport.width}px the detail pane fills the main content width`,
  ).toBeLessThanOrEqual(2);

  await page.keyboard.press("Escape");
  await expect(page.locator("[data-case-list]")).toBeVisible();
  const focused = page.locator("tbody tr:focus");
  await expect(focused).toHaveCount(1);
  expect((await focused.locator("td").nth(1).textContent())?.trim()).toBe(
    number,
  );
});

test("a case opened by URL hides the queue and the chart without a warning", async ({
  page,
}) => {
  const target = seedCases("queue")[0];
  await page.setViewportSize(VIEWPORTS.tablet);
  await signIn(page);
  await page.goto(`/cases/${target.number}`);
  await expect(
    page.getByRole("region", { name: `Case #${target.number}` }),
  ).toBeVisible();
  await expect(
    page.locator("[data-case-list]"),
    "at the tablet width the queue makes room for the case",
  ).toBeHidden();
  await expect(page.locator(".recharts-wrapper")).toHaveCount(0);

  await page.keyboard.press("Escape");
  await expect(page.locator("[data-case-list]")).toBeVisible();
  await expect(page.locator(".recharts-wrapper")).toBeVisible();
});

test("the select-all checkbox shows a minus for a partial selection", async ({
  page,
}) => {
  const table = await openCases(page);

  for (let index = 0; index < 3; index += 1) {
    await table
      .locator("tbody tr")
      .nth(index)
      .getByRole("checkbox", { name: /^Select case/ })
      .click();
  }

  const selectAll = table.getByRole("checkbox", {
    name: "Select all on this page",
  });
  await expect(selectAll).toHaveAttribute("aria-checked", "mixed");
  await expect(selectAll.locator("svg"), "the check mark is hidden").toBeHidden();

  const minusWidth = await selectAll.evaluate(
    (element) => getComputedStyle(element, "::before").width,
  );
  expect(
    Number.parseFloat(minusWidth),
    "the select-all minus has a width",
  ).toBeGreaterThan(0);
});

test("the queue shows compact columns in the split and on a phone", async ({
  page,
}) => {
  await storeSidebar(page, false);
  await page.setViewportSize(VIEWPORTS.desktop);
  const table = await openCases(page);
  const header = (name: string) =>
    table.getByRole("columnheader", { name, exact: true });

  for (const name of ["Number", "Title", "Severity", "Assignee", "Last event", "Age"]) {
    await expect(header(name), `${name} without an open case`).toBeVisible();
  }

  await table.locator("tbody tr").first().focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: /^Case #/ })).toBeVisible();
  for (const name of ["Assignee", "Last event"]) {
    await expect(header(name), `${name} in the split`).toBeHidden();
  }
  for (const name of ["Number", "Title", "Severity", "Age"]) {
    await expect(header(name), `${name} in the split`).toBeVisible();
  }
  const row = table.locator("tbody tr").first();
  await expect(row).toHaveAttribute("aria-current", "true");

  await page.keyboard.press("Escape");
  await page.setViewportSize(VIEWPORTS.phone);
  for (const name of ["Assignee", "Last event"]) {
    await expect(header(name), `${name} on a phone`).toBeHidden();
  }
  await expectNoSideScroll(page);
});
