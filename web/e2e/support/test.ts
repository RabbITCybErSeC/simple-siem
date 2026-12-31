import { expect, test as base } from "@playwright/test";
import type {
  APIRequestContext,
  ConsoleMessage,
  Locator,
  Page,
  Route,
} from "@playwright/test";
import type { CaseDetail } from "../../src/features/cases/detail/types.ts";
import type { CaseStatus } from "../../src/features/cases/types.ts";
import { toSecondIso } from "../../src/features/cases/timeRange.ts";
import { ContractGuard, markInjectedFault } from "./api.ts";
import { API_PREFIX } from "./routes.ts";
import type { SeededCase } from "./seed.ts";

// Must match SIMPLE_SIEM_PUBLIC_URL=http://127.0.0.1:8090 in the Makefile
// e2e target; make cannot import this file.
export const APP_ORIGIN = "http://127.0.0.1:8090";

export const BROWSER_HEADERS = {
  "X-Requested-With": "simple-siem",
  Origin: APP_ORIGIN,
};

export const VIEWPORTS = {
  phone: { width: 390, height: 844 },
  tablet: { width: 1024, height: 900 },
  desktop: { width: 1440, height: 900 },
  wide: { width: 1600, height: 900 },
} as const;

const TEST_PASSWORD = "correct horse battery staple";

export const TEST_USERS = {
  admin: {
    email: "admin@example.test",
    displayName: "Ada Admin",
    password: TEST_PASSWORD,
  },
  analyst: {
    email: "analyst@example.test",
    displayName: "Alice Analyst",
    password: TEST_PASSWORD,
  },
  responder: {
    email: "responder@example.test",
    displayName: "Bob Responder",
    password: TEST_PASSWORD,
  },
  service: {
    email: "service@example.test",
    displayName: "Sam Service",
    password: TEST_PASSWORD,
  },
} as const;

export type TestRole = keyof typeof TEST_USERS;

// Signs in through the real API. A page's request context shares its cookie
// jar, so the browser keeps the HttpOnly session cookie; a setup context signs
// in directly.
export async function signIn(
  target: Page | APIRequestContext,
  role: TestRole = "analyst",
): Promise<void> {
  const request = "request" in target ? target.request : target;
  const user = TEST_USERS[role];
  const response = await request.post(`${API_PREFIX}/auth/login`, {
    headers: BROWSER_HEADERS,
    data: { email: user.email, password: user.password },
  });
  expect(response.status(), `sign in as ${user.email}`).toBe(200);
}

// Signs in and settles the default queue, so the shell, the tabs, and the
// table's first page are rendered before a state is measured.
export async function openCases(page: Page): Promise<Locator> {
  await signIn(page);
  await page.goto("/cases");
  const table = openCasesTable(page);
  await expect(table.locator("tbody tr[data-case-id]").first()).toBeVisible();
  return table;
}

export function openCasesTable(page: Page): Locator {
  return page.getByRole("table", { name: "Cases: Open, Mine" });
}

export function numberFromCell(text: string | null): number {
  const match = /^#(\d+)$/.exec((text ?? "").trim());
  if (match === null) {
    throw new Error(`not a case number cell: ${text ?? ""}`);
  }
  return Number(match[1]);
}

export async function firstRowNumber(table: Locator): Promise<number> {
  return numberFromCell(
    await table
      .locator("tbody tr")
      .first()
      .locator("td:nth-child(2)")
      .textContent(),
  );
}

export function rowForNumber(page: Page, number: number): Locator {
  return page
    .getByRole("cell", { name: `#${number}`, exact: true })
    .locator("..");
}

export interface CaseRowOptions {
  tab?: string;
  scope?: string;
}

const CASE_RANGE_PADDING_MILLISECONDS = 60 * 60 * 1000;

// Opens the queue on a range built around the seeded case's own time, so the
// row is on the first page instead of relying on a time of day.
export async function openCaseRow(
  page: Page,
  seededCase: SeededCase,
  options: CaseRowOptions = {},
): Promise<Locator> {
  const [row] = await openCaseRows(page, [seededCase], options);
  if (row === undefined) {
    throw new Error(`case #${seededCase.number} has no row`);
  }
  return row;
}

// Bulk actions need their rows in one view; the range spans every case's own
// time.
export async function openCaseRows(
  page: Page,
  seededCases: SeededCase[],
  { tab = "all", scope = "mine" }: CaseRowOptions = {},
): Promise<Locator[]> {
  if (seededCases.length === 0) {
    throw new Error("openCaseRows needs at least one case");
  }
  const times = seededCases.map((seededCase) => {
    const time = new Date(seededCase.lastEventAt).getTime();
    if (Number.isNaN(time)) {
      throw new Error(
        `case #${seededCase.number} has an invalid lastEventAt: ${seededCase.lastEventAt}`,
      );
    }
    return time;
  });
  const from = toSecondIso(
    new Date(Math.min(...times) - CASE_RANGE_PADDING_MILLISECONDS),
  );
  const to = toSecondIso(
    new Date(Math.max(...times) + CASE_RANGE_PADDING_MILLISECONDS),
  );
  const parameters = new URLSearchParams({ tab, scope, from, to });
  await page.goto(`/cases?${parameters.toString()}`);

  const rows = seededCases.map((seededCase) =>
    rowForNumber(page, seededCase.number),
  );
  for (const row of rows) {
    await expect(row).toBeVisible();
  }
  return rows;
}

export interface CaseState {
  version: number;
  status: CaseStatus;
}

export async function readCase(
  request: APIRequestContext,
  caseId: string,
): Promise<CaseState> {
  const response = await request.get(`${API_PREFIX}/cases/${caseId}`, {
    headers: BROWSER_HEADERS,
  });
  expect(response.status(), `read case ${caseId}`).toBe(200);
  const detail = (await response.json()) as CaseDetail;
  return { version: detail.version, status: detail.status };
}

export async function assignCase(
  request: APIRequestContext,
  caseId: string,
  assigneeId: string | null,
  version: number,
): Promise<CaseDetail> {
  const response = await request.patch(`${API_PREFIX}/cases/${caseId}`, {
    headers: BROWSER_HEADERS,
    data: { assigneeId, version },
  });
  expect(response.status(), `assign case ${caseId}`).toBe(200);
  return (await response.json()) as CaseDetail;
}

export async function closeCaseByApi(
  request: APIRequestContext,
  caseId: string,
  version: number,
  conclusion: string,
): Promise<CaseDetail> {
  const response = await request.post(`${API_PREFIX}/cases/${caseId}/close`, {
    headers: BROWSER_HEADERS,
    data: {
      outcome: "ACCEPTED",
      closureReason: "AUTHORIZED_ACTIVITY",
      conclusion,
      version,
    },
  });
  expect(response.status(), `close case ${caseId}`).toBe(200);
  return (await response.json()) as CaseDetail;
}

export async function settleTheme(
  page: Page,
  scheme: "light" | "dark",
): Promise<void> {
  const html = page.locator("html");
  if (scheme === "dark") {
    await expect(html).toHaveClass(/dark/);
  } else {
    await expect(html).not.toHaveClass(/dark/);
  }
  // Let the colour transition finish before measuring contrast.
  await page.waitForTimeout(250);
}

/** Picks an option of a Radix Select; its listbox renders in a portal on the page. */
export async function chooseOption(
  page: Page,
  combobox: Locator,
  optionName: string,
): Promise<void> {
  await combobox.click();
  await page.getByRole("option", { name: optionName, exact: true }).click();
}

export async function storeSidebar(
  page: Page,
  collapsed: boolean,
): Promise<void> {
  await page.addInitScript((isCollapsed) => {
    localStorage.setItem(
      "simple-siem.sidebar",
      isCollapsed ? "collapsed" : "expanded",
    );
  }, collapsed);
}

export type FaultResponse = { status: number; body: object } | "abort";

export interface FaultOptions {
  /** Requests to answer before the route is removed; the queue retries one 5xx. */
  times?: number;
}

// The only stub allowed in e2e: a server failure the real backend cannot be
// made to produce. It answers `times` requests with that method, then unroutes.
export async function injectFault(
  page: Page,
  method: string,
  path: string,
  response: FaultResponse,
  { times = 1 }: FaultOptions = {},
): Promise<void> {
  const url = new RegExp(`${escapeRegExp(path)}(?:\\?.*)?$`);
  let remaining = times;
  const handler = async (route: Route): Promise<void> => {
    if (remaining === 0 || route.request().method() !== method) {
      await route.fallback();
      return;
    }
    remaining -= 1;
    markInjectedFault(route.request());
    if (response === "abort") {
      await route.abort();
    } else {
      await route.fulfill({
        status: response.status,
        contentType: "application/json",
        body: JSON.stringify(response.body),
      });
    }
    if (remaining === 0) {
      await page.unroute(url, handler);
    }
  };
  await page.route(url, handler);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export async function expectNoSideScroll(
  page: Page,
  message = "the document is no wider than the viewport",
): Promise<void> {
  const { scrollWidth, innerWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(scrollWidth, message).toBeLessThanOrEqual(innerWidth);
}

export const BASE_CONTENT_SECURITY_POLICY =
  "default-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

const STYLE_NONCE_SUFFIX = /^; style-src 'self' 'nonce-[A-Za-z0-9_-]{22}'$/;
const FAILED_RESOURCE_MESSAGE = "Failed to load resource";

function isExpectedApiResourceFailure(message: ConsoleMessage): boolean {
  if (!message.text().startsWith(FAILED_RESOURCE_MESSAGE)) {
    return false;
  }
  const { url } = message.location();
  if (url === "") {
    return false;
  }
  try {
    return new URL(url, "http://127.0.0.1").pathname.startsWith(
      `${API_PREFIX}/`,
    );
  } catch {
    return false;
  }
}

type Fixtures = {
  api: ContractGuard;
  browserGuard: void;
};

export const test = base.extend<Fixtures>({
  api: [
    async ({ page }, use) => {
      const api = new ContractGuard(page);
      await use(api);
      // unrouteAll waits for in-flight injectFault handlers; afterwards the
      // guard's violations and the browser messages are complete.
      await page.unrouteAll({ behavior: "wait" });
      expect(api.violations, "API contract").toEqual([]);
    },
    { auto: true },
  ],
  browserGuard: [
    async ({ page }, use) => {
      const browserMessages: string[] = [];
      const documentPolicies: string[] = [];

      page.on("console", (message) => {
        if (message.type() !== "error" && message.type() !== "warning") {
          return;
        }
        if (isExpectedApiResourceFailure(message)) {
          return;
        }
        browserMessages.push(`${message.type()}: ${message.text()}`);
      });
      page.on("pageerror", (error) => {
        browserMessages.push(`pageerror: ${error.message}`);
      });
      page.on("response", (response) => {
        if (response.request().resourceType() === "document") {
          documentPolicies.push(
            response.headers()["content-security-policy"] ?? "",
          );
        }
      });

      await use();

      // A test that only uses page.request loads no document, so there is no
      // policy to check.
      if (documentPolicies.length > 0) {
        const firstDocumentPolicy = documentPolicies[0] ?? "";
        const policyRemainder = firstDocumentPolicy.slice(
          BASE_CONTENT_SECURITY_POLICY.length,
        );
        expect(
          firstDocumentPolicy.startsWith(BASE_CONTENT_SECURITY_POLICY),
          `first document Content-Security-Policy: ${firstDocumentPolicy}`,
        ).toBe(true);
        expect(
          STYLE_NONCE_SUFFIX.test(policyRemainder),
          `first document Content-Security-Policy style suffix: ${policyRemainder}`,
        ).toBe(true);
      }
      expect(browserMessages, "browser console").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };
