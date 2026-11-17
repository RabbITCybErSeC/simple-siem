import { expect, test as base } from "@playwright/test";
import type {
  APIRequestContext,
  ConsoleMessage,
  Locator,
  Page,
  Route,
} from "@playwright/test";
import { ContractGuard } from "./api.ts";
import { API_PREFIX } from "./routes.ts";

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
// table are rendered before a state is measured.
export async function openCases(page: Page): Promise<Locator> {
  await signIn(page);
  await page.goto("/cases");
  const table = page.getByRole("table", { name: "Cases: Open, Mine" });
  await expect(table.locator("tbody tr")).toHaveCount(50);
  return table;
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

// The only stub allowed in e2e: a server failure the real backend cannot be
// made to produce. It answers one request with that method, then unroutes.
export async function injectFault(
  page: Page,
  method: string,
  path: string,
  response: FaultResponse,
): Promise<void> {
  const url = new RegExp(`${escapeRegExp(path)}(?:\\?.*)?$`);
  let fired = false;
  const handler = async (route: Route): Promise<void> => {
    if (fired || route.request().method() !== method) {
      await route.fallback();
      return;
    }
    fired = true;
    if (response === "abort") {
      await route.abort();
    } else {
      await route.fulfill({
        status: response.status,
        contentType: "application/json",
        body: JSON.stringify(response.body),
      });
    }
    await page.unroute(url, handler);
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
  caseFixture: boolean;
};

export const test = base.extend<Fixtures>({
  caseFixture: [true, { option: true }],
  api: [
    async ({ page, caseFixture }, use) => {
      const api = new ContractGuard(page, caseFixture);
      await api.install();
      await use(api);
      // A route handler can still be fetching /me when the test ends; let it
      // finish while the context is open, then check what it recorded.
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
