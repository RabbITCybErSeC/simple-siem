import type { Page } from "@playwright/test";
import {
  APP_ORIGIN,
  BROWSER_HEADERS,
  expect,
  injectFault,
  signIn,
  test,
} from "./support/test.ts";

test("an expected API 401 does not fail the test", async ({ page }) => {
  await page.goto("/");
  const status = await page.evaluate(async (headers) => {
    const response = await fetch("/api/v1/me", { headers });
    return response.status;
  }, BROWSER_HEADERS);
  expect(status, "server response").toBe(401);
});

test("the server refuses a cookie request without the required header", async ({
  page,
}) => {
  await page.goto("/login");
  await signIn(page);
  const response = await page.request.post("/api/v1/auth/logout", {
    headers: { Origin: APP_ORIGIN },
  });
  expect(response.status()).toBe(403);
  const body = (await response.json()) as { error: { code: string } };
  expect(body.error.code).toBe("FORBIDDEN");

  const stillSignedIn = await page.request.get("/api/v1/me", {
    headers: BROWSER_HEADERS,
  });
  expect(stillSignedIn.status(), "session after the refused logout").toBe(200);
});

test("a case request without the session cookie is refused", async ({
  page,
}) => {
  await signIn(page);
  await page.goto("/cases");
  await page.context().clearCookies();

  const status = await page.evaluate(async (headers) => {
    const response = await fetch("/api/v1/cases", { headers });
    return response.status;
  }, BROWSER_HEADERS);
  expect(status, "case response without a session").toBe(401);
});

test.describe("the contract guard", () => {
  const violations: {
    name: string;
    expected: string;
    send: (page: Page) => Promise<void>;
  }[] = [
    {
      name: "an undocumented route the server answers with 404",
      expected: "GET /api/v1/unknown: undocumented route",
      send: async (page) => {
        const status = await page.evaluate(async (headers) => {
          const response = await fetch("/api/v1/unknown", { headers });
          return response.status;
        }, BROWSER_HEADERS);
        expect(status, "server status").toBe(404);
      },
    },
    {
      name: "an Authorization header on an API request",
      expected: "GET /api/v1/me: unexpected authorization header",
      send: async (page) => {
        await page.evaluate(async (headers) => {
          await fetch("/api/v1/me", {
            headers: { ...headers, Authorization: "Bearer x" },
          });
        }, BROWSER_HEADERS);
      },
    },
    {
      name: "a POST body that is not JSON",
      expected: "POST /api/v1/auth/login: content-type must be application/json",
      send: async (page) => {
        await page.evaluate(async (headers) => {
          await fetch("/api/v1/auth/login", {
            method: "POST",
            headers,
            body: "not json",
          });
        }, BROWSER_HEADERS);
      },
    },
    {
      name: "a POST without the required header",
      expected: "POST /api/v1/auth/logout: missing x-requested-with header",
      send: async (page) => {
        await signIn(page);
        const status = await page.evaluate(async () => {
          const response = await fetch("/api/v1/auth/logout", {
            method: "POST",
          });
          return response.status;
        });
        expect(status, "server status").toBe(403);
      },
    },
    {
      name: "an unknown case query parameter",
      expected: "GET /api/v1/cases: unknown query parameter bogus",
      send: async (page) => {
        await page.evaluate(async (headers) => {
          await fetch("/api/v1/cases?bogus=1", { headers });
        }, BROWSER_HEADERS);
      },
    },
    {
      name: "an unknown case detail query parameter",
      expected: "GET /api/v1/cases/312: unknown query parameter bogus",
      send: async (page) => {
        await page.evaluate(async (headers) => {
          await fetch("/api/v1/cases/312?bogus=1", { headers });
        }, BROWSER_HEADERS);
      },
    },
  ];

  test("records each documented violation", async ({ page, api }) => {
    for (const { name, expected, send } of violations) {
      await page.goto("/");
      await send(page);
      expect(api.violations, name).toContain(expected);
      api.violations.splice(0);
    }
  });

  test("records an unplanned 5xx response", async ({ page, api }) => {
    await page.goto("/");
    // Deliberately not injectFault: the guard must fail a 5xx it did not mark.
    await page.route(/\/api\/v1\/cases\/counts(?:\?.*)?$/, (route) =>
      route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({
          error: { code: "INTERNAL_ERROR", message: "boom" },
        }),
      }),
    );

    const status = await page.evaluate(async (headers) => {
      const response = await fetch("/api/v1/cases/counts", { headers });
      return response.status;
    }, BROWSER_HEADERS);
    expect(status, "server status").toBe(500);
    expect(api.violations).toContain(
      "GET /api/v1/cases/counts: server error 500",
    );
    api.violations.splice(0);
  });

  test("injects one 500 and lets a concurrent request reach the server", async ({
    page,
  }) => {
    await page.goto("/");
    await signIn(page);
    await injectFault(page, "GET", "/api/v1/cases/counts", {
      status: 500,
      body: { error: { code: "INTERNAL_ERROR", message: "Injected fault" } },
    });

    const statuses = await page.evaluate(async (headers) => {
      const responses = await Promise.all([
        fetch("/api/v1/cases/counts", { headers }),
        fetch("/api/v1/cases/counts", { headers }),
      ]);
      return responses
        .map((response) => response.status)
        .sort((left, right) => left - right);
    }, BROWSER_HEADERS);
    expect(statuses, "injected and real status").toEqual([200, 500]);
  });
});
