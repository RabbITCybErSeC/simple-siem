import type { Page, Request, Response } from "@playwright/test";
import { API_PREFIX, findDocumentedRoute } from "./routes.ts";

// injectFault is the only allowed source of a 5xx; the guard must tell its
// requests apart from a real server regression.
const injectedFaults = new WeakSet<Request>();

/** Marks a request whose response injectFault answered. */
export function markInjectedFault(request: Request): void {
  injectedFaults.add(request);
}

function isApiPath(path: string): boolean {
  return path === API_PREFIX || path.startsWith(`${API_PREFIX}/`);
}

// Every API request is observed so the client's half of the contract is
// checked: the required header, no Authorization header, a JSON body type,
// a documented route, and only its documented query parameters. Every API
// response is observed too: an unplanned 5xx is a failure, not a missing panel.
export class ContractGuard {
  readonly violations: string[] = [];

  constructor(page: Page) {
    page.on("request", (request) => this.recordContractViolations(request));
    page.on("response", (response) => this.recordServerFailure(response));
  }

  private recordContractViolations(request: Request): void {
    const path = new URL(request.url()).pathname;
    if (!isApiPath(path)) {
      return;
    }
    const method = request.method();
    const headers = request.headers();
    if (headers["x-requested-with"] !== "simple-siem") {
      this.violations.push(`${method} ${path}: missing x-requested-with header`);
    }
    if (headers["authorization"] !== undefined) {
      this.violations.push(
        `${method} ${path}: unexpected authorization header`,
      );
    }
    if (
      request.postData() !== null &&
      !(headers["content-type"] ?? "").startsWith("application/json")
    ) {
      this.violations.push(
        `${method} ${path}: content-type must be application/json`,
      );
    }
    const route = findDocumentedRoute(method, path);
    if (route === null) {
      this.violations.push(`${method} ${path}: undocumented route`);
      return;
    }
    const query = new URL(request.url()).searchParams;
    for (const name of new Set(query.keys())) {
      if (!route.parameters.includes(name)) {
        this.violations.push(
          `${method} ${path}: unknown query parameter ${name}`,
        );
      }
    }
  }

  private recordServerFailure(response: Response): void {
    if (response.status() < 500) {
      return;
    }
    const request = response.request();
    const path = new URL(response.url()).pathname;
    if (!isApiPath(path) || injectedFaults.has(request)) {
      return;
    }
    this.violations.push(
      `${request.method()} ${path}: server error ${response.status()}`,
    );
  }
}
