import type { Page, Request } from "@playwright/test";
import { API_PREFIX, findDocumentedRoute } from "./routes.ts";

// Every API request is observed so the client's half of the contract is
// checked: the required header, no Authorization header, a JSON body type,
// a documented route, and only its documented query parameters.
export class ContractGuard {
  private readonly page: Page;

  readonly violations: string[] = [];

  constructor(page: Page) {
    this.page = page;
  }

  install(): void {
    this.page.on("request", (request) => this.observe(request));
  }

  private observe(request: Request): void {
    const path = new URL(request.url()).pathname;
    if (path !== API_PREFIX && !path.startsWith(`${API_PREFIX}/`)) {
      return;
    }
    this.recordContractViolations(request, request.method(), path);
  }

  private recordContractViolations(
    request: Request,
    method: string,
    path: string,
  ): void {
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
}
