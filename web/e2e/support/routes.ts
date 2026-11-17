// The documented API surface, from docs/api-spec.md and
// docs/auth-user-management.md. A request the console makes that matches no
// entry here is drift: the server may answer it, but the contract does not.
export const API_PREFIX = "/api/v1";

interface DocumentedRoute {
  method: string;
  pattern: RegExp;
}

const ROUTES = [
  "GET /auth/providers",
  "POST /auth/login",
  "POST /auth/password-reset",
  "POST /auth/logout",
  "GET /me",
  "POST /me/password",
  "GET /me/sessions",
  "POST /me/sessions/:sessionId/revoke",

  "GET /users",
  "POST /users",
  "GET /users/:userId",
  "PATCH /users/:userId",
  "PUT /users/:userId/on-call",
  "POST /users/:userId/disable",
  "POST /users/:userId/enable",
  "POST /users/:userId/password-reset",
  "POST /users/:userId/roles",
  "DELETE /users/:userId/roles/:role",
  "GET /roles",
  "GET /directory/users",

  "GET /audit-events",
  "GET /audit-events/:auditEventId",

  "GET /cases",
  "GET /cases/counts",
  "GET /cases/histogram",
  "POST /cases/bulk-close",
  "GET /cases/:caseId",
  "PATCH /cases/:caseId",
  "POST /cases/:caseId/close",
  "GET /cases/:caseId/alerts",
  "GET /cases/:caseId/timeline",

  "GET /alerts",
  "GET /alerts/histogram",
  "GET /alerts/:alertId",
  "GET /alerts/:alertId/occurrences",
  "GET /alerts/:alertId/evidence",
  "GET /alerts/:alertId/related",
].map(parseRoute);

function parseRoute(spec: string): DocumentedRoute {
  const [method = "", path = ""] = spec.split(" ");
  return {
    method,
    pattern: new RegExp(
      `^${API_PREFIX}${path.replace(/:[^/]+/g, "[^/]+")}$`,
    ),
  };
}

export function isDocumentedRoute(method: string, path: string): boolean {
  return ROUTES.some(
    (route) => route.method === method && route.pattern.test(path),
  );
}
