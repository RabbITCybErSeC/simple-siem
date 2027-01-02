// The documented API surface, from docs/api-spec.md and
// docs/auth-user-management.md. A request the console makes that matches no
// entry here is drift: the server may answer it, but the contract does not.
export const API_PREFIX = "/api/v1";

// The documented query parameters of each read route. A route with no list
// takes none.
const CASE_LIST_PARAMETERS = [
  "status",
  "scope",
  "assignee",
  "severity",
  "tag",
  "detection",
  "outcome",
  "q",
  "from",
  "to",
  "timeField",
  "sort",
  "cursor",
  "limit",
];
const CASE_COUNT_PARAMETERS = [
  "status",
  "assignee",
  "severity",
  "tag",
  "detection",
  "outcome",
  "q",
  "from",
  "to",
  "timeField",
];
const CASE_HISTOGRAM_PARAMETERS = [
  ...CASE_LIST_PARAMETERS,
  "interval",
  "splitBy",
];
const ALERT_PARAMETERS = [
  "status",
  "severity",
  "detection",
  "outcome",
  "q",
  "from",
  "to",
  "timeField",
  "sort",
  "cursor",
  "limit",
];
const ALERT_HISTOGRAM_PARAMETERS = [...ALERT_PARAMETERS, "interval", "splitBy"];
const CURSOR_PARAMETERS = ["cursor", "limit"];
const AUDIT_PARAMETERS = [
  "eventName",
  "eventCategory",
  "eventOutcome",
  "actorId",
  "action",
  "targetType",
  "targetId",
  "requestId",
  "traceId",
  "createdAfter",
  "createdBefore",
  "page",
  "pageSize",
];
const DIRECTORY_PARAMETERS = ["q", "ids", "limit"];

export interface DocumentedRoute {
  method: string;
  pattern: RegExp;
  parameters: readonly string[];
}

const ROUTES = [
  route("GET /auth/providers"),
  route("POST /auth/login"),
  route("POST /auth/password-reset"),
  route("POST /auth/logout"),
  route("GET /me"),
  route("PATCH /me"),
  route("POST /me/password"),
  route("GET /me/avatar"),
  route("PUT /me/avatar"),
  route("DELETE /me/avatar"),
  route("GET /me/sessions"),
  route("POST /me/sessions/:sessionId/revoke"),
  route("GET /me/login-history", ["page", "pageSize"]),

  route("GET /users", ["status", "page", "pageSize"]),
  route("POST /users"),
  route("GET /users/:userId"),
  route("PATCH /users/:userId"),
  route("PUT /users/:userId/on-call"),
  route("POST /users/:userId/disable"),
  route("POST /users/:userId/enable"),
  route("POST /users/:userId/password-reset"),
  route("POST /users/:userId/roles"),
  route("DELETE /users/:userId/roles/:role"),
  route("GET /roles"),
  route("GET /directory/users", DIRECTORY_PARAMETERS),

  route("GET /audit-events", AUDIT_PARAMETERS),
  route("GET /audit-events/:auditEventId"),
  route("POST /recovery/cases/:caseId"),
  route("POST /recovery/alerts/:alertId"),

  route("GET /access-policy"),
  route("POST /access-policy/preview"),
  route("POST /access-policy/apply"),
  route("POST /access-policy/activate"),
  route("POST /access-policy/historical-mappings/preview"),
  route("POST /access-policy/historical-mappings/apply"),

  route("GET /cases", CASE_LIST_PARAMETERS),
  route("GET /cases/counts", CASE_COUNT_PARAMETERS),
  route("GET /cases/histogram", CASE_HISTOGRAM_PARAMETERS),
  route("POST /cases/bulk-close"),
  route("GET /cases/:caseId"),
  route("PATCH /cases/:caseId"),
  route("POST /cases/:caseId/close"),
  route("GET /cases/:caseId/alerts", CURSOR_PARAMETERS),
  route("GET /cases/:caseId/timeline", ["kind", ...CURSOR_PARAMETERS]),

  route("GET /alerts", ALERT_PARAMETERS),
  route("GET /alerts/histogram", ALERT_HISTOGRAM_PARAMETERS),
  route("GET /alerts/:alertId"),
  route("GET /alerts/:alertId/occurrences", CURSOR_PARAMETERS),
  route("GET /alerts/:alertId/evidence", CURSOR_PARAMETERS),
  route("GET /alerts/:alertId/related"),

  route("GET /detections"),
  route("GET /detections/:detectionId"),
  route("GET /detections/:detectionId/runs", ["page", "pageSize"]),
  route("POST /detections/:detectionId/enable"),
  route("POST /detections/:detectionId/disable"),
];

function route(spec: string, parameters: readonly string[] = []): DocumentedRoute {
  const [method = "", path = ""] = spec.split(" ");
  return {
    method,
    pattern: new RegExp(
      `^${API_PREFIX}${path.replace(/:[^/]+/g, "[^/]+")}$`,
    ),
    parameters,
  };
}

export function findDocumentedRoute(
  method: string,
  path: string,
): DocumentedRoute | null {
  return (
    ROUTES.find(
      (candidate) =>
        candidate.method === method && candidate.pattern.test(path),
    ) ?? null
  );
}
