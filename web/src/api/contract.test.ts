import { describe, expect, it } from "vitest";
import caseAlertsContract from "./contract/case-alerts.json";
import caseDetailContract from "./contract/case-detail.json";
import caseTimelineContract from "./contract/case-timeline.json";
import casesBulkCloseContract from "./contract/cases-bulk-close.json";
import casesCountsContract from "./contract/cases-counts.json";
import casesHistogramContract from "./contract/cases-histogram.json";
import casesListContract from "./contract/cases-list.json";
import errorContract from "./contract/error.json";
import loginContract from "./contract/login.json";
import meContract from "./contract/me.json";
import type {
  CaseCounts,
  CaseHistogram,
  CaseListResponse,
} from "../features/cases/types";
import type {
  BulkCloseResponse,
  CaseAlertsResponse,
  CaseDetail,
  CaseTimelineResponse,
} from "../features/cases/detail/types";
import type { ErrorEnvelope, LoginResponse, MeResponse } from "./types";

// JSON imports widen string literals, so Role and UserStatus values cannot be
// checked against their unions here; the Go handler owns those values. The
// mapped shape still fails the build on a missing or renamed field.
type JsonShape<T> = T extends string
  ? string
  : T extends number
    ? number
    : T extends boolean
      ? boolean
      : T extends readonly (infer Item)[]
        ? JsonShape<Item>[]
        : T extends object
          ? { [Key in keyof T]: JsonShape<T[Key]> }
          : T;

const login = loginContract satisfies JsonShape<LoginResponse>;
const user = meContract satisfies JsonShape<MeResponse>;
const error = errorContract satisfies JsonShape<ErrorEnvelope>;
const casesList = casesListContract satisfies JsonShape<CaseListResponse>;
const casesCounts = casesCountsContract satisfies JsonShape<CaseCounts>;
const casesHistogram =
  casesHistogramContract satisfies JsonShape<CaseHistogram>;
const caseDetail = caseDetailContract satisfies JsonShape<CaseDetail>;
const caseAlerts = caseAlertsContract satisfies JsonShape<CaseAlertsResponse>;
const caseTimeline =
  caseTimelineContract satisfies JsonShape<CaseTimelineResponse>;
const casesBulkClose =
  casesBulkCloseContract satisfies JsonShape<BulkCloseResponse>;

const CASE_SUMMARY_KEYS = [
  "id",
  "caseNumber",
  "title",
  "status",
  "severity",
  "outcome",
  "closureReason",
  "assignee",
  "firstEventAt",
  "lastEventAt",
  "createdAt",
  "lastActivityAt",
  "closedAt",
  "version",
];

function expectKeys(value: object, keys: string[]): void {
  expect(Object.keys(value).sort()).toEqual([...keys].sort());
}

describe("API contract files", () => {
  it("login.json has exactly the LoginResponse keys", () => {
    expectKeys(login, ["expiresAt", "user"]);
    expectKeys(login.user, ["id", "email", "displayName", "roles"]);
  });

  it("me.json has exactly the MeResponse keys", () => {
    expectKeys(user, [
      "id",
      "email",
      "displayName",
      "status",
      "onCall",
      "roles",
      "createdAt",
      "updatedAt",
      "version",
      "permissions",
      "avatarUpdatedAt",
    ]);
  });

  it("error.json has exactly the ErrorEnvelope keys", () => {
    expectKeys(error, ["error"]);
    expectKeys(error.error, ["code", "message"]);
  });

  it("cases-list.json has exactly the CaseListResponse keys", () => {
    expectKeys(casesList, ["data", "pagination"]);
    expectKeys(casesList.pagination, ["limit", "nextCursor"]);
    expect(casesList.data.length).toBeGreaterThan(0);
    for (const item of casesList.data) {
      expectKeys(item, CASE_SUMMARY_KEYS);
      if (item.assignee !== null) {
        expectKeys(item.assignee, ["id", "displayName"]);
      }
    }
  });

  it("cases-counts.json has exactly the CaseCounts keys", () => {
    expectKeys(casesCounts, ["status", "scope", "cap"]);
    expectKeys(casesCounts.status, ["OPEN", "IN_PROGRESS", "CLOSED", "ALL"]);
    expectKeys(casesCounts.scope, ["mine", "unassigned", "all"]);
  });

  it("cases-histogram.json has exactly the CaseHistogram keys", () => {
    expectKeys(casesHistogram, ["interval", "buckets"]);
    expect(casesHistogram.buckets.length).toBeGreaterThan(0);
    for (const bucket of casesHistogram.buckets) {
      expectKeys(bucket, ["start", "counts"]);
      expectKeys(bucket.counts, ["HIGH", "MEDIUM", "LOW"]);
    }
  });

  it("case-detail.json has exactly the CaseDetail keys", () => {
    expectKeys(caseDetail, [
      ...CASE_SUMMARY_KEYS,
      "closedBy",
      "conclusion",
      "alertCount",
      "linkedCases",
      "mergedInto",
    ]);
    expect(caseDetail.assignee).not.toBeNull();
    expectKeys(caseDetail.assignee!, ["id", "displayName"]);
    expect(caseDetail.closedBy).not.toBeNull();
    expectKeys(caseDetail.closedBy!, ["id", "displayName"]);
  });

  it("case-alerts.json has exactly the CaseAlertsResponse keys", () => {
    expectKeys(caseAlerts, ["data", "pagination"]);
    expectKeys(caseAlerts.pagination, ["limit", "nextCursor"]);
    expect(caseAlerts.data.length).toBeGreaterThan(0);
    for (const alert of caseAlerts.data) {
      expectKeys(alert, [
        "id",
        "title",
        "severity",
        "status",
        "detectionId",
        "detectionVersion",
        "evidenceCount",
        "occurrenceCount",
        "firstEventAt",
        "lastEventAt",
        "outcome",
        "closureReason",
      ]);
    }
  });

  it("case-timeline.json has exactly the CaseTimelineResponse keys", () => {
    expectKeys(caseTimeline, ["data", "pagination"]);
    expectKeys(caseTimeline.pagination, ["limit", "nextCursor"]);
    const evidence = caseTimeline.data.filter(
      (entry) => entry.kind === "EVIDENCE",
    );
    const activity = caseTimeline.data.filter(
      (entry) => entry.kind === "ACTIVITY",
    );
    expect(evidence.length).toBeGreaterThan(0);
    expect(activity.length).toBeGreaterThan(0);
    for (const entry of evidence) {
      expectKeys(entry, ["id", "kind", "at", "alertId", "sourceId", "ocsf"]);
    }
    for (const entry of activity) {
      expectKeys(entry, ["id", "kind", "at", "actor", "action", "details"]);
    }
  });

  it("cases-bulk-close.json has exactly the BulkCloseResponse keys", () => {
    expectKeys(casesBulkClose, ["results"]);
    expect(casesBulkClose.results.length).toBeGreaterThan(0);
    for (const result of casesBulkClose.results) {
      expectKeys(result, ["caseId", "status", "case"]);
      expect(result.case).not.toBeNull();
      expectKeys(result.case!, CASE_SUMMARY_KEYS);
    }
  });
});
