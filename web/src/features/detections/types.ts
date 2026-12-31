export type DetectionStatus =
  | "ENABLED"
  | "SHADOW"
  | "DISABLED"
  | "AUTO_DISABLED"
  | "MISSING";

export type DetectionHealth =
  | "OK"
  | "WAITING_FOR_INPUT"
  | "FAILING"
  | "LAGGING";

export type DetectionRunStatus =
  | "OK"
  | "PARTIAL_INPUT"
  | "FAILED"
  | "TIMED_OUT"
  | "BUDGET_EXCEEDED"
  | "CANCELED"
  | "SKIPPED";

export type DetectionSeverity = "HIGH" | "MEDIUM" | "LOW";

export interface DetectionSchedule {
  every: string | null;
  window: string;
}

export interface DetectionInput {
  dataset: string;
  watermark: string | null;
}

export interface DetectionRunSummary {
  id: string;
  status: DetectionRunStatus;
  mode: "ENABLED" | "SHADOW";
  trigger: "SCHEDULED" | "MANUAL";
  proposals: number;
  durationMs: number;
  startedAt: string;
  finishedAt: string;
}

export interface DetectionAlerting {
  mode: string;
  coalesceWindow: string;
  maxAlertSpan: string;
}

export interface DetectionItem {
  id: string;
  name: string;
  description: string;
  owner: string;
  severity: DetectionSeverity;
  tags: string[];
  status: DetectionStatus;
  health: DetectionHealth;
  activeVersion: string;
  schedule: DetectionSchedule;
  inputs: DetectionInput[];
  inactiveReason: string | null;
  running: boolean;
  version: number;
  consecutiveFailures: number;
  windowWatermark: string | null;
  lastRun: DetectionRunSummary | null;
  alerting: DetectionAlerting;
  riskDescription: string;
  analystSteps: string[];
  accessTags: string[];
}

export interface DetectionListResponse {
  data: DetectionItem[];
}

export interface DetectionHistoryItem {
  id: string;
  status: DetectionRunStatus;
  mode: "ENABLED" | "SHADOW";
  trigger: "SCHEDULED" | "MANUAL";
  windowStart: string;
  windowEnd: string;
  revision: number;
  rowsRead: number;
  proposals: number;
  alertsCreated: number;
  alertsMerged: number;
  proposalsDeduplicated: number;
  durationMs: number;
  startedAt: string;
  finishedAt: string;
  error: string | null;
}

export interface DetectionHistoryResponse {
  data: DetectionHistoryItem[];
  pagination: {
    page: number;
    pageSize: number;
    totalItems: number;
    totalPages: number;
  };
}

export type DetectionMode = "ENABLED" | "SHADOW" | "DISABLED";

export interface DetectionRuntimeResponse {
  id: string;
  status: DetectionStatus;
  reason: string | null;
  version: number;
  changedAt: string;
}
