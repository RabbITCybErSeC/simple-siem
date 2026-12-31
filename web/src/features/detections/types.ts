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
