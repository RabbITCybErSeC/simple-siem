export type ScopedAction =
  | "case:read"
  | "alert:read"
  | "case:write"
  | "case:close"
  | "case:merge";

export interface TagGrants {
  accessTag: string;
  permissions: ScopedAction[];
}

export interface PolicyRole {
  name: string;
  grants: TagGrants[];
}

export interface PolicyDocument {
  version: 1;
  roles: PolicyRole[];
}

export interface PolicySnapshot {
  state: "PREVIEW" | "ACTIVE";
  revision: number;
  updatedAt: string;
  updatedBy: string | null;
  activatedAt: string | null;
  activatedBy: string | null;
  activationFingerprint: string | null;
  policy: PolicyDocument;
  yaml: string;
  activationPreview: ActivationPreview;
}

export interface AlertInventoryEntry {
  detectionId: string;
  detectionVersion: string;
  classification: string;
  tags: string[];
  count: number;
}

export interface CaseInventoryEntry {
  detectionId: string;
  classification: string;
  tags: string[];
  count: number;
}

export interface ActivationPreview {
  revision: number;
  fingerprint: string;
  inventory: {
    alerts: AlertInventoryEntry[];
    cases: CaseInventoryEntry[];
  };
  unresolvedAlerts: number;
  unresolvedCases: number;
  affectedAccounts: AffectedAccount[];
}

export interface AffectedAccount {
  userId: string;
  displayName: string;
  roles: string[];
  deniedActions: string[];
}

export interface PolicyGrant {
  role: string;
  accessTag: string;
  permission: ScopedAction;
}

export interface PolicyDiff {
  addedRoles: string[];
  removedRoles: string[];
  addedGrants: PolicyGrant[];
  removedGrants: PolicyGrant[];
}

export interface PolicyAccountImpact {
  userId: string;
  displayName: string;
  roles: string[];
  addedGrants: PolicyGrant[];
  removedGrants: PolicyGrant[];
}

export interface PolicyPreview {
  status: "applicable" | "unchanged" | "stale";
  revision: number;
  expectedRevision: number;
  proposed: PolicyDocument;
  yaml: string;
  diff: PolicyDiff;
  affectedAccounts: PolicyAccountImpact[];
  fingerprint: string;
}

export interface PolicyDraftRequest {
  expectedRevision: number;
  yaml?: string;
  policy?: PolicyDocument;
}

export interface PolicyApplyRequest extends PolicyDraftRequest {
  previewFingerprint: string;
}

export interface ActivationRequest {
  expectedRevision: number;
  previewFingerprint: string;
  confirmAccessLoss: boolean;
  confirmWritersUpgraded: boolean;
}

export interface HistoricalMappingRule {
  detectionId: string;
  detectionVersion: string;
  accessTags: string[];
}

export interface HistoricalMappingEntry {
  detectionId: string;
  detectionVersion: string;
  accessTags: string[];
  unresolvedAlerts: number;
  unresolvedCases: number;
  excludedAlerts: number;
}

export interface HistoricalMappingPreview {
  state: "PREVIEW" | "ACTIVE";
  revision: number;
  fingerprint: string;
  rules: HistoricalMappingEntry[];
  uncoveredAlerts: number;
  resolvableCases: number;
  remainingUnresolvedCases: number;
}

export interface HistoricalMappingApplyRequest {
  expectedRevision: number;
  previewFingerprint: string;
  rules: HistoricalMappingRule[];
  confirmClassification: boolean;
}

export interface HistoricalMappingAppliedRule {
  detectionId: string;
  detectionVersion: string;
  accessTags: string[];
  classifiedAlerts: number;
}

export interface HistoricalMappingApplyResult {
  replayed: boolean;
  classifiedAlerts: number;
  rules: HistoricalMappingAppliedRule[];
  snapshot: PolicySnapshot;
}

export type PolicySource =
  | { kind: "policy"; policy: PolicyDocument }
  | { kind: "yaml"; yaml: string };
