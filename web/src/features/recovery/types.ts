export type RecoveryResource = "CASE" | "ALERT";

export interface RecoveredCase {
  id: string;
  caseNumber: number;
  title: string;
  status: string;
  severity: string;
  outcome: string | null;
  closureReason: string | null;
  firstEventAt: string;
  lastEventAt: string;
  createdAt: string;
  lastActivityAt: string;
  closedAt: string | null;
  version: number;
  accessClassification: string;
  accessTags: string[];
}

export interface RecoveredAlert {
  id: string;
  title: string;
  severity: string;
  status: string;
  detectionId: string;
  detectionVersion: string;
  evidenceCount: number;
  occurrenceCount: number;
  firstEventAt: string;
  lastEventAt: string;
  createdAt: string;
  accessClassification: string;
  accessTags: string[];
}

export interface RecoveryRead {
  resourceType: RecoveryResource;
  case?: RecoveredCase;
  alert?: RecoveredAlert;
}

export interface RecoveryVariables {
  resource: RecoveryResource;
  identifier: string;
  reason: string;
}
