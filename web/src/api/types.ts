/** `NETWORK_ERROR` is client-only: the API never sends it. */
export type ErrorCode =
  | "AUTHENTICATION_REQUIRED"
  | "FORBIDDEN"
  | "NOT_FOUND"
  | "VALIDATION_ERROR"
  | "VERSION_CONFLICT"
  | "STATE_CONFLICT"
  | "RATE_LIMITED"
  | "AUDIT_UNAVAILABLE"
  | "INTERNAL_ERROR"
  | "NETWORK_ERROR";

export interface ErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

export interface CursorPagination {
  limit: number;
  nextCursor: string | null;
}

export interface CursorListResponse<T> {
  data: T[];
  pagination: CursorPagination;
}

export type Role =
  | "ADMIN"
  | "GLOBAL_AUDITOR"
  | "SECURITY_ENGINEER"
  | "ANALYST"
  | "READ_ONLY"
  | "SERVICE"
  | (string & {});

export interface RoleGrant {
  accessTag: string;
  permissions: string[];
}

export type UserStatus = "ACTIVE" | "DISABLED" | "INVITED";

export interface User {
  id: string;
  email: string;
  displayName: string;
  status: UserStatus;
  onCall: boolean;
  roles: Role[];
  createdAt: string;
  updatedAt: string;
  version: number;
}

/** `/me` adds the caller's effective permissions and their own photo timestamp. */
export interface MeResponse extends User {
  permissions: string[];
  avatarUpdatedAt: string | null;
}

export interface PagePagination {
  page: number;
  pageSize: number;
  totalItems: number;
  totalPages: number;
}

export interface SessionInfo {
  id: string;
  createdAt: string;
  lastUsedAt: string;
  idleExpiresAt: string;
  absoluteExpiresAt: string;
  clientIp: string | null;
  userAgent: string;
  authProvider: string;
  current: boolean;
}

export interface LoginHistoryEntry {
  id: string;
  createdAt: string;
  outcome: "SUCCESS" | "FAILED";
  clientIp: string | null;
  userAgent: string | null;
}

export interface LoginHistoryResponse {
  data: LoginHistoryEntry[];
  pagination: PagePagination;
}

export interface LoginRequest {
  email: string;
  password: string;
}

/** Browser logins receive the session cookie, so there is no token in the body. */
export interface LoginResponse {
  expiresAt: string;
  user: Pick<User, "id" | "email" | "displayName" | "roles">;
}
