import type { User } from "../../api/types";

export interface RoleDefinition {
  name: string;
  description: string;
  permissions: string[];
}

export interface RoleListResponse {
  data: RoleDefinition[];
}

export interface UserPagination {
  page: number;
  pageSize: number;
  totalItems: number;
  totalPages: number;
}

export interface UserListResponse {
  data: User[];
  pagination: UserPagination;
}

export interface CreateUserRequest {
  email: string;
  displayName: string;
  roles?: string[];
}
