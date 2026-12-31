import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { QueryClient } from "@tanstack/react-query";
import { apiRequest, get } from "../../api/client";
import type { User } from "../../api/types";
import type {
  CreateUserRequest,
  RoleListResponse,
  UserListResponse,
} from "./types";

export const adminQueryKey = ["admin"] as const;
const USERS_QUERY_KEY = [...adminQueryKey, "users"] as const;
const ROLES_QUERY_KEY = [...adminQueryKey, "roles"] as const;
const ME_QUERY_KEY = ["me"] as const;

function userDetailKey(userId: string) {
  return [...USERS_QUERY_KEY, "detail", userId] as const;
}

// shortcut: the user list loads only its first page; add paging controls once
// the API spec documents GET /users page and pageSize query parameters.
export function useUsersList() {
  return useQuery({
    queryKey: [...USERS_QUERY_KEY, "list"],
    queryFn: () => get<UserListResponse>("/users"),
  });
}

export function useUserDetail(userId: string | undefined) {
  return useQuery({
    queryKey: [...USERS_QUERY_KEY, "detail", userId],
    queryFn: () => get<User>(`/users/${userId}`),
    enabled: userId !== undefined,
  });
}

export function useRoles() {
  return useQuery({
    queryKey: ROLES_QUERY_KEY,
    queryFn: () => get<RoleListResponse>("/roles"),
  });
}

export function useCreateUser() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (request: CreateUserRequest) =>
      apiRequest<User>("POST", "/users", request),
    onSuccess: (created) => {
      queryClient.setQueryData(userDetailKey(created.id), created);
      void queryClient.invalidateQueries({
        queryKey: [...USERS_QUERY_KEY, "list"],
      });
    },
  });
}

export function useAssignRole() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ userId, role }: { userId: string; role: string }) =>
      apiRequest<User>("POST", `/users/${userId}/roles`, { role }),
    onSuccess: (updated) => storeUpdatedUser(queryClient, updated),
  });
}

export function useRemoveRole() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ userId, role }: { userId: string; role: string }) =>
      apiRequest<User>(
        "DELETE",
        `/users/${userId}/roles/${encodeURIComponent(role)}`,
      ),
    onSuccess: (updated) => storeUpdatedUser(queryClient, updated),
  });
}

export function useSetUserStatus() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({
      userId,
      action,
      version,
    }: {
      userId: string;
      action: "disable" | "enable";
      version: number;
    }) => apiRequest<User>("POST", `/users/${userId}/${action}`, { version }),
    onSuccess: (updated) => storeUpdatedUser(queryClient, updated),
  });
}

function storeUpdatedUser(queryClient: QueryClient, updated: User) {
  queryClient.setQueryData(userDetailKey(updated.id), updated);
  queryClient.setQueriesData<UserListResponse>(
    { queryKey: [...USERS_QUERY_KEY, "list"] },
    (current) =>
      current === undefined
        ? current
        : {
            ...current,
            data: current.data.map((item) =>
              item.id === updated.id ? updated : item,
            ),
          },
  );
  // A role change can alter the signed-in administrator's own permissions.
  void queryClient.invalidateQueries({ queryKey: ME_QUERY_KEY });
}
