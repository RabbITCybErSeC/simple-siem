import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiRequest, get, getBlob, post } from "../../api/client";
import type {
  LoginHistoryResponse,
  MeResponse,
  SessionInfo,
} from "../../api/types";
import { ME_QUERY_KEY } from "../auth/session";

const PROFILE_QUERY_KEY = ["me", "profile"] as const;
const SESSIONS_QUERY_KEY = ["me", "sessions"] as const;

function setCurrentUser(
  queryClient: ReturnType<typeof useQueryClient>,
  user: MeResponse,
) {
  queryClient.setQueryData(PROFILE_QUERY_KEY, user);
  queryClient.setQueryData(ME_QUERY_KEY, user);
}

export interface UpdateProfileVariables {
  displayName: string;
  version: number;
}

export interface ChangePasswordVariables {
  currentPassword: string;
  newPassword: string;
}

export function useProfile() {
  return useQuery({
    queryKey: PROFILE_QUERY_KEY,
    queryFn: () => get<MeResponse>("/me"),
  });
}

export function useUpdateProfile() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (variables: UpdateProfileVariables) =>
      apiRequest<MeResponse>("PATCH", "/me", variables),
    onSuccess: (user) => {
      setCurrentUser(queryClient, user);
    },
  });
}

export function useAvatar(updatedAt: string | null | undefined) {
  return useQuery({
    queryKey: ["me", "avatar", updatedAt],
    queryFn: async () => blobToDataUrl(await getBlob("/me/avatar")),
    enabled: Boolean(updatedAt),
    retry: false,
    placeholderData: updatedAt ? (previous) => previous : undefined,
  });
}

export function useUploadAvatar() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (image: string) =>
      apiRequest<MeResponse>("PUT", "/me/avatar", { image }),
    onSuccess: (user) => {
      setCurrentUser(queryClient, user);
    },
  });
}

export function useRemoveAvatar() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => apiRequest<void>("DELETE", "/me/avatar"),
    onSuccess: () => {
      const clearAvatar = (current: MeResponse | undefined) =>
        current === undefined ? current : { ...current, avatarUpdatedAt: null };
      queryClient.setQueryData<MeResponse | undefined>(
        PROFILE_QUERY_KEY,
        clearAvatar,
      );
      queryClient.setQueryData<MeResponse | undefined>(ME_QUERY_KEY, clearAvatar);
    },
  });
}

export function useSessions() {
  return useQuery({
    queryKey: SESSIONS_QUERY_KEY,
    queryFn: () => get<{ data: SessionInfo[] }>("/me/sessions"),
  });
}

export function useRevokeSession() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (sessionId: string) =>
      post<void>(`/me/sessions/${encodeURIComponent(sessionId)}/revoke`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: SESSIONS_QUERY_KEY });
    },
  });
}

export function useChangePassword() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (variables: ChangePasswordVariables) =>
      post<void>("/me/password", variables),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: SESSIONS_QUERY_KEY });
    },
  });
}

export function useLoginHistory(page: number, pageSize: number) {
  return useQuery({
    queryKey: ["me", "login-history", page, pageSize],
    queryFn: () =>
      get<LoginHistoryResponse>(
        `/me/login-history?page=${page}&pageSize=${pageSize}`,
      ),
    placeholderData: (previous) => previous,
  });
}

async function blobToDataUrl(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return `data:${blob.type || "image/png"};base64,${btoa(binary)}`;
}
