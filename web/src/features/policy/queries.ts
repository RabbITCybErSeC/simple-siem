import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { QueryClient } from "@tanstack/react-query";
import { apiRequest, get } from "../../api/client";
import type {
  ActivationRequest,
  HistoricalMappingApplyRequest,
  HistoricalMappingApplyResult,
  HistoricalMappingPreview,
  HistoricalMappingRule,
  PolicyApplyRequest,
  PolicyDraftRequest,
  PolicyPreview,
  PolicySnapshot,
} from "./types";

export const policyQueryKey = ["access-policy"] as const;
const ADMIN_ROLES_QUERY_KEY = ["admin", "roles"] as const;
const ME_QUERY_KEY = ["me"] as const;

export function usePolicySnapshot(enabled = true) {
  return useQuery({
    queryKey: policyQueryKey,
    queryFn: () => get<PolicySnapshot>("/access-policy"),
    enabled,
  });
}

export function usePreviewPolicy() {
  return useMutation({
    mutationFn: (request: PolicyDraftRequest) =>
      apiRequest<PolicyPreview>("POST", "/access-policy/preview", request),
  });
}

export function useApplyPolicy() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (request: PolicyApplyRequest) =>
      apiRequest<PolicySnapshot>("POST", "/access-policy/apply", request),
    onSuccess: (snapshot) => storePolicySnapshot(queryClient, snapshot),
  });
}

export function useActivatePolicy() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (request: ActivationRequest) =>
      apiRequest<PolicySnapshot>("POST", "/access-policy/activate", request),
    onSuccess: (snapshot) => storePolicySnapshot(queryClient, snapshot),
  });
}

export function useHistoricalMappingPreview() {
  return useMutation({
    mutationFn: (rules: HistoricalMappingRule[]) =>
      apiRequest<HistoricalMappingPreview>(
        "POST",
        "/access-policy/historical-mappings/preview",
        { rules },
      ),
  });
}

export function useApplyHistoricalMapping() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (request: HistoricalMappingApplyRequest) =>
      apiRequest<HistoricalMappingApplyResult>(
        "POST",
        "/access-policy/historical-mappings/apply",
        request,
      ),
    onSuccess: (result) => storePolicySnapshot(queryClient, result.snapshot),
  });
}

function storePolicySnapshot(
  queryClient: QueryClient,
  snapshot: PolicySnapshot,
) {
  queryClient.setQueryData(policyQueryKey, snapshot);
  // Custom-role permissions and grants can change effective access for any
  // signed-in session, including the administrator's own.
  void queryClient.invalidateQueries({ queryKey: ADMIN_ROLES_QUERY_KEY });
  void queryClient.invalidateQueries({ queryKey: ME_QUERY_KEY });
}
