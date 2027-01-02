import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type InfiniteData,
  type QueryClient,
} from "@tanstack/react-query";
import { apiRequest } from "../../../api/client";
import {
  caseScopedGet,
  caseScopedMutation,
  casesListPrefix,
} from "../queries";
import type { CaseListResponse, CaseSummary } from "../types";
import type {
  AlertSummary,
  AssignCaseVariables,
  BulkCloseRequest,
  BulkCloseResponse,
  CaseAlertsResponse,
  CaseDetail,
  CaseTimelineResponse,
  CloseCaseVariables,
} from "./types";

const PAGE_LIMIT = 50;
const ALL_ALERTS_PAGE_LIMIT = 100;

export interface BulkCloseVariables {
  request: BulkCloseRequest;
  /** Case numbers by id, for the per-case detail cache keys. */
  caseNumbers: Record<string, number>;
}

/** One cache key per case number for the detail and the actions on it. */
export function caseQueryKey(caseNumber: number) {
  return ["case", caseNumber] as const;
}

export function useCaseDetail(caseNumber: number) {
  const queryClient = useQueryClient();
  return useQuery({
    queryKey: caseQueryKey(caseNumber),
    queryFn: () =>
      caseScopedGet<CaseDetail>(queryClient, `/cases/${caseNumber}`),
  });
}

export function useAssignCase() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ caseId, request }: AssignCaseVariables) =>
      caseScopedMutation(queryClient, () =>
        apiRequest<CaseDetail>("PATCH", `/cases/${caseId}`, request),
      ),
    onSuccess: (detail, variables) => {
      queryClient.setQueryData(caseQueryKey(variables.caseNumber), detail);
      replaceQueueRow(queryClient, caseSummaryOf(detail));
      void queryClient.invalidateQueries({ queryKey: ["cases", "counts"] });
      void queryClient.invalidateQueries({ queryKey: ["cases", "histogram"] });
      void queryClient.invalidateQueries({
        queryKey: ["case", variables.caseId, "timeline"],
      });
    },
  });
}

export function useCaseAlerts(caseId: string) {
  const queryClient = useQueryClient();
  return useInfiniteQuery({
    queryKey: caseAlertsQueryKey(caseId),
    queryFn: ({ pageParam }) =>
      caseScopedGet<CaseAlertsResponse>(
        queryClient,
        pagePath(`/cases/${caseId}/alerts`, pageParam),
      ),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.pagination.nextCursor ?? undefined,
  });
}

/**
 * Every alert of a case for the close dialog's per-alert overrides: the
 * dialog needs the whole set, so pages are followed until the cursor ends.
 */
export function useAllCaseAlerts(caseId: string | undefined, enabled: boolean) {
  const queryClient = useQueryClient();
  return useQuery({
    queryKey: caseAllAlertsQueryKey(caseId),
    queryFn: () =>
      fetchAllAlerts(queryClient, caseId as string),
    enabled: enabled && caseId !== undefined,
  });
}

export function useCloseCase() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ caseId, request }: CloseCaseVariables) =>
      caseScopedMutation(queryClient, () =>
        apiRequest<CaseDetail>("POST", `/cases/${caseId}/close`, request),
      ),
    onSuccess: (detail, variables) => {
      queryClient.setQueryData(caseQueryKey(variables.caseNumber), detail);
      replaceQueueRow(queryClient, caseSummaryOf(detail));
      void queryClient.invalidateQueries({ queryKey: ["cases", "counts"] });
      void queryClient.invalidateQueries({ queryKey: ["cases", "histogram"] });
      void queryClient.invalidateQueries({
        queryKey: ["case", variables.caseId, "alerts"],
      });
      void queryClient.invalidateQueries({
        queryKey: ["case", variables.caseId, "timeline"],
      });
    },
  });
}

export function useBulkCloseCases() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ request }: BulkCloseVariables) =>
      caseScopedMutation(queryClient, () =>
        apiRequest<BulkCloseResponse>("POST", "/cases/bulk-close", request),
      ),
    onSuccess: (response, { caseNumbers }) => {
      // One cache write for the whole response: a returned summary is what the
      // server holds now (updated for CLOSED, current for a conflict). A result
      // without a summary leaves its row untouched.
      const updated = new Map<string, CaseSummary>();
      for (const result of response.results) {
        if (result.case !== null) {
          updated.set(result.caseId, result.case);
        }
      }
      updateQueuePages(queryClient, (item) => updated.get(item.id) ?? item);

      void queryClient.invalidateQueries({ queryKey: ["cases", "counts"] });
      void queryClient.invalidateQueries({ queryKey: ["cases", "histogram"] });
      for (const result of response.results) {
        if (result.status === "NOT_FOUND" || result.status === "FORBIDDEN") {
          continue;
        }
        const id = result.caseId;
        void queryClient.invalidateQueries({
          queryKey: ["case", id, "alerts"],
        });
        void queryClient.invalidateQueries({
          queryKey: ["case", id, "timeline"],
        });
        const caseNumber = caseNumbers[id];
        if (caseNumber !== undefined) {
          // The summary is not the detail, so an open detail still refetches.
          void queryClient.invalidateQueries({
            queryKey: ["case", caseNumber],
          });
        }
      }
    },
  });
}

export function useCaseTimeline(caseId: string, kind?: "ACTIVITY") {
  const queryClient = useQueryClient();
  return useInfiniteQuery({
    queryKey: caseTimelineQueryKey(caseId, kind),
    queryFn: ({ pageParam }) => {
      const parameters = new URLSearchParams({ limit: String(PAGE_LIMIT) });
      if (kind !== undefined) {
        parameters.set("kind", kind);
      }
      if (pageParam !== null) {
        parameters.set("cursor", pageParam);
      }
      return caseScopedGet<CaseTimelineResponse>(
        queryClient,
        `/cases/${caseId}/timeline?${parameters.toString()}`,
      );
    },
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.pagination.nextCursor ?? undefined,
  });
}

/** The newest cached version of every row on the loaded list pages. */
export function cachedCaseVersions(
  queryClient: QueryClient,
): Map<string, number> {
  const versions = new Map<string, number>();
  const remember = (row: CaseSummary) => {
    versions.set(row.id, Math.max(versions.get(row.id) ?? 0, row.version));
  };

  const pages = queryClient.getQueriesData<InfiniteData<CaseListResponse>>({
    queryKey: casesListPrefix,
  });
  for (const [, data] of pages) {
    for (const page of data?.pages ?? []) {
      for (const row of page.data) {
        remember(row);
      }
    }
  }

  return versions;
}

function replaceQueueRow(queryClient: QueryClient, summary: CaseSummary) {
  updateQueuePages(queryClient, (item) =>
    item.id === summary.id ? summary : item,
  );
}

function updateQueuePages(
  queryClient: QueryClient,
  update: (item: CaseSummary) => CaseSummary,
) {
  queryClient.setQueriesData<InfiniteData<CaseListResponse>>(
    { queryKey: casesListPrefix },
    (data) =>
      data === undefined
        ? data
        : {
            ...data,
            pages: data.pages.map((page) => ({
              ...page,
              data: page.data.map(update),
            })),
          },
  );
}

function caseSummaryOf(detail: CaseDetail): CaseSummary {
  return {
    id: detail.id,
    caseNumber: detail.caseNumber,
    title: detail.title,
    status: detail.status,
    severity: detail.severity,
    outcome: detail.outcome,
    closureReason: detail.closureReason,
    assignee: detail.assignee,
    firstEventAt: detail.firstEventAt,
    lastEventAt: detail.lastEventAt,
    createdAt: detail.createdAt,
    lastActivityAt: detail.lastActivityAt,
    closedAt: detail.closedAt,
    version: detail.version,
  };
}

function caseAlertsQueryKey(caseId: string) {
  return ["case", caseId, "alerts"] as const;
}

function caseAllAlertsQueryKey(caseId: string | undefined) {
  return ["case", caseId, "alerts", "all"] as const;
}

async function fetchAllAlerts(
  queryClient: QueryClient,
  caseId: string,
): Promise<AlertSummary[]> {
  const alerts: AlertSummary[] = [];
  const seenCursors = new Set<string>();
  let cursor: string | null = null;

  do {
    const page: CaseAlertsResponse = await caseScopedGet<CaseAlertsResponse>(
      queryClient,
      pagePath(`/cases/${caseId}/alerts`, cursor, ALL_ALERTS_PAGE_LIMIT),
    );
    alerts.push(...page.data);
    cursor = page.pagination.nextCursor;
    if (cursor !== null) {
      if (seenCursors.has(cursor)) {
        throw new Error("The alert list cursor did not advance.");
      }
      seenCursors.add(cursor);
    }
  } while (cursor !== null);

  return alerts;
}

function caseTimelineQueryKey(caseId: string, kind: "ACTIVITY" | undefined) {
  return ["case", caseId, "timeline", kind ?? "all"] as const;
}

function pagePath(
  base: string,
  cursor: string | null,
  limit = PAGE_LIMIT,
): string {
  const parameters = new URLSearchParams({ limit: String(limit) });
  if (cursor !== null) {
    parameters.set("cursor", cursor);
  }
  return `${base}?${parameters.toString()}`;
}
