import {
  useInfiniteQuery,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import type { QueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, get, isClientError } from "../../api/client";
import type {
  CaseCounts,
  CaseHistogram,
  CaseListResponse,
  CaseQueueState,
  CaseSummary,
} from "./types";
import { countsParams, histogramParams, listParams } from "./urlState";

const CASES_PATH = "/cases";

/** The prefix of every cached queue page; detail mutations merge into them. */
export const casesListPrefix = ["cases", "list"] as const;
/** The prefix of the refresh tick's latest-first-page cache. */
export const casesLatestPrefix = ["cases", "latest"] as const;

export function useCaseList(state: CaseQueueState) {
  const queryClient = useQueryClient();
  const parameters = listParams(state).toString();
  // A cursor can expire between Load more clicks; the contract says the
  // client then restarts from the first page (contract A6). Reset once per
  // failing cursor: a second failure must surface instead of looping.
  const attemptedCursor = useRef<string | null>(null);
  const resetFailure = useRef<string | null>(null);

  const query = useInfiniteQuery({
    queryKey: listQueryKey(parameters),
    queryFn: async ({ pageParam }) => {
      attemptedCursor.current = pageParam;
      const page = await get<CaseListResponse>(
        casePagePath(parameters, pageParam),
      );
      if (pageParam !== null) {
        resetFailure.current = null;
      }
      return page;
    },
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) =>
      lastPage.pagination.nextCursor ?? undefined,
    retry: (count, error) => !isClientError(error) && count < 1,
  });

  useEffect(() => {
    const cursor = attemptedCursor.current;
    if (cursor === null || !isCursorError(query.error)) {
      return;
    }
    const failure = `${parameters}|${cursor}`;
    if (resetFailure.current === failure) {
      return;
    }
    resetFailure.current = failure;
    void queryClient.resetQueries({
      queryKey: listQueryKey(parameters),
      exact: true,
    });
  }, [query.error, queryClient, parameters]);

  return query;
}

export function useCaseCounts(state: CaseQueueState) {
  const parameters = countsParams(state).toString();

  return useQuery({
    queryKey: ["cases", "counts", parameters],
    queryFn: () => get<CaseCounts>(`${CASES_PATH}/counts?${parameters}`),
  });
}

export function useCaseHistogram(state: CaseQueueState, enabled: boolean) {
  const parameters = histogramParams(state).toString();

  return useQuery({
    queryKey: ["cases", "histogram", parameters],
    queryFn: () => get<CaseHistogram>(`${CASES_PATH}/histogram?${parameters}`),
    enabled,
  });
}

/** The first page as the server has it now, without touching the visible rows. */
export function fetchLatestFirstPage(
  queryClient: QueryClient,
  state: CaseQueueState,
): Promise<CaseListResponse> {
  const parameters = listParams(state).toString();

  return queryClient.fetchQuery({
    queryKey: [...casesLatestPrefix, parameters],
    queryFn: () => get<CaseListResponse>(`${CASES_PATH}?${parameters}`),
    staleTime: 0,
  });
}

/** Server and browser clocks drift a little; a row this close is still new. */
const CLOCK_SKEW_MILLISECONDS = 2000;

/**
 * Counts rows whose case id is new, or whose version or activity differs from
 * the loaded row. System writes (new evidence, recurrence linking) move only
 * `lastActivityAt`; analysts' writes move `version` too (contract D1). Both are
 * compared for inequality, because a lower version is still a change.
 *
 * An id missing from the snapshot is new only when its activity is later than
 * the snapshot load: a row that merely moved up from page 2 after the analyst
 * closed cases on page 1 has older activity and is not news.
 */
export function countNewOrUpdated(
  snapshot: CaseSummary[],
  latest: CaseSummary[],
  snapshotLoadedAt: number,
): number {
  const loaded = new Map(snapshot.map((item) => [item.id, item]));
  const newSince = snapshotLoadedAt - CLOCK_SKEW_MILLISECONDS;

  return latest.filter((item) => {
    const previous = loaded.get(item.id);
    if (previous === undefined) {
      return Date.parse(item.lastActivityAt) > newSince;
    }
    return (
      item.version !== previous.version ||
      item.lastActivityAt !== previous.lastActivityAt
    );
  }).length;
}

function listQueryKey(parameters: string) {
  return [...casesListPrefix, parameters] as const;
}

function casePagePath(parameters: string, cursor: string | null): string {
  if (cursor === null) {
    return `${CASES_PATH}?${parameters}`;
  }
  const search = new URLSearchParams(parameters);
  search.set("cursor", cursor);
  return `${CASES_PATH}?${search.toString()}`;
}

function isCursorError(error: Error | null): boolean {
  return (
    error instanceof ApiError &&
    error.status === 400 &&
    error.code === "VALIDATION_ERROR"
  );
}
