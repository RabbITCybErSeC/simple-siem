import {
  useInfiniteQuery,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import type { InfiniteData, QueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useSyncExternalStore } from "react";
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

/** A request that started before a permission change resolved late. */
export class CaseAccessLostError extends Error {
  constructor() {
    super("Case access changed");
    this.name = "CaseAccessLostError";
  }
}

export interface CaseAccessState {
  queue: number;
  detail: number;
  alert: number;
}

type CaseAccessScope = keyof CaseAccessState;

// Each loss invalidates requests that could have observed the affected data.
const invalidatedScopes: Record<CaseAccessScope, readonly CaseAccessScope[]> = {
  alert: ["alert"],
  detail: ["detail", "alert"],
  queue: ["queue", "detail", "alert"],
};

let caseAccessState: CaseAccessState = { queue: 0, detail: 0, alert: 0 };
const caseAccessListeners = new Set<() => void>();

function subscribeCaseAccess(listener: () => void): () => void {
  caseAccessListeners.add(listener);
  return () => {
    caseAccessListeners.delete(listener);
  };
}

function caseAccessSnapshot(): CaseAccessState {
  return caseAccessState;
}

export function useCaseAccessState(): CaseAccessState {
  return useSyncExternalStore(
    subscribeCaseAccess,
    caseAccessSnapshot,
    caseAccessSnapshot,
  );
}

export function isCaseAccessLoss(error: unknown): boolean {
  return (
    error instanceof ApiError && (error.status === 403 || error.status === 404)
  );
}

function removeInactiveCaseQueries(
  queryClient: QueryClient,
  scope: CaseAccessScope,
): void {
  for (const query of queryClient.getQueryCache().getAll()) {
    const key = query.queryKey;
    if (key[0] !== "cases" && key[0] !== "case") {
      continue;
    }
    if (scope === "alert") {
      // Alert loss keeps the readable case detail and queue caches, and
      // clears every alert or timeline entry even while it has observers.
      if (key[0] === "cases" || key.length <= 2) {
        continue;
      }
      if (query.getObserversCount() > 0) {
        // Removing an observed query makes its active hooks refetch at once.
        query.reset();
        continue;
      }
      queryClient.removeQueries({ queryKey: key, exact: true });
      continue;
    }
    if (query.getObserversCount() > 0) {
      continue;
    }
    queryClient.removeQueries({ queryKey: key, exact: true });
  }
}

/**
 * Marks case data as lost after a permission failure and drops inactive cached
 * copies. Active components hide their old data through the scope generation.
 */
export function clearCaseData(
  queryClient: QueryClient,
  scope: CaseAccessScope,
): void {
  const next = { ...caseAccessState };
  for (const invalidated of invalidatedScopes[scope]) {
    next[invalidated] += 1;
  }
  caseAccessState = next;
  for (const listener of caseAccessListeners) {
    listener();
  }
  removeInactiveCaseQueries(queryClient, scope);
}

function requestAccessScope(path: string): CaseAccessScope {
  if (path.includes("/alerts") || path.includes("/timeline")) {
    return "alert";
  }
  if (
    path.startsWith("/cases?") ||
    path.startsWith("/cases/counts") ||
    path.startsWith("/cases/histogram")
  ) {
    return "queue";
  }
  return "detail";
}

function handleCaseAccessFailure(
  queryClient: QueryClient,
  path: string,
  status: number,
): void {
  const scope = requestAccessScope(path);
  if (scope === "alert") {
    clearCaseData(queryClient, status === 404 ? "detail" : "alert");
    return;
  }
  if (scope === "detail" && status !== 403) {
    clearCaseData(queryClient, "detail");
    return;
  }
  clearCaseData(queryClient, "queue");
}

export async function caseScopedGet<T>(
  queryClient: QueryClient,
  path: string,
): Promise<T> {
  const scope = requestAccessScope(path);
  const epoch = caseAccessState[scope];
  try {
    const result = await get<T>(path);
    if (epoch !== caseAccessState[scope]) {
      throw new CaseAccessLostError();
    }
    return result;
  } catch (error) {
    if (
      error instanceof ApiError &&
      (error.status === 403 || error.status === 404)
    ) {
      handleCaseAccessFailure(queryClient, path, error.status);
    }
    throw error;
  }
}

export async function caseScopedMutation<T>(
  queryClient: QueryClient,
  perform: () => Promise<T>,
): Promise<T> {
  const epoch = caseAccessState.detail;
  try {
    const result = await perform();
    if (epoch !== caseAccessState.detail) {
      throw new CaseAccessLostError();
    }
    return result;
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) {
      clearCaseData(queryClient, "detail");
    }
    throw error;
  }
}

export function dropUnavailableQueueRows(
  queryClient: QueryClient,
  state: CaseQueueState,
  latest: CaseListResponse,
  hasNewOrUpdated: boolean,
): void {
  const parameters = listParams(state).toString();
  const visibleIds = new Set(latest.data.map((item) => item.id));
  const complete = latest.pagination.nextCursor === null;
  queryClient.setQueryData<InfiniteData<CaseListResponse>>(
    listQueryKey(parameters),
    (data) => {
      if (data === undefined) {
        return data;
      }
      const pages: CaseListResponse[] = [];
      const pageParams: unknown[] = [];
      let changed = false;
      data.pages.forEach((page, index) => {
        let kept = page.data;
        if (complete) {
          kept = page.data.filter((item) => visibleIds.has(item.id));
        } else if (index === 0) {
          if (hasNewOrUpdated) {
            // A partial refresh can push tail rows onto page 2. A missing row
            // before a visible one is a removal; rows after the last visible
            // row may just have moved past the first page.
            let lastVisibleIndex = -1;
            page.data.forEach((row, rowIndex) => {
              if (visibleIds.has(row.id)) {
                lastVisibleIndex = rowIndex;
              }
            });
            kept = page.data.filter(
              (row, rowIndex) =>
                visibleIds.has(row.id) || rowIndex > lastVisibleIndex,
            );
          } else {
            kept = page.data.filter((item) => visibleIds.has(item.id));
          }
        }
        if (kept.length !== page.data.length) {
          changed = true;
        }
        if (index > 0 && kept.length === 0) {
          return;
        }
        pages.push(
          kept.length === page.data.length ? page : { ...page, data: kept },
        );
        pageParams.push(data.pageParams[index]);
      });
      if (!changed) {
        return data;
      }
      return { ...data, pages, pageParams };
    },
  );
}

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
      const page = await caseScopedGet<CaseListResponse>(
        queryClient,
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
  const queryClient = useQueryClient();

  return useQuery({
    queryKey: ["cases", "counts", parameters],
    queryFn: () =>
      caseScopedGet<CaseCounts>(
        queryClient,
        `${CASES_PATH}/counts?${parameters}`,
      ),
  });
}

export function useCaseHistogram(state: CaseQueueState, enabled: boolean) {
  const parameters = histogramParams(state).toString();
  const queryClient = useQueryClient();

  return useQuery({
    queryKey: ["cases", "histogram", parameters],
    queryFn: () =>
      caseScopedGet<CaseHistogram>(
        queryClient,
        `${CASES_PATH}/histogram?${parameters}`,
      ),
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
    queryFn: () =>
      caseScopedGet<CaseListResponse>(
        queryClient,
        `${CASES_PATH}?${parameters}`,
      ),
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
