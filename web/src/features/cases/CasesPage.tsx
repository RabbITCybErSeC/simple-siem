import { useQueryClient } from "@tanstack/react-query";
import { RefreshCwIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useLocation, useNavigate, useParams, useSearchParams } from "react-router";
import { ApiError } from "../../api/client";
import { Button } from "../../components/ui/button";
import { Label } from "../../components/ui/label";
import { Badge } from "../../components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../../components/ui/tabs";
import { NotFoundPage } from "../shell/AppShell";
import { hasOpenOverlay, isTextEntryTarget } from "../shell/shortcuts";
import { useTimeZone } from "../shell/timeZone";
import { hasPermission, useCurrentUser } from "../auth/session";
import { CaseTable } from "./CaseTable";
import {
  CaseActionAlert,
  CaseDetail,
  describeAssignFailure,
} from "./detail/CaseDetail";
import type {
  CaseActionFailure,
  CaseDetail as CaseDetailData,
} from "./detail/types";
import { BulkCloseDialog } from "./detail/BulkCloseDialog";
import { caseQueryKey, useAssignCase } from "./detail/queries";
import { TimeRangePicker } from "./TimeRangePicker";
import { rangeLabel, timeFieldLabel } from "./timeRange";
import { TrendChart } from "./TrendChart";
import {
  countNewOrUpdated,
  dropUnavailableQueueRows,
  fetchLatestFirstPage,
  useCaseAccessState,
  useCaseCounts,
  useCaseHistogram,
  useCaseList,
} from "./queries";
import type {
  CaseCounts,
  CaseDetailLayout,
  CaseDetailView,
  CaseQueueState,
  CaseScope,
  CaseSort,
  CaseSummary,
  CaseTab,
  CaseTableHandle,
  RefreshInterval,
  TimeRange,
} from "./types";
import {
  caseDetailPath,
  caseDetailSearch,
  caseQueuePath,
  caseQueueSearch,
  countsParams,
  defaultCaseDetailState,
  histogramParams,
  parseCaseDetailState,
  parseCaseNumber,
  parseCaseQueueState,
  refreshMilliseconds,
  usesTimeRange,
} from "./urlState";

const TAB_OPTIONS: { value: CaseTab; label: string }[] = [
  { value: "open", label: "Open" },
  { value: "in_progress", label: "In progress" },
  { value: "closed", label: "Closed" },
  { value: "all", label: "All" },
];

const SCOPE_OPTIONS: { value: CaseScope; label: string }[] = [
  { value: "mine", label: "Mine" },
  { value: "unassigned", label: "Unassigned" },
  { value: "all", label: "All" },
];

const MAX_BULK_CLOSE = 100;

const STATUS_KEYS: Record<CaseTab, keyof CaseCounts["status"]> = {
  open: "OPEN",
  in_progress: "IN_PROGRESS",
  closed: "CLOSED",
  all: "ALL",
};

const SORT_OPTIONS: { value: CaseSort; label: string }[] = [
  { value: "lastEventAt:desc", label: "Last event (newest first)" },
  { value: "createdAt:asc", label: "Oldest waiting first" },
];

const REFRESH_OPTIONS: { value: RefreshInterval; label: string }[] = [
  { value: "off", label: "Auto-refresh off" },
  { value: "10s", label: "10 seconds" },
  { value: "30s", label: "30 seconds" },
  { value: "1m", label: "1 minute" },
  { value: "5m", label: "5 minutes" },
];

interface CaseSelection {
  filterKey: string;
  ids: ReadonlySet<string>;
  bulkCloseOpen: boolean;
}

/** The loaded first page and the moment it was read, for the refresh diff. */
interface QueueSnapshot {
  rows: CaseSummary[];
  loadedAt: number;
}

interface CaseQueuePageProps {
  caseNumber: number | undefined;
}

interface RefreshStatus {
  viewKey: string;
  checkedAt: number;
  failed: boolean;
}

interface PendingChangesState {
  viewKey: string;
  count: number;
  failed: boolean;
}

interface ZoomOrigin {
  range: TimeRange;
}

const SLOW_FEEDBACK_MILLISECONDS = 200;

/**
 * The route wrapper: an invalid case number is a page that does not exist,
 * before the queue starts loading anything.
 */
export function CasesPage() {
  const { caseNumber: caseNumberParameter } = useParams();
  const caseNumber = parseCaseNumber(caseNumberParameter);

  if (caseNumberParameter !== undefined && caseNumber === undefined) {
    return <NotFoundPage />;
  }

  return <CaseQueuePage caseNumber={caseNumber} />;
}

function CaseQueuePage({ caseNumber }: CaseQueuePageProps) {
  const [searchParams, setSearchParams] = useSearchParams();
  const location = useLocation();
  const state = parseCaseQueueState(searchParams);
  const detailState = parseCaseDetailState(searchParams);
  const listQuery = useCaseList(state);
  const countsQuery = useCaseCounts(state);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const timeZone = useTimeZone();
  const { data: currentUser } = useCurrentUser();
  const canWrite = hasPermission(currentUser, "case:write");
  const canClose = hasPermission(currentUser, "case:close");
  const assignRowMutation = useAssignCase();
  const filterKey = queueFilterKey(state);
  const caseAccess = useCaseAccessState();
  const [seenQueueAccess, setSeenQueueAccess] = useState(caseAccess.queue);
  const queueAccessLostNow = caseAccess.queue !== seenQueueAccess;
  const [pendingState, setPendingState] = useState<PendingChangesState>({
    viewKey: filterKey,
    count: 0,
    failed: false,
  });
  const [isShowingPending, setIsShowingPending] = useState(false);
  const [rowAssignFailure, setRowAssignFailure] =
    useState<CaseActionFailure | null>(null);
  const [refreshStatus, setRefreshStatus] = useState<
    RefreshStatus | undefined
  >();
  const [slowCheckView, setSlowCheckView] = useState<string | undefined>();
  const [zoomOrigin, setZoomOrigin] = useState<ZoomOrigin | undefined>();
  const refreshSequence = useRef(0);
  const showRequest = useRef(0);
  const showingPending = useRef(false);
  const zoomNavigation = useRef(false);
  const previousFilterKey = useRef(filterKey);
  // A background refresh error keeps the loaded rows visible. Only a failed
  // first load, a failed next-page fetch, or a permission loss replaces the
  // table with an error.
  const listError = queueAccessLostNow
    ? new ApiError(403, "FORBIDDEN", "permission denied")
    : listQuery.isError &&
        (listQuery.data === undefined || listQuery.isFetchNextPageError)
      ? listQuery.error
      : null;
  const [selection, setSelection] = useState<CaseSelection>({
    filterKey,
    ids: new Set(),
    bulkCloseOpen: false,
  });

  // The selection belongs to one set of filters, however the URL changed
  // (tabs, links, Back/Forward, the palette). An initial error hides the rows,
  // so a selection would act on cases the analyst cannot see.
  if (
    selection.filterKey !== filterKey ||
    (listError !== null && selection.ids.size > 0)
  ) {
    setSelection({ filterKey, ids: new Set(), bulkCloseOpen: false });
  }
  if (pendingState.viewKey !== filterKey) {
    setPendingState({ viewKey: filterKey, count: 0, failed: false });
  }
  if (refreshStatus !== undefined && refreshStatus.viewKey !== filterKey) {
    setRefreshStatus(undefined);
  }
  const [closeRequestedFor, setCloseRequestedFor] = useState<
    number | undefined
  >();
  const [bulkCloseKey, setBulkCloseKey] = useState(0);
  const stateRef = useRef(state);
  const snapshotRef = useRef<QueueSnapshot | undefined>(undefined);
  const restoreFocus = useRef(false);
  const tableRef = useRef<CaseTableHandle>(null);
  const pendingRowFocus = useRef<string | undefined>(undefined);
  const pendingAssignments = useRef<Set<string>>(new Set());
  const detailOpen = caseNumber !== undefined;
  const detailOpenRef = useRef(detailOpen);
  const listHidden = detailOpen && detailState.layout === "full";
  const splitLayoutClass = !detailOpen
    ? undefined
    : detailState.layout === "full"
      ? "grid @[64rem]:h-full @[64rem]:grid-rows-[minmax(0,1fr)]"
      : "grid gap-6 @[64rem]:h-full @[64rem]:grid-cols-[minmax(22rem,2fr)_minmax(0,3fr)] @[64rem]:grid-rows-[minmax(0,1fr)]";
  const histogramQuery = useCaseHistogram(state, !detailOpen);

  useEffect(() => {
    stateRef.current = state;
    detailOpenRef.current = detailOpen;
    const rows = listQuery.data?.pages[0]?.data;
    snapshotRef.current =
      rows === undefined
        ? undefined
        : { rows, loadedAt: listQuery.dataUpdatedAt };
  });

  // Invalidate in-flight checks and Show requests when navigation (including
  // browser Back/Forward) switches views, even across a Back+Forward round trip.
  useEffect(() => {
    if (previousFilterKey.current === filterKey) {
      return;
    }
    previousFilterKey.current = filterKey;
    refreshSequence.current += 1;
    showRequest.current += 1;
    showingPending.current = false;
    restoreFocus.current = false;
    setIsShowingPending(false);
    setSlowCheckView(undefined);
  }, [filterKey]);

  const updateState = (
    changes: Partial<CaseQueueState>,
    replace: boolean,
  ) => {
    // Defaults are omitted from the URL so the default view is /cases. The
    // detail parameters stay when the queue is filtered under an open case.
    const next = { ...state, ...changes };
    const search =
      caseNumber === undefined
        ? caseQueueSearch(next)
        : caseDetailSearch(next, detailState);
    // Radix tabs can report the same selection twice (focus and pointer);
    // one history entry per view is what Back steps through. window.location
    // is already updated by the first push, unlike the rendered router state.
    if (sameSearch(search, window.location.search)) {
      return false;
    }
    refreshSequence.current += 1;
    setSlowCheckView(undefined);
    setRefreshStatus(undefined);
    showRequest.current += 1;
    showingPending.current = false;
    setIsShowingPending(false);
    restoreFocus.current = false;
    setPendingState({ viewKey: queueFilterKey(next), count: 0, failed: false });
    setRowAssignFailure(null);
    setSearchParams(new URLSearchParams(search), { replace });
    return true;
  };

  // One tick for the interval and Refresh now: fetch the latest first page,
  // announce how it differs, and refresh the counts and chart in place.
  const refreshTick = useCallback(
    async (force: boolean) => {
      if (!force && refreshPaused()) {
        return;
      }

      const current = stateRef.current;
      const snapshot = snapshotRef.current;
      if (snapshot === undefined) {
        return;
      }

      const viewKey = queueFilterKey(current);
      const request = refreshSequence.current + 1;
      refreshSequence.current = request;
      const slowTimer = window.setTimeout(() => {
        if (refreshSequence.current === request) {
          setSlowCheckView(viewKey);
        }
      }, SLOW_FEEDBACK_MILLISECONDS);

      try {
        const latest = await fetchLatestFirstPage(queryClient, current);
        // The analyst may have changed the view while the check was in flight.
        if (
          refreshSequence.current !== request ||
          queueFilterKey(stateRef.current) !== viewKey
        ) {
          return;
        }
        const nextCount = countNewOrUpdated(
          snapshot.rows,
          latest.data,
          snapshot.loadedAt,
        );
        dropUnavailableQueueRows(queryClient, current, latest, nextCount > 0);
        setPendingState((currentPending) => ({
          viewKey,
          count: nextCount,
          failed:
            nextCount > 0 &&
            currentPending.viewKey === viewKey &&
            currentPending.failed,
        }));
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ["cases", "counts"] }),
          queryClient.invalidateQueries({ queryKey: ["cases", "histogram"] }),
        ]);
        if (
          refreshSequence.current !== request ||
          queueFilterKey(stateRef.current) !== viewKey
        ) {
          return;
        }
        const countsState = queryClient.getQueryState([
          "cases",
          "counts",
          countsParams(current).toString(),
        ]);
        const histogramState = detailOpenRef.current
          ? undefined
          : queryClient.getQueryState([
              "cases",
              "histogram",
              histogramParams(current).toString(),
            ]);
        const hasRefreshError =
          countsState?.status === "error" ||
          histogramState?.status === "error";
        setRefreshStatus((currentStatus) => {
          const previousCheckedAt =
            currentStatus?.viewKey === viewKey
              ? currentStatus.checkedAt
              : snapshot.loadedAt;
          return {
            viewKey,
            checkedAt: hasRefreshError ? previousCheckedAt : Date.now(),
            failed: false,
          };
        });
      } catch {
        if (
          refreshSequence.current !== request ||
          queueFilterKey(stateRef.current) !== viewKey
        ) {
          return;
        }
        setRefreshStatus((currentStatus) =>
          currentStatus?.viewKey === viewKey
            ? { ...currentStatus, failed: true }
            : { viewKey, checkedAt: snapshot.loadedAt, failed: true },
        );
      } finally {
        window.clearTimeout(slowTimer);
        if (refreshSequence.current === request) {
          setSlowCheckView(undefined);
        }
      }
    },
    [queryClient],
  );

  useEffect(() => {
    if (state.refresh === "off") {
      return;
    }
    const timer = window.setInterval(
      () => void refreshTick(false),
      refreshMilliseconds[state.refresh],
    );
    return () => window.clearInterval(timer);
  }, [refreshTick, state.refresh]);

  // Browser history changes do not pass through updateState. Zoom navigation
  // is the only history move that keeps the pre-zoom range for Reset.
  useEffect(() => {
    if (zoomNavigation.current) {
      zoomNavigation.current = false;
      return;
    }
    setZoomOrigin(undefined);
  }, [location.key]);

  useEffect(() => {
    if (!restoreFocus.current) {
      return;
    }
    restoreFocus.current = false;
    document
      .querySelector<HTMLElement>("[data-case-id][tabindex='0']")
      ?.focus();
  }, [listQuery.data]);

  // Escape hands focus back to the row the detail was opened from. The list
  // stays mounted while the detail is open, so the row is already there.
  useEffect(() => {
    if (caseNumber !== undefined) {
      return;
    }
    const caseId = pendingRowFocus.current;
    if (caseId === undefined) {
      return;
    }
    pendingRowFocus.current = undefined;
    tableRef.current?.focusCase(caseId);
  }, [caseNumber]);

  const showPendingChanges = async () => {
    if (showingPending.current) {
      return;
    }
    const viewKey = queueFilterKey(stateRef.current);
    const request = showRequest.current + 1;
    showRequest.current = request;
    showingPending.current = true;
    setIsShowingPending(true);
    setPendingState((currentPending) => ({
      ...currentPending,
      viewKey,
      failed: false,
    }));
    // Refetching the infinite query keeps every loaded page; replacing it
    // with the latest first page would drop the pages Load more added.
    restoreFocus.current = true;
    try {
      const result = await listQuery.refetch();
      if (
        showRequest.current !== request ||
        queueFilterKey(stateRef.current) !== viewKey
      ) {
        restoreFocus.current = false;
        return;
      }
      if (result.isError) {
        // Keep the banner so the analyst can try again.
        restoreFocus.current = false;
        setPendingState((currentPending) => ({
          ...currentPending,
          viewKey,
          failed: true,
        }));
        return;
      }
      setPendingState({ viewKey, count: 0, failed: false });
      setRefreshStatus({ viewKey, checkedAt: Date.now(), failed: false });
    } finally {
      if (showRequest.current === request) {
        showingPending.current = false;
        setIsShowingPending(false);
      }
    }
  };

  const handleZoom = (range: TimeRange) => {
    const origin = zoomOrigin ?? { range: state.range };
    zoomNavigation.current = true;
    if (!updateState({ range }, false)) {
      zoomNavigation.current = false;
      return;
    }
    setZoomOrigin(origin);
  };

  const resetZoom = () => {
    if (zoomOrigin === undefined) {
      return;
    }
    const range = zoomOrigin.range;
    setZoomOrigin(undefined);
    updateState({ range }, false);
  };

  const openCase = (item: CaseSummary) => {
    setCloseRequestedFor(undefined);
    navigate(caseDetailPath(item.caseNumber, state, defaultCaseDetailState));
  };

  const cases = queueAccessLostNow
    ? []
    : (listQuery.data?.pages.flatMap((page) => page.data) ?? []);
  const hasListData = !queueAccessLostNow && listQuery.data !== undefined;
  const pendingChanges =
    pendingState.viewKey === filterKey ? pendingState.count : 0;
  const showPendingFailure =
    pendingState.viewKey === filterKey && pendingState.failed;
  const currentRefreshStatus =
    refreshStatus?.viewKey === filterKey ? refreshStatus : undefined;
  const checkedAt =
    currentRefreshStatus?.checkedAt ??
    (hasListData ? listQuery.dataUpdatedAt : undefined);
  const checkFailed = currentRefreshStatus?.failed ?? false;
  const isSlowChecking = slowCheckView === filterKey;
  const listedIds = new Set(cases.map((item) => item.id));
  const selectedIds = new Set(
    canClose
      ? [...selection.ids].filter((id) => listedIds.has(id))
      : [],
  );
  const selectedCases = cases.filter((item) => selectedIds.has(item.id));
  const bulkCloseOpen = selection.bulkCloseOpen;

  const changeSelection = (change: (ids: Set<string>) => Set<string>) => {
    setSelection((current) => ({
      filterKey,
      ids: change(new Set([...current.ids].filter((id) => listedIds.has(id)))),
      bulkCloseOpen: current.bulkCloseOpen,
    }));
  };

  const selectCase = (item: CaseSummary, selected: boolean) => {
    changeSelection((ids) => {
      const next = new Set(ids);
      if (selected) {
        next.add(item.id);
      } else {
        next.delete(item.id);
      }
      return next;
    });
  };

  const selectPage = (selected: boolean) => {
    changeSelection((ids) => {
      const next = new Set(ids);
      for (const item of cases) {
        if (selected) {
          next.add(item.id);
        } else {
          next.delete(item.id);
        }
      }
      return next;
    });
  };

  const clearSelection = () => {
    setSelection({ filterKey, ids: new Set(), bulkCloseOpen: false });
  };

  const openBulkClose = () => {
    setBulkCloseKey((key) => key + 1);
    setSelection((current) => ({
      filterKey,
      ids: current.ids,
      bulkCloseOpen: true,
    }));
  };

  const setBulkCloseOpen = (open: boolean) => {
    setSelection((current) => ({ ...current, bulkCloseOpen: open }));
  };

  const requestClose = (item: CaseSummary) => {
    if (item.status === "CLOSED") {
      return;
    }
    if (caseNumber !== item.caseNumber) {
      openCase(item);
    }
    setCloseRequestedFor(item.caseNumber);
  };

  const assignRow = (item: CaseSummary) => {
    if (currentUser === undefined || pendingAssignments.current.has(item.id)) {
      return;
    }
    const cached = queryClient.getQueryData<CaseDetailData>(
      caseQueryKey(item.caseNumber),
    );
    const assignee = cached?.assignee ?? item.assignee;
    const version = cached?.version ?? item.version;
    setRowAssignFailure(null);
    pendingAssignments.current.add(item.id);
    assignRowMutation.mutate(
      {
        caseId: item.id,
        caseNumber: item.caseNumber,
        request: {
          assigneeId: assignee?.id === currentUser.id ? null : currentUser.id,
          version,
        },
      },
      {
        onError: (error) => setRowAssignFailure(describeAssignFailure(error)),
        onSettled: () => pendingAssignments.current.delete(item.id),
      },
    );
  };

  const reloadRow = () => {
    setRowAssignFailure(null);
    void listQuery.refetch();
  };

  const closeDetail = () => {
    const listed = cases.find((item) => item.caseNumber === caseNumber);
    pendingRowFocus.current = listed?.id;
    setCloseRequestedFor(undefined);
    navigate(caseQueuePath(state));
  };

  const changeView = (view: CaseDetailView) => {
    if (caseNumber === undefined) {
      return;
    }
    navigate(caseDetailPath(caseNumber, state, { ...detailState, view }));
  };

  const changeLayout = (layout: CaseDetailLayout) => {
    if (caseNumber === undefined) {
      return;
    }
    navigate(caseDetailPath(caseNumber, state, { ...detailState, layout }), {
      replace: true,
    });
  };

  const counts = queueAccessLostNow ? undefined : countsQuery.data;

  const retryQueueAfterAccessLoss = () => {
    if (!queueAccessLostNow) {
      return false;
    }
    setSeenQueueAccess(caseAccess.queue);
    void listQuery.refetch();
    void countsQuery.refetch();
    if (!detailOpen) {
      void histogramQuery.refetch();
    }
    return true;
  };
  const retryList = () => {
    if (!retryQueueAfterAccessLoss()) {
      void listQuery.refetch();
    }
  };
  const retryCounts = () => {
    if (!retryQueueAfterAccessLoss()) {
      void countsQuery.refetch();
    }
  };
  const retryHistogram = () => {
    if (!retryQueueAfterAccessLoss()) {
      void histogramQuery.refetch();
    }
  };

  return (
    <>
      <title>
        {detailOpen ? `Case #${caseNumber} · Simple SIEM` : "Cases · Simple SIEM"}
      </title>
      <div className={detailOpen ? "@container h-full" : "@container"}>
        {/* From 64rem an open case splits the height under the toolbar;
            narrower, the page flows and main scrolls it. */}
        <div
          className={
            detailOpen
              ? "@[64rem]:flex @[64rem]:h-full @[64rem]:flex-col"
              : undefined
          }
        >
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-3">
            <h1
              tabIndex={-1}
              className="text-xl leading-8 font-semibold tracking-tight outline-none"
            >
              Cases
            </h1>
            <div className="flex min-w-0 flex-wrap items-center gap-2 sm:ml-auto sm:justify-end">
              {usesTimeRange(state.tab) ? null : (
                <span className="text-xs text-muted-foreground max-lg:sr-only">
                  Open work shows all dates.
                </span>
              )}
              <TimeRangePicker
                range={state.range}
                field={state.field}
                timeZone={timeZone}
                isDisabled={!usesTimeRange(state.tab)}
                onRangeChange={(range) => updateState({ range }, false)}
                onFieldChange={(field) => updateState({ field }, false)}
              />
              {checkFailed ? (
                <span
                  role="alert"
                  className="flex w-36 items-center justify-end gap-1 text-xs text-destructive max-sm:w-auto"
                >
                  Check failed
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    aria-label="Retry check"
                    onClick={() => void refreshTick(true)}
                  >
                    Retry
                  </Button>
                </span>
              ) : (
                <span
                  aria-live="polite"
                  className="w-36 text-right text-xs whitespace-nowrap text-muted-foreground tabular-nums max-sm:sr-only"
                >
                  {isSlowChecking
                    ? "Checking…"
                    : checkedAt === undefined
                      ? ""
                      : `Checked ${formatCheckTime(checkedAt, timeZone)}`}
                </span>
              )}
              <div className="control-group">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-label="Refresh now"
                  aria-busy={isSlowChecking || undefined}
                  onClick={() => void refreshTick(true)}
                >
                  <RefreshCwIcon
                    aria-hidden="true"
                    className={
                      isSlowChecking
                        ? "animate-spin motion-reduce:animate-none"
                        : undefined
                    }
                  />
                </Button>
                <Select
                  value={state.refresh}
                  onValueChange={(value) =>
                    updateState({ refresh: value as RefreshInterval }, true)
                  }
                >
                  <SelectTrigger
                    aria-label="Refresh interval"
                    className="w-40 border-0 bg-transparent dark:bg-transparent"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent align="end">
                    {REFRESH_OPTIONS.map((option) => (
                      <SelectItem key={option.value} value={option.value}>
                        {option.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>

          {(countsQuery.isError || queueAccessLostNow) && (
            <div
              role="alert"
              className="mt-2 flex flex-wrap items-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-1.5 text-xs"
            >
              <span>
                {counts === undefined
                  ? "Case counts could not be loaded."
                  : "Case counts could not be refreshed."}
              </span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={retryCounts}
              >
                Retry counts
              </Button>
            </div>
          )}

          <Tabs
            value={state.tab}
            onValueChange={(value) =>
              updateState({ tab: value as CaseTab }, false)
            }
            className={
              detailOpen ? "mt-4 gap-4 @[64rem]:min-h-0 @[64rem]:flex-1" : "mt-4 gap-4"
            }
          >
            <div className="-mx-4 overflow-x-auto border-b border-border px-4 sm:mx-0 sm:px-0">
              <TabsList
                variant="line"
                aria-label="Status"
                className="h-10 gap-4 p-0"
              >
                {TAB_OPTIONS.map((option) => {
                  const count = countLabel(
                    counts?.status[STATUS_KEYS[option.value]],
                    counts?.cap,
                  );
                  return (
                    <TabsTrigger
                      key={option.value}
                      value={option.value}
                      className="group/status h-10 flex-none gap-2 px-0.5 after:bottom-0"
                    >
                      {option.label}
                      {count === "" ? null : (
                        <>
                          {" "}
                          <span className="inline-flex h-5 min-w-6 items-center justify-center rounded-md bg-muted px-1.5 text-xs font-medium tabular-nums text-muted-foreground group-data-active/status:bg-foreground group-data-active/status:text-background">
                            {count}
                          </span>
                        </>
                      )}
                    </TabsTrigger>
                  );
                })}
              </TabsList>
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <div
                role="radiogroup"
                aria-label="Assignee scope"
                className="segmented"
              >
                {SCOPE_OPTIONS.map((option) => {
                  const count = countLabel(
                    counts?.scope[option.value],
                    counts?.cap,
                  );
                  return (
                    <button
                      key={option.value}
                      type="button"
                      role="radio"
                      aria-checked={state.scope === option.value}
                      className="segmented-item"
                      onClick={() =>
                        updateState({ scope: option.value }, false)
                      }
                    >
                      {option.label}
                      {count === "" ? null : (
                        <>
                          {" "}
                          <span className="text-xs text-muted-foreground tabular-nums">
                            {count}
                          </span>
                        </>
                      )}
                    </button>
                  );
                })}
              </div>

              {state.detection === undefined ? null : (
                <div className="flex items-center gap-1.5">
                  <Badge
                    variant="secondary"
                    className="h-6 gap-1 rounded-md px-2 text-xs font-normal"
                  >
                    Detection:{" "}
                    <span className="font-mono">{state.detection}</span>
                  </Badge>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    aria-label="Clear detection filter"
                    onClick={() =>
                      updateState({ detection: undefined }, false)
                    }
                  >
                    Clear
                  </Button>
                </div>
              )}

              <div className="flex items-center gap-2 sm:ml-auto">
                <Label
                  htmlFor="case-sort"
                  className="text-sm font-normal text-muted-foreground"
                >
                  Sort
                </Label>
                <Select
                  value={state.sort}
                  onValueChange={(value) =>
                    updateState({ sort: value as CaseSort }, true)
                  }
                >
                  <SelectTrigger id="case-sort" className="w-48">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent align="end">
                    {SORT_OPTIONS.map((option) => (
                      <SelectItem key={option.value} value={option.value}>
                        {option.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            {rowAssignFailure === null ? null : (
              <CaseActionAlert
                failure={rowAssignFailure}
                onReload={reloadRow}
              />
            )}

            {selectedIds.size > 0 ? (
              <div
                role="toolbar"
                aria-label="Selected cases"
                className="flex flex-wrap items-center gap-3 rounded-lg border border-border bg-muted px-3 py-2 text-sm"
              >
                <span>{`${selectedIds.size} selected`}</span>
                <Button
                  type="button"
                  disabled={selectedIds.size > MAX_BULK_CLOSE}
                  onClick={openBulkClose}
                >
                  {selectedIds.size > MAX_BULK_CLOSE
                    ? `Close selected (max ${MAX_BULK_CLOSE})`
                    : "Close selected"}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={clearSelection}
                >
                  Clear selection
                </Button>
              </div>
            ) : null}
            {pendingChanges > 0 && (
              <div
                role="status"
                className="flex flex-wrap items-center gap-3 rounded-lg border border-border bg-muted px-3 py-2 text-sm"
              >
                <span>{pendingLabel(pendingChanges)}</span>
                {showPendingFailure && (
                  <span role="alert" className="text-xs text-destructive">
                    Could not update the list.
                  </span>
                )}
                <Button
                  type="button"
                  variant="outline"
                  disabled={isShowingPending}
                  onClick={() => void showPendingChanges()}
                >
                  Show
                </Button>
              </div>
            )}

            {detailOpen ? null : (
              <TrendChart
                histogram={queueAccessLostNow ? undefined : histogramQuery.data}
                timeZone={timeZone}
                loading={!queueAccessLostNow && histogramQuery.isPending}
                error={queueAccessLostNow || histogramQuery.isError}
                canZoom={usesTimeRange(state.tab)}
                timeWindowLabel={`${rangeLabel(state.range, timeZone)} · ${timeFieldLabel(state.field)}`}
                onRetry={retryHistogram}
                onZoom={handleZoom}
                onReset={zoomOrigin === undefined ? undefined : resetZoom}
              />
            )}

            <TabsContent
              value={state.tab}
              className={detailOpen ? "@[64rem]:min-h-0" : undefined}
            >
              <div className={splitLayoutClass}>
                <div
                  data-case-list
                  hidden={listHidden}
                  className={
                    detailOpen
                      ? "min-h-0 min-w-0 overflow-y-auto @max-[64rem]:hidden"
                      : undefined
                  }
                >
                  <CaseTable
                    ref={tableRef}
                    cases={cases}
                    queueState={state}
                    openCaseNumber={caseNumber}
                    timeZone={timeZone}
                    loading={!queueAccessLostNow && listQuery.isPending}
                    error={listError}
                    selectedIds={selectedIds}
                    onRetry={retryList}
                    onScopeChange={(next) =>
                      updateState({ scope: next }, false)
                    }
                    onLoadMore={
                      listQuery.hasNextPage && listError === null
                        ? () => void listQuery.fetchNextPage()
                        : undefined
                    }
                    loadingMore={listQuery.isFetchingNextPage}
                    selectable={canClose}
                    onSelectCase={selectCase}
                    onSelectAll={selectPage}
                    onOpen={openCase}
                    onAssign={canWrite ? assignRow : undefined}
                    onClose={canClose ? requestClose : undefined}
                  />
                </div>

                {caseNumber === undefined ? null : (
                  <div className="min-w-0 overflow-x-clip @[64rem]:min-h-0 @[64rem]:overflow-x-hidden @[64rem]:overflow-y-auto">
                    <CaseDetail
                      key={caseNumber}
                      caseNumber={caseNumber}
                      view={detailState.view}
                      layout={detailState.layout}
                      queueState={state}
                      timeZone={timeZone}
                      closeRequested={closeRequestedFor === caseNumber}
                      onCloseRequestHandled={() =>
                        setCloseRequestedFor(undefined)
                      }
                      onViewChange={changeView}
                      onLayoutChange={changeLayout}
                      onClose={closeDetail}
                    />
                  </div>
                )}
              </div>
            </TabsContent>
          </Tabs>
        </div>
      </div>

      <BulkCloseDialog
        key={bulkCloseKey}
        cases={selectedCases}
        open={canClose && bulkCloseOpen}
        onOpenChange={setBulkCloseOpen}
        onClosed={(closedIds) => {
          changeSelection((ids) =>
            new Set([...ids].filter((id) => !closedIds.includes(id))),
          );
        }}
      />
    </>
  );
}

/** The filters the selection and its bulk action belong to. */
function queueFilterKey(state: CaseQueueState): string {
  return [
    state.tab,
    state.scope,
    state.detection ?? "",
    state.range.from,
    state.range.to,
    state.field,
    state.sort,
  ].join("|");
}

function countLabel(
  value: number | undefined,
  cap: number | undefined,
): string {
  if (value === undefined || cap === undefined) {
    return "";
  }
  if (value >= cap) {
    return `${cap.toLocaleString("en-US")}+`;
  }
  return value.toLocaleString("en-US");
}

function pendingLabel(count: number): string {
  return `${count} new or updated case${count === 1 ? "" : "s"}`;
}

function formatCheckTime(
  timestamp: number,
  timeZone: "utc" | "local",
): string {
  const formatter = new Intl.DateTimeFormat("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
    timeZone: timeZone === "utc" ? "UTC" : undefined,
  });
  const clock = formatter.format(new Date(timestamp));
  return timeZone === "utc" ? `${clock} UTC` : clock;
}

function refreshPaused(): boolean {
  if (document.visibilityState === "hidden") {
    return true;
  }
  if (isTextEntryTarget(document.activeElement)) {
    return true;
  }
  return hasOpenOverlay();
}

function sameSearch(left: string, right: string): boolean {
  const leftParameters = new URLSearchParams(left);
  const rightParameters = new URLSearchParams(right);
  if (leftParameters.size !== rightParameters.size) {
    return false;
  }
  for (const [key, value] of leftParameters) {
    if (rightParameters.get(key) !== value) {
      return false;
    }
  }
  return true;
}
