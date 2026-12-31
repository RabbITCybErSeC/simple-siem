import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowRightIcon,
  ChevronLeftIcon,
  RefreshCwIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { ApiError, get, isClientError } from "../../api/client";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Separator } from "../../components/ui/separator";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../../components/ui/tabs";
import { cn } from "@/lib/utils";
import { hasPermission, useCurrentUser } from "../auth/session";
import { SEVERITY_STYLES } from "../cases/CaseTable";
import { formatExact } from "../cases/timeRange";
import {
  caseQueuePath,
  defaultCaseQueueState,
} from "../cases/urlState";
import { EmptyState } from "../shell/EmptyState";
import { hasOpenOverlay, isTextEntryTarget } from "../shell/shortcuts";
import { useTimeZone } from "../shell/timeZone";
import type { TimeZoneSetting } from "../shell/types";
import { ModeChangeDialog } from "./ModeChangeDialog";
import { RunHistory } from "./RunHistory";
import type {
  DetectionHealth,
  DetectionHistoryResponse,
  DetectionItem,
  DetectionListResponse,
  DetectionRunStatus,
  DetectionStatus,
} from "./types";

const REFRESH_INTERVAL_MILLISECONDS = 15_000;
const HISTORY_PAGE_SIZE = 20;
const MAX_HISTORY_PAGE = 100_000;

type DetectionDetailTab = "overview" | "runs";

const STATUS_LABELS: Record<DetectionStatus, string> = {
  ENABLED: "Enabled",
  SHADOW: "Shadow",
  DISABLED: "Disabled",
  AUTO_DISABLED: "Auto-disabled",
  MISSING: "Missing",
};

const HEALTH_LABELS: Record<DetectionHealth, string> = {
  OK: "Ready",
  WAITING_FOR_INPUT: "Waiting for input",
  FAILING: "Failing",
  LAGGING: "Lagging",
};

const RUN_STATUS_LABELS: Record<DetectionRunStatus, string> = {
  OK: "Succeeded",
  PARTIAL_INPUT: "Partial input",
  FAILED: "Failed",
  TIMED_OUT: "Timed out",
  BUDGET_EXCEEDED: "Budget exceeded",
  CANCELED: "Canceled",
  SKIPPED: "Skipped",
};

const RUN_MODE_LABELS: Record<"ENABLED" | "SHADOW", string> = {
  ENABLED: "Enabled",
  SHADOW: "Shadow",
};

interface DetectionListProps {
  detections: DetectionItem[];
  selectedId: string | undefined;
  loading: boolean;
}

interface DetectionDetailProps {
  detection: DetectionItem;
  timeZone: TimeZoneSetting;
  canWrite: boolean;
  detailTab: DetectionDetailTab;
  historyPage: number;
  history: {
    data: DetectionHistoryResponse | undefined;
    error: Error | null;
    isPending: boolean;
    isFetching: boolean;
    dataUpdatedAt: number;
  };
  notice: string | null;
  onNotice: (status: DetectionStatus) => void;
  onBack: () => void;
  onTabChange: (tab: DetectionDetailTab) => void;
  onPageChange: (page: number) => void;
  onReloadDetection: () => Promise<void>;
  onRetryHistory: () => void;
}

interface FactProps {
  term: string;
  children: ReactNode;
}

function isForbiddenError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 403;
}

function useDetections() {
  return useQuery({
    queryKey: ["detections"] as const,
    queryFn: () => get<DetectionListResponse>("/detections"),
    refetchInterval: (query) =>
      isForbiddenError(query.state.error)
        ? false
        : REFRESH_INTERVAL_MILLISECONDS,
    retry: (failureCount, error) =>
      !isClientError(error) && failureCount < 1,
  });
}

function useDetectionHistory(
  selectedDetectionId: string | undefined,
  tab: DetectionDetailTab,
  page: number,
) {
  return useQuery({
    queryKey: ["detections", selectedDetectionId, "runs", page] as const,
    queryFn: () => {
      if (selectedDetectionId === undefined) {
        return Promise.reject(new Error("run history requires a selected detection"));
      }
      return get<DetectionHistoryResponse>(
        `/detections/${encodeURIComponent(selectedDetectionId)}/runs?page=${page}&pageSize=${HISTORY_PAGE_SIZE}`,
      );
    },
    enabled: selectedDetectionId !== undefined && tab === "runs",
    refetchInterval: (query) =>
      isForbiddenError(query.state.error)
        ? false
        : REFRESH_INTERVAL_MILLISECONDS,
    retry: (failureCount, error) =>
      !isClientError(error) && failureCount < 1,
  });
}

function parseDetailTab(search: string): DetectionDetailTab {
  return new URLSearchParams(search).get("tab") === "runs"
    ? "runs"
    : "overview";
}

function parseHistoryPage(search: string): number {
  const raw = new URLSearchParams(search).get("page");
  if (raw === null || !/^[1-9]\d*$/.test(raw)) {
    return 1;
  }
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed <= MAX_HISTORY_PAGE
    ? parsed
    : 1;
}

function detailSearch(tab: DetectionDetailTab, page: number): string {
  if (tab !== "runs") {
    return "";
  }
  const parameters = new URLSearchParams({ tab: "runs" });
  if (page > 1) {
    parameters.set("page", String(page));
  }
  const query = parameters.toString();
  return query === "" ? "" : `?${query}`;
}

export function DetectionsPage() {
  const { detectionId } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const queryClient = useQueryClient();
  const timeZone = useTimeZone();
  const { data: currentUser } = useCurrentUser();
  const canWrite = hasPermission(currentUser, "detection:write");
  const detailTab = parseDetailTab(location.search);
  const historyPage = parseHistoryPage(location.search);
  const query = useDetections();
  const listForbidden = isForbiddenError(query.error);
  const listDetections = listForbidden ? [] : (query.data?.data ?? []);
  const selectedDetection =
    detectionId === undefined
      ? undefined
      : listDetections.find((item) => item.id === detectionId);
  const selectedDetectionId = selectedDetection?.id;
  const historyQuery = useDetectionHistory(
    selectedDetectionId,
    detailTab,
    historyPage,
  );
  const historyForbidden =
    detailTab === "runs" && isForbiddenError(historyQuery.error);
  const forbidden = listForbidden || historyForbidden;
  const accessError = forbidden
    ? listForbidden
      ? query.error
      : historyQuery.error
    : null;
  const loadError =
    accessError ??
    (query.error !== null && query.data === undefined ? query.error : null);
  const detections = forbidden ? [] : listDetections;
  const selected = forbidden ? undefined : selectedDetection;
  const pendingFocus = useRef<string | undefined>(undefined);
  const [modeNotice, setModeNotice] = useState<{
    detectionId: string;
    message: string;
  } | null>(null);
  const stale = !forbidden && query.error !== null && query.data !== undefined;
  const refreshing =
    query.isFetching ||
    (selectedDetectionId !== undefined &&
      detailTab === "runs" &&
      historyQuery.isFetching);

  useEffect(() => {
    if (!forbidden) {
      return;
    }
    void queryClient.invalidateQueries({ queryKey: ["me"] });
  }, [forbidden, queryClient]);

  const refreshAll = useCallback(() => {
    void query.refetch();
    if (selectedDetectionId !== undefined && detailTab === "runs") {
      void historyQuery.refetch();
    }
  }, [detailTab, historyQuery, query, selectedDetectionId]);

  const closeDetail = useCallback(() => {
    if (detectionId !== undefined) {
      pendingFocus.current = detectionId;
    }
    void navigate("/detections");
  }, [detectionId, navigate]);

  const changeTab = useCallback(
    (tab: DetectionDetailTab) => {
      if (detectionId === undefined) {
        return;
      }
      void navigate(
        `/detections/${encodeURIComponent(detectionId)}${detailSearch(tab, 1)}`,
      );
    },
    [detectionId, navigate],
  );

  const changeHistoryPage = useCallback(
    (page: number) => {
      if (detectionId === undefined) {
        return;
      }
      void navigate(
        `/detections/${encodeURIComponent(detectionId)}${detailSearch("runs", page)}`,
      );
    },
    [detectionId, navigate],
  );

  useEffect(() => {
    if (detectionId !== undefined || pendingFocus.current === undefined) {
      return;
    }
    const target = pendingFocus.current;
    pendingFocus.current = undefined;
    Array.from(
      document.querySelectorAll<HTMLElement>("[data-detection-link]"),
    )
      .find((element) => element.dataset.detectionLink === target)
      ?.focus();
  }, [detectionId, detections.length]);

  useEffect(() => {
    if (detectionId === undefined) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        event.key !== "Escape" ||
        event.defaultPrevented ||
        hasOpenOverlay() ||
        isTextEntryTarget(event.target)
      ) {
        return;
      }
      event.preventDefault();
      closeDetail();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [detectionId, closeDetail]);

  const updatedAt =
    query.dataUpdatedAt > 0
      ? formatExact(
          new Date(query.dataUpdatedAt).toISOString(),
          timeZone,
          "timestamp",
        )
      : null;

  return (
    <>
      <title>
        {selected === undefined
          ? "Detections · Simple SIEM"
          : `${selected.name} · Detections · Simple SIEM`}
      </title>
      <div className="@container h-full">
        <div className="@[64rem]:flex @[64rem]:h-full @[64rem]:flex-col">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <div className="flex items-center gap-2">
              <h1
                tabIndex={-1}
                className="text-xl leading-8 font-semibold tracking-tight outline-none"
              >
                Detections
              </h1>
              {loadError === null && query.data !== undefined ? (
                <Badge
                  variant="secondary"
                  className="h-5 rounded-md px-1.5 tabular-nums"
                >
                  {detections.length}
                </Badge>
              ) : null}
            </div>
            <div className="flex items-center gap-2 sm:ml-auto">
              {updatedAt === null ? null : (
                <span className="text-xs text-muted-foreground tabular-nums">
                  Updated {updatedAt}
                </span>
              )}
              <Button
                type="button"
                variant="outline"
                aria-busy={refreshing || undefined}
                onClick={refreshAll}
              >
                <RefreshCwIcon
                  aria-hidden="true"
                  className={
                    refreshing
                      ? "animate-spin motion-reduce:animate-none"
                      : undefined
                  }
                />
                Refresh
              </Button>
            </div>
          </div>

          {stale ? (
            <div
              role="alert"
              className="mt-4 flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-sm"
            >
              <span>
                Refresh failed. Showing the last known state
                {updatedAt === null ? "" : ` from ${updatedAt}`}.
              </span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="sm:ml-auto"
                onClick={() => void query.refetch()}
              >
                Retry
              </Button>
            </div>
          ) : null}

          {loadError !== null ? (
            <div className="mt-4 rounded-xl border">
              <EmptyState
                tone="error"
                icon={TriangleAlertIcon}
                title={detectionErrorMessage(loadError)}
                onRetry={
                  forbidden ? undefined : () => void query.refetch()
                }
              />
            </div>
          ) : (
            <div className="mt-4 grid gap-4 @[64rem]:min-h-0 @[64rem]:flex-1 @[64rem]:grid-cols-[minmax(20rem,2fr)_minmax(0,3fr)] @[64rem]:grid-rows-[minmax(0,1fr)]">
              <div
                data-detection-list
                className={cn(
                  "min-h-0 min-w-0 overflow-y-auto",
                  detectionId !== undefined && "@max-[64rem]:hidden",
                )}
              >
                <DetectionList
                  detections={detections}
                  selectedId={detectionId}
                  loading={query.isPending}
                />
              </div>

              {detectionId === undefined ? (
                <div className="hidden min-w-0 items-center justify-center rounded-xl border border-dashed p-8 text-center text-sm text-muted-foreground @[64rem]:flex">
                  Select a detection to view its runtime state and analyst
                  guidance.
                </div>
              ) : (
                <div className="min-w-0 @[64rem]:min-h-0 @[64rem]:overflow-y-auto">
                  {query.isPending ? (
                    <DetailSkeleton />
                  ) : selected === undefined ? (
                    <DetectionUnavailable />
                  ) : (
                    <DetectionDetail
                      detection={selected}
                      timeZone={timeZone}
                      canWrite={canWrite}
                      detailTab={detailTab}
                      historyPage={historyPage}
                      history={{
                        data: forbidden ? undefined : historyQuery.data,
                        error: historyQuery.error,
                        isPending: historyQuery.isPending,
                        isFetching: historyQuery.isFetching,
                        dataUpdatedAt: historyQuery.dataUpdatedAt,
                      }}
                      notice={
                        modeNotice?.detectionId === selected.id
                          ? modeNotice.message
                          : null
                      }
                      onNotice={(status) =>
                        setModeNotice({
                          detectionId: selected.id,
                          message: `Mode changed to ${STATUS_LABELS[status]}.`,
                        })
                      }
                      onBack={closeDetail}
                      onTabChange={changeTab}
                      onPageChange={changeHistoryPage}
                      onReloadDetection={async () => {
                        await query.refetch();
                      }}
                      onRetryHistory={() => void historyQuery.refetch()}
                    />
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </>
  );
}

function DetectionList({
  detections,
  selectedId,
  loading,
}: DetectionListProps) {
  if (loading) {
    return (
      <div
        aria-busy="true"
        className="overflow-hidden rounded-xl border"
      >
        <span className="sr-only">Loading detections…</span>
        {Array.from({ length: 3 }, (_, index) => (
          <div
            key={index}
            className="flex items-center gap-4 border-b px-3 py-3 last:border-b-0"
          >
            <div className="skeleton h-4 w-3/5" />
            <div className="skeleton ml-auto h-4 w-16" />
          </div>
        ))}
      </div>
    );
  }

  if (detections.length === 0) {
    return (
      <div className="rounded-xl border">
        <EmptyState
          icon={TriangleAlertIcon}
          title="No detections are registered."
          description="Compiled detections appear here after the service loads them."
        />
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-xl border">
      <Table className="[&_td]:px-3 [&_th]:h-9 [&_th]:px-3">
        <TableCaption className="sr-only">Detections</TableCaption>
        <TableHeader className="bg-muted/50 text-xs font-medium">
          <TableRow className="h-9">
            <TableHead className="text-muted-foreground">Detection</TableHead>
            <TableHead className="w-px text-muted-foreground">Mode</TableHead>
            <TableHead className="w-px text-right text-muted-foreground">
              Execution
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {detections.map((item) => {
            const severity = SEVERITY_STYLES[item.severity];
            const selected = item.id === selectedId;
            const datasets =
              item.inputs.length === 0
                ? "No inputs"
                : item.inputs.map((input) => input.dataset).join(", ");
            const schedule =
              item.schedule.every === null
                ? "Manual only"
                : `Every ${formatSpan(item.schedule.every)}`;
            return (
              <TableRow
                key={item.id}
                data-detection-id={item.id}
                aria-current={selected ? "true" : undefined}
                className="h-9 aria-[current=true]:bg-muted/60 aria-[current=true]:shadow-[inset_3px_0_0_var(--color-primary)]"
              >
                <TableCell className="w-full max-w-0 min-w-40 py-2 whitespace-normal">
                  <Link
                    to={`/detections/${item.id}`}
                    data-detection-link={item.id}
                    className="font-medium text-inherit underline-offset-4 hover:underline focus-visible:rounded-sm focus-visible:ring-3 focus-visible:ring-ring"
                  >
                    {item.name}
                  </Link>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    <Badge className={severity.className}>
                      {severity.label}
                    </Badge>
                    <span>
                      {datasets} · {schedule}
                    </span>
                  </div>
                </TableCell>
                <TableCell className="w-px whitespace-nowrap">
                  {STATUS_LABELS[item.status]}
                </TableCell>
                <TableCell className="w-px text-right whitespace-nowrap">
                  {item.running ? "Running" : "Idle"}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

function DetectionDetail({
  detection,
  timeZone,
  canWrite,
  detailTab,
  historyPage,
  history,
  notice,
  onNotice,
  onBack,
  onTabChange,
  onPageChange,
  onReloadDetection,
  onRetryHistory,
}: DetectionDetailProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const headingId = `detection-${detection.id}-heading`;
  const severity = SEVERITY_STYLES[detection.severity];
  const relatedCasesPath = caseQueuePath({
    ...defaultCaseQueueState,
    tab: "all",
    scope: "all",
    detection: detection.id,
  });

  useEffect(() => {
    headingRef.current?.focus();
  }, [detection.id]);

  return (
    <section
      aria-labelledby={headingId}
      className="rounded-xl border bg-card px-4 py-4 text-card-foreground sm:px-6"
    >
      <Button
        type="button"
        variant="ghost"
        size="sm"
        className="-ml-2 mb-2 @[64rem]:hidden"
        onClick={onBack}
      >
        <ChevronLeftIcon aria-hidden="true" />
        Back to detections
      </Button>

      <h2
        id={headingId}
        ref={headingRef}
        tabIndex={-1}
        className="text-lg leading-8 font-semibold tracking-tight outline-none"
      >
        {detection.name}
      </h2>
      <p className="mt-1 max-w-prose text-sm text-muted-foreground">
        {detection.description || "No description is configured."}
      </p>

      {notice === null ? null : (
        <div
          role="status"
          className="mt-3 rounded-lg border border-border bg-muted px-3 py-2 text-sm"
        >
          {notice}
        </div>
      )}

      <Tabs
        value={detailTab}
        onValueChange={(value) => {
          if (value === "overview" || value === "runs") {
            onTabChange(value);
          }
        }}
        className="mt-4 gap-0"
      >
        <div className="flex flex-wrap items-center gap-2 border-b">
          <TabsList variant="line" className="h-8">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="runs">Run history</TabsTrigger>
          </TabsList>
          {canWrite ? (
            <div className="sm:ml-auto">
              <ModeChangeDialog
                detection={detection}
                onChanged={onNotice}
                onReload={onReloadDetection}
              />
            </div>
          ) : null}
        </div>

        <TabsContent value="overview" className="pt-4">
          <dl className="mt-0 grid grid-cols-1 gap-x-6 gap-y-3 border-y py-4 text-sm sm:grid-cols-2">
            <Fact term="Mode">
              <span>{STATUS_LABELS[detection.status]}</span>
            </Fact>
            <Fact term="Execution">
              <span>{detection.running ? "Running" : "Idle"}</span>
            </Fact>
            <Fact term="Inputs">
              <span className="flex flex-col gap-0.5">
                {detection.inputs.length === 0 ? (
                  <span>No inputs configured</span>
                ) : (
                  detection.inputs.map((input) => (
                    <span key={input.dataset}>
                      {input.dataset} · {inputStateLabel(detection, input)}
                    </span>
                  ))
                )}
              </span>
            </Fact>
            <Fact term="Window">
              <span>{scheduleLabel(detection)}</span>
            </Fact>
            {detection.health === "FAILING" ||
            detection.health === "LAGGING" ? (
              <Fact term="Health">
                <span>{HEALTH_LABELS[detection.health]}</span>
              </Fact>
            ) : null}
            <Fact term="Last completed">
              {detection.lastRun === null ? (
                <span>No completed runs yet</span>
              ) : (
                <span className="flex flex-col gap-0.5">
                  <span>{RUN_STATUS_LABELS[detection.lastRun.status]}</span>
                  <span className="text-xs text-muted-foreground">
                    Ran in {RUN_MODE_LABELS[detection.lastRun.mode]} mode ·{" "}
                    {detection.lastRun.trigger === "SCHEDULED"
                      ? "Scheduled"
                      : "Manual"}{" "}
                    · {formatDuration(detection.lastRun.durationMs)}
                  </span>
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {formatExact(
                      detection.lastRun.finishedAt,
                      timeZone,
                      "timestamp",
                    )}
                  </span>
                </span>
              )}
            </Fact>
          </dl>

          {detection.health === "FAILING" ? (
            <div
              role="status"
              className="mt-4 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-sm"
            >
              Scheduled runs are failing
              {detection.consecutiveFailures > 0
                ? ` (${detection.consecutiveFailures} consecutive)`
                : ""}
              .
            </div>
          ) : null}

          {detection.inactiveReason !== null ? (
            <div
              role="status"
              className="mt-4 rounded-lg border border-border bg-muted px-3 py-2 text-sm"
            >
              {detection.inactiveReason}
            </div>
          ) : null}

          <div className="mt-5">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold">Risk</h3>
              <Badge className={severity.className}>{severity.label}</Badge>
            </div>
            <p className="mt-2 max-w-prose text-sm">
              {detection.riskDescription ||
                "No risk description is configured for this detection."}
            </p>
          </div>

          <div className="mt-5">
            <h3 className="text-sm font-semibold">Investigation steps</h3>
            {detection.analystSteps.length === 0 ? (
              <p className="mt-2 text-sm text-muted-foreground">
                No analyst steps are configured for this detection.
              </p>
            ) : (
              <ol
                aria-label="Investigation steps"
                className="mt-2 flex list-none flex-col gap-2 p-0 text-sm"
              >
                {detection.analystSteps.map((step, index) => (
                  <li
                    key={`${index}-${step}`}
                    className="flex items-baseline gap-3"
                  >
                    <span className="flex size-6 shrink-0 items-center justify-center rounded-md border bg-muted font-mono text-xs text-muted-foreground">
                      {index + 1}
                    </span>
                    <span className="min-w-0 wrap-break-word">{step}</span>
                  </li>
                ))}
              </ol>
            )}
          </div>

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <Button asChild>
              <Link to={relatedCasesPath}>
                View related cases
                <ArrowRightIcon aria-hidden="true" />
              </Link>
            </Button>
          </div>

          <Separator className="my-5" />

          <div>
            <h3 className="text-sm font-semibold">Rule metadata</h3>
            <dl className="mt-2 grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
              <Fact term="Owner">
                <span>{detection.owner || "—"}</span>
              </Fact>
              <Fact term="Version">
                <span className="font-mono text-[13px]">
                  {detection.activeVersion}
                </span>
              </Fact>
              <Fact term="ATT&CK">
                <span>
                  {detection.tags.length === 0
                    ? "—"
                    : detection.tags.map(attackLabel).join(", ")}
                </span>
              </Fact>
              <Fact term="Alerting">
                <span>
                  {detection.alerting.mode} · coalesce{" "}
                  {detection.alerting.coalesceWindow} · max span{" "}
                  {detection.alerting.maxAlertSpan}
                </span>
              </Fact>
            </dl>
          </div>
        </TabsContent>

        <TabsContent value="runs" className="pt-4">
          <RunHistory
            query={history}
            page={historyPage}
            timeZone={timeZone}
            onPageChange={onPageChange}
            onRetry={onRetryHistory}
          />
        </TabsContent>
      </Tabs>
    </section>
  );
}

function Fact({ term, children }: FactProps) {
  return (
    <div className="flex flex-col gap-0.5">
      <dt className="text-xs font-medium text-muted-foreground">{term}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

function DetectionUnavailable() {
  return (
    <section className="rounded-xl border bg-card px-4 py-6 text-card-foreground sm:px-6">
      <h2
        tabIndex={-1}
        className="text-lg font-semibold tracking-tight outline-none"
      >
        Detection unavailable
      </h2>
      <p className="mt-2 text-sm text-muted-foreground">
        This detection is not registered or is no longer available.
      </p>
      <Button asChild variant="outline" className="mt-4">
        <Link to="/detections">Return to detections</Link>
      </Button>
    </section>
  );
}

function DetailSkeleton() {
  return (
    <div
      aria-busy="true"
      className="rounded-xl border bg-card px-4 py-4 sm:px-6"
    >
      <span className="sr-only">Loading detection…</span>
      <div className="skeleton h-6 w-2/3" />
      <div className="skeleton mt-3 h-4 w-full" />
      <div className="skeleton mt-2 h-4 w-4/5" />
      <div className="mt-6 grid gap-3 sm:grid-cols-2">
        {Array.from({ length: 4 }, (_, index) => (
          <div key={index} className="skeleton h-10 w-full" />
        ))}
      </div>
    </div>
  );
}

function detectionErrorMessage(error: Error): string {
  if (isForbiddenError(error)) {
    return "You do not have permission to view detections.";
  }
  if (error instanceof ApiError) {
    if (error.code === "NETWORK_ERROR") {
      return "Cannot reach Simple SIEM. Try again.";
    }
    if (error.status >= 500) {
      return "Detections are unavailable. Try again.";
    }
  }
  return "Something went wrong. Try again.";
}

function inputStateLabel(
  detection: DetectionItem,
  input: DetectionItem["inputs"][number],
): string {
  if (
    detection.inactiveReason !== null &&
    detection.inactiveReason.includes(input.dataset)
  ) {
    return "Not configured";
  }
  return input.watermark === null ? "Waiting for input" : "Ready";
}

function scheduleLabel(detection: DetectionItem): string {
  const window = formatSpan(detection.schedule.window);
  if (detection.schedule.every === null) {
    return `${window} window, manual only`;
  }
  return `${window}, every ${formatSpan(detection.schedule.every)}`;
}

function formatSpan(value: string): string {
  const match = /^(\d+)([smh])$/.exec(value);
  if (match === null) {
    return value;
  }
  const count = Number(match[1]);
  const unit = match[2] === "h" ? "h" : match[2] === "s" ? "s" : "min";
  return `${count} ${unit}`;
}

function formatDuration(milliseconds: number): string {
  if (milliseconds < 1000) {
    return `${milliseconds} ms`;
  }
  return `${(milliseconds / 1000).toFixed(1)} s`;
}

function attackLabel(tag: string): string {
  return tag.startsWith("attack.") ? tag.slice("attack.".length).toUpperCase() : tag;
}
