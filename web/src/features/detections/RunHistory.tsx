import {
  ChevronLeftIcon,
  ChevronRightIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { Button } from "../../components/ui/button";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import { TableRegion } from "../cases/detail/TableRegion";
import { EmptyState } from "../shell/EmptyState";
import type { TimeZoneSetting } from "../shell/types";
import { formatExact } from "../cases/timeRange";
import type {
  DetectionHistoryItem,
  DetectionHistoryResponse,
  DetectionRunStatus,
} from "./types";

const RESULT_LABELS: Record<DetectionRunStatus, string> = {
  OK: "Succeeded",
  PARTIAL_INPUT: "Partial input",
  FAILED: "Failed",
  TIMED_OUT: "Timed out",
  BUDGET_EXCEEDED: "Budget exceeded",
  CANCELED: "Canceled",
  SKIPPED: "Skipped",
};

interface RunHistoryProps {
  query: {
    data: DetectionHistoryResponse | undefined;
    error: Error | null;
    isPending: boolean;
    isFetching: boolean;
    dataUpdatedAt: number;
  };
  page: number;
  timeZone: TimeZoneSetting;
  onPageChange: (page: number) => void;
  onRetry: () => void;
}

export function RunHistory({
  query,
  page,
  timeZone,
  onPageChange,
  onRetry,
}: RunHistoryProps) {
  const data = query.data;
  const isStale = query.error !== null && data !== undefined;
  const updatedAt =
    query.dataUpdatedAt > 0
      ? formatExact(
          new Date(query.dataUpdatedAt).toISOString(),
          timeZone,
          "timestamp",
        )
      : null;

  if (query.isPending && data === undefined) {
    return <HistorySkeleton />;
  }
  if (query.error !== null && data === undefined) {
    return (
      <div className="rounded-xl border">
        <EmptyState
          tone="error"
          icon={TriangleAlertIcon}
          title="Run history is unavailable. Try again."
          onRetry={onRetry}
        />
      </div>
    );
  }
  if (data === undefined) {
    return null;
  }

  const pagination = data.pagination;
  const pageOutOfRange =
    data.data.length === 0 &&
    pagination.totalPages > 0 &&
    page > pagination.totalPages;
  const currentPage = Math.min(page, Math.max(pagination.totalPages, 1));
  const previousPage = pageOutOfRange ? pagination.totalPages : currentPage - 1;

  return (
    <div className="flex flex-col gap-3">
      {isStale ? (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-sm"
        >
          <span>
            Refresh failed. Showing the last known runs
            {updatedAt === null ? "" : ` from ${updatedAt}`}.
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="sm:ml-auto"
            onClick={onRetry}
          >
            Retry
          </Button>
        </div>
      ) : null}

      {data.data.length === 0 ? (
        <div className="rounded-xl border">
          {pageOutOfRange ? (
            <EmptyState
              icon={TriangleAlertIcon}
              title="No runs on this page."
              description={`Available pages: 1 to ${pagination.totalPages}.`}
              action={
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => onPageChange(1)}
                >
                  Go to first page
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={TriangleAlertIcon}
              title="No runs recorded yet."
              description="Scheduled and manual runs appear here after they finish."
            />
          )}
        </div>
      ) : (
        <>
          <div className="hidden md:block">
            <TableRegion label="Run history">
              <Table className="[&_td]:px-3 [&_th]:h-9 [&_th]:px-3">
                <TableCaption className="sr-only">Run history</TableCaption>
                <TableHeader className="bg-muted/50 text-xs font-medium">
                  <TableRow className="h-9">
                    <TableHead className="text-muted-foreground">Started</TableHead>
                    <TableHead className="w-px text-muted-foreground">Mode</TableHead>
                    <TableHead className="text-muted-foreground">Result</TableHead>
                    <TableHead className="w-px text-right text-muted-foreground">
                      Duration
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.data.map((run) => (
                    <RunRow key={run.id} run={run} timeZone={timeZone} />
                  ))}
                </TableBody>
              </Table>
            </TableRegion>
          </div>
          <ul
            aria-label="Run history"
            className="divide-y divide-border overflow-hidden rounded-xl border md:hidden"
          >
            {data.data.map((run) => (
              <RunListItem key={run.id} run={run} timeZone={timeZone} />
            ))}
          </ul>
        </>
      )}

      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-muted-foreground">
        <span className="tabular-nums">
          {pagination.totalItems === 1
            ? "1 run"
            : `${pagination.totalItems} runs`}
        </span>
        {pagination.totalPages > 0 && !pageOutOfRange ? (
          <span className="tabular-nums" aria-live="polite">
            {`Page ${currentPage} of ${pagination.totalPages}`}
          </span>
        ) : null}
        <div className="flex items-center gap-2 sm:ml-auto">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={previousPage <= 0 || query.isFetching}
            onClick={() => onPageChange(previousPage)}
          >
            <ChevronLeftIcon aria-hidden="true" />
            Previous page
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={
              pagination.totalPages === 0 ||
              currentPage >= pagination.totalPages ||
              query.isFetching
            }
            onClick={() => onPageChange(currentPage + 1)}
          >
            Next page
            <ChevronRightIcon aria-hidden="true" />
          </Button>
        </div>
      </div>
    </div>
  );
}

function RunRow({
  run,
  timeZone,
}: {
  run: DetectionHistoryItem;
  timeZone: TimeZoneSetting;
}) {
  return (
    <TableRow className="h-9">
      <TableCell className="whitespace-nowrap">
        <span className="tabular-nums">
          {formatExact(run.startedAt, timeZone, "timestamp")}
        </span>
        <div className="text-xs text-muted-foreground">
          {runTriggerLabel(run)}
        </div>
      </TableCell>
      <TableCell className="w-px whitespace-nowrap">
        {runModeLabel(run)}
      </TableCell>
      <TableCell className="min-w-40 whitespace-normal">
        <span>{runResultLabel(run)}</span>
        {run.error === null ? null : (
          <div className="text-xs text-muted-foreground">{run.error}</div>
        )}
      </TableCell>
      <TableCell className="w-px text-right whitespace-nowrap tabular-nums">
        {formatRunDuration(run.durationMs)}
      </TableCell>
    </TableRow>
  );
}

function RunListItem({
  run,
  timeZone,
}: {
  run: DetectionHistoryItem;
  timeZone: TimeZoneSetting;
}) {
  return (
    <li className="flex min-w-0 flex-col gap-1 px-3 py-2.5 text-sm">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <span className="font-medium">{runResultLabel(run)}</span>
        <span className="text-xs text-muted-foreground tabular-nums">
          {formatRunDuration(run.durationMs)}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted-foreground">
        <time dateTime={run.startedAt} className="tabular-nums">
          {formatExact(run.startedAt, timeZone, "timestamp")}
        </time>
        <span aria-hidden="true">·</span>
        <span>{`${runModeLabel(run)} mode`}</span>
        <span aria-hidden="true">·</span>
        <span>{runTriggerLabel(run)}</span>
      </div>
      {run.error === null ? null : (
        <p className="wrap-break-word text-xs text-muted-foreground">
          {run.error}
        </p>
      )}
    </li>
  );
}

function runResultLabel(run: DetectionHistoryItem): string {
  const isSkipped =
    run.status === "FAILED" && run.error !== null && run.error.startsWith("skipped");
  return isSkipped ? "Skipped" : RESULT_LABELS[run.status];
}

function runModeLabel(run: DetectionHistoryItem): string {
  return run.mode === "ENABLED" ? "Enabled" : "Shadow";
}

function runTriggerLabel(run: DetectionHistoryItem): string {
  return run.trigger === "SCHEDULED" ? "Scheduled" : "Manual";
}

function HistorySkeleton() {
  return (
    <div aria-busy="true" className="overflow-hidden rounded-xl border">
      <span className="sr-only">Loading run history…</span>
      {Array.from({ length: 4 }, (_, index) => (
        <div
          key={index}
          className="flex flex-col gap-2 border-b px-3 py-3 last:border-b-0 md:flex-row md:items-center md:gap-4"
        >
          <div className="skeleton h-4 w-40 max-w-full" />
          <div className="skeleton h-3 w-28 md:h-4 md:w-16" />
          <div className="skeleton h-3 w-32 md:h-4 md:w-24" />
          <div className="skeleton h-3 w-12 md:ml-auto md:h-4" />
        </div>
      ))}
    </div>
  );
}

function formatRunDuration(milliseconds: number): string {
  if (milliseconds < 1000) {
    return `${milliseconds} ms`;
  }
  return `${(milliseconds / 1000).toFixed(1)} s`;
}
