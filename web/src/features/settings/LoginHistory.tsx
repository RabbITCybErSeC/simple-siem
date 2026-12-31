import { HistoryIcon, TriangleAlertIcon } from "lucide-react";
import type { ReactNode } from "react";
import { useSearchParams } from "react-router";
import { Badge } from "../../components/ui/badge";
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
import { formatExact } from "../cases/timeRange";
import { EmptyState } from "../shell/EmptyState";
import { useTimeZone } from "../shell/timeZone";
import { useLoginHistory } from "./queries";

const PAGE_SIZE = 20;
const ENTRY_CELL_CLASS =
  "block min-w-0 p-0 whitespace-normal @[40rem]:table-cell @[40rem]:px-3 @[40rem]:py-2";
const ENTRY_ROW_CLASS =
  "grid grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 gap-y-2 p-3 @[40rem]:table-row @[40rem]:p-0 @[40rem]:h-9";

export function LoginHistory() {
  const [searchParams, setSearchParams] = useSearchParams();
  const timeZone = useTimeZone();
  const page = parsePage(searchParams.get("page"));
  const history = useLoginHistory(page, PAGE_SIZE);
  const entries = history.data?.data ?? [];
  const pagination = history.data?.pagination;

  const changePage = (next: number) => {
    const parameters = new URLSearchParams(searchParams);
    if (next <= 1) {
      parameters.delete("page");
    } else {
      parameters.set("page", String(next));
    }
    setSearchParams(parameters);
  };

  return (
    <div className="@container flex max-w-4xl flex-col gap-4">
      <p className="text-sm text-muted-foreground">
        Successful and failed sign-ins attributed to your account, newest
        first. Times are recorded in UTC and shown in{" "}
        {timeZone === "utc" ? "UTC" : "your local time"}.
      </p>
      <div
        role="region"
        aria-label="Login history"
        tabIndex={0}
        className="overflow-hidden rounded-xl border outline-none focus-visible:ring-3 focus-visible:ring-ring [&>[data-slot=table-container]]:overflow-visible"
      >
        <Table
          role="table"
          aria-busy={history.isPending}
          className="block w-full @[40rem]:table [&_th]:h-9 [&_th]:px-3"
        >
          <TableCaption className="sr-only">Login history</TableCaption>
          <TableHeader
            role="rowgroup"
            className="hidden bg-muted/50 text-xs font-medium @[40rem]:table-header-group"
          >
            <TableRow role="row" className="h-9">
              <TableHead
                role="columnheader"
                className="w-px whitespace-nowrap text-muted-foreground"
              >
                Time
              </TableHead>
              <TableHead
                role="columnheader"
                className="w-px whitespace-nowrap text-muted-foreground"
              >
                Outcome
              </TableHead>
              <TableHead
                role="columnheader"
                className="w-32 whitespace-nowrap text-muted-foreground"
              >
                IP address
              </TableHead>
              <TableHead
                role="columnheader"
                className="text-muted-foreground"
              >
                User agent
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody
            role="rowgroup"
            className="block @[40rem]:table-row-group"
          >
            {history.isPending ? (
              [0, 1, 2].map((row) => (
                <TableRow key={row} role="row" className={ENTRY_ROW_CLASS}>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} @[40rem]:w-px`}
                  >
                    <div className="skeleton h-4 w-24" />
                  </TableCell>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} justify-self-end @[40rem]:w-px`}
                  >
                    <div className="skeleton h-5 w-16" />
                  </TableCell>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} col-span-2 @[40rem]:w-32`}
                  >
                    <div className="skeleton mb-1 h-3 w-16 @[40rem]:hidden" />
                    <div className="skeleton h-4 w-20" />
                  </TableCell>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} col-span-2`}
                  >
                    <div className="skeleton mb-1 h-3 w-20 @[40rem]:hidden" />
                    <div className="skeleton h-4 w-48 max-w-full" />
                  </TableCell>
                </TableRow>
              ))
            ) : history.isError ? (
              <StateRow>
                <EmptyState
                  tone="error"
                  icon={TriangleAlertIcon}
                  title="Could not load login history."
                  description="Check your connection and try again."
                  onRetry={() => {
                    void history.refetch();
                  }}
                />
              </StateRow>
            ) : entries.length === 0 ? (
              <StateRow>
                <EmptyState
                  icon={HistoryIcon}
                  title="No login activity recorded yet."
                  description="Successful and failed sign-ins for your account will appear here."
                />
              </StateRow>
            ) : (
              entries.map((entry) => (
                <TableRow key={entry.id} role="row" className={ENTRY_ROW_CLASS}>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} @[40rem]:w-px @[40rem]:whitespace-nowrap`}
                  >
                    <span className="sr-only @[40rem]:hidden">Time: </span>
                    <time
                      dateTime={entry.createdAt}
                      title={formatExact(entry.createdAt, timeZone, "timestamp")}
                      className="tabular-nums"
                    >
                      {formatExact(entry.createdAt, timeZone)}
                    </time>
                  </TableCell>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} justify-self-end @[40rem]:w-px @[40rem]:whitespace-nowrap`}
                  >
                    <span className="sr-only @[40rem]:hidden">Outcome: </span>
                    <Badge
                      variant={
                        entry.outcome === "SUCCESS" ? "secondary" : "destructive"
                      }
                      className="rounded-md"
                    >
                      {entry.outcome === "SUCCESS" ? "Success" : "Failed"}
                    </Badge>
                  </TableCell>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} col-span-2 @[40rem]:w-32 [overflow-wrap:anywhere]`}
                  >
                    <span className="mb-1 block text-xs font-medium text-muted-foreground @[40rem]:hidden">
                      IP address
                    </span>
                    {entry.clientIp === null ? (
                      <span className="block text-muted-foreground">
                        Unavailable
                      </span>
                    ) : (
                      <span className="block font-mono text-[13px]">
                        {entry.clientIp}
                      </span>
                    )}
                  </TableCell>
                  <TableCell
                    role="cell"
                    className={`${ENTRY_CELL_CLASS} col-span-2 [overflow-wrap:anywhere]`}
                  >
                    <span className="mb-1 block text-xs font-medium text-muted-foreground @[40rem]:hidden">
                      User agent
                    </span>
                    {entry.userAgent === null ? (
                      <span className="block text-muted-foreground">
                        Unavailable
                      </span>
                    ) : (
                      <span className="block">{entry.userAgent}</span>
                    )}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>
      {pagination === undefined || pagination.totalItems === 0 ? null : (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <p>
            Page {pagination.page} of {Math.max(pagination.totalPages, 1)} ·{" "}
            {pagination.totalItems}{" "}
            {pagination.totalItems === 1 ? "entry" : "entries"}
          </p>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={page <= 1 || history.isFetching}
              onClick={() => changePage(page - 1)}
            >
              Previous page
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={
                page >= pagination.totalPages || history.isFetching
              }
              onClick={() => changePage(page + 1)}
            >
              Next page
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

function StateRow({ children }: { children: ReactNode }) {
  return (
    <TableRow role="row" className="block @[40rem]:table-row">
      <TableCell
        role="cell"
        colSpan={4}
        className="block p-0 whitespace-normal @[40rem]:table-cell"
      >
        {children}
      </TableCell>
    </TableRow>
  );
}

function parsePage(value: string | null): number {
  if (value === null) {
    return 1;
  }
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : 1;
}
