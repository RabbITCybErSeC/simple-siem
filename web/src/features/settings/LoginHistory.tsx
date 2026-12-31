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
    <div className="flex max-w-4xl flex-col gap-4">
      <p className="text-sm text-muted-foreground">
        Successful and failed sign-ins attributed to your account, newest
        first. Times are recorded in UTC and shown in{" "}
        {timeZone === "utc" ? "UTC" : "your local time"}.
      </p>
      <div
        role="region"
        aria-label="Login history"
        tabIndex={0}
        className="overflow-x-auto rounded-xl border outline-none focus-visible:ring-3 focus-visible:ring-ring [&>[data-slot=table-container]]:overflow-visible"
      >
        <Table
          aria-busy={history.isPending}
          className="[&_td]:px-3 [&_th]:h-9 [&_th]:px-3"
        >
          <TableCaption className="sr-only">Login history</TableCaption>
          <TableHeader className="bg-muted/50 text-xs font-medium">
            <TableRow className="h-9">
              <TableHead className="w-px whitespace-nowrap text-muted-foreground">
                Time
              </TableHead>
              <TableHead className="w-px whitespace-nowrap text-muted-foreground">
                Outcome
              </TableHead>
              <TableHead className="w-px whitespace-nowrap text-muted-foreground">
                IP address
              </TableHead>
              <TableHead className="w-full text-muted-foreground">
                User agent
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {history.isPending ? (
              [0, 1, 2].map((row) => (
                <TableRow key={row}>
                  <TableCell>
                    <div className="skeleton h-4 w-24" />
                  </TableCell>
                  <TableCell>
                    <div className="skeleton h-5 w-16" />
                  </TableCell>
                  <TableCell>
                    <div className="skeleton h-4 w-28" />
                  </TableCell>
                  <TableCell>
                    <div className="skeleton h-4 w-48" />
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
                <TableRow key={entry.id} className="h-9">
                  <TableCell className="whitespace-nowrap">
                    <time
                      dateTime={entry.createdAt}
                      title={formatExact(entry.createdAt, timeZone, "timestamp")}
                    >
                      {formatExact(entry.createdAt, timeZone)}
                    </time>
                  </TableCell>
                  <TableCell>
                    <Badge
                      variant={
                        entry.outcome === "SUCCESS" ? "secondary" : "destructive"
                      }
                      className="rounded-md"
                    >
                      {entry.outcome === "SUCCESS" ? "Success" : "Failed"}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    {entry.clientIp === null ? (
                      <span className="text-muted-foreground">Unavailable</span>
                    ) : (
                      <span className="font-mono text-[13px]">
                        {entry.clientIp}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="whitespace-normal break-words">
                    {entry.userAgent === null ? (
                      <span className="text-muted-foreground">Unavailable</span>
                    ) : (
                      entry.userAgent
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
    <TableRow>
      <TableCell colSpan={4} className="p-0 whitespace-normal">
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
