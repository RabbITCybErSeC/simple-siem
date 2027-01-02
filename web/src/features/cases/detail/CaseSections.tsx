import {
  ActivityIcon,
  InboxIcon,
  ListIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { useState } from "react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../../components/ui/table";
import { EmptyState } from "../../shell/EmptyState";
import type { TimeZoneSetting } from "../../shell/types";
import {
  OUTCOME_LABELS,
  SEVERITY_STYLES,
  TimeCell,
  useMinuteNow,
} from "../CaseTable";
import { caseDetailPath, defaultCaseDetailState } from "../urlState";
import type {
  CaseOutcome,
  CaseQueueState,
  CaseStatus,
} from "../types";
import { closureReasonLabel } from "./CloseCaseDialog";
import { copyText } from "./clipboard";
import { EventViewer } from "./EventViewer";
import { useCaseAlerts, useCaseTimeline } from "./queries";
import {
  CaseAccessLostError,
  isCaseAccessLoss,
  useCaseAccessState,
} from "../queries";
import { TableRegion } from "./TableRegion";
import type {
  AlertSummary,
  CaseDetail as CaseDetailData,
  TimelineActivityEntry,
  TimelineEntry,
  TimelineEvidenceEntry,
} from "./types";

interface OverviewProps {
  detail: CaseDetailData;
  queueState: CaseQueueState;
  timeZone: TimeZoneSetting;
}

export const STATUS_LABELS: Record<CaseStatus, string> = {
  OPEN: "Open",
  IN_PROGRESS: "In progress",
  CLOSED: "Closed",
};

interface DescriptionProps {
  term: string;
  children: ReactNode;
}

interface AlertsSectionProps {
  caseId: string;
  timeZone: TimeZoneSetting;
}

interface AlertRowProps {
  alert: AlertSummary;
  timeZone: TimeZoneSetting;
  now: Date;
}

interface TimelineSectionProps {
  caseId: string;
  kind?: "ACTIVITY";
  timeZone: TimeZoneSetting;
}

interface ActivityItemProps {
  entry: TimelineActivityEntry;
  timeZone: TimeZoneSetting;
  now: Date;
}

type TimelineItem =
  | { kind: "evidence"; entries: TimelineEvidenceEntry[] }
  | { kind: "activity"; entry: TimelineActivityEntry };

export function Overview({ detail, queueState, timeZone }: OverviewProps) {
  const now = useMinuteNow();

  return (
    <div className="rounded-xl border bg-card px-4 py-3">
      <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-sm sm:grid-cols-[8rem_minmax(0,1fr)]">
        <Description term="Title">
          <span className="wrap-break-word">{detail.title}</span>
        </Description>
        <Description term="Status">{STATUS_LABELS[detail.status]}</Description>
        <Description term="Severity">
          {SEVERITY_STYLES[detail.severity].label}
        </Description>
        <Description term="Assignee">
          {detail.assignee?.displayName ?? "Unassigned"}
        </Description>
        <Description term="Created">
          <TimeCell value={detail.createdAt} timeZone={timeZone} now={now} />
        </Description>
        <Description term="First event">
          <TimeCell value={detail.firstEventAt} timeZone={timeZone} now={now} />
        </Description>
        <Description term="Last event">
          <TimeCell value={detail.lastEventAt} timeZone={timeZone} now={now} />
        </Description>
        {detail.closedAt === null ? null : (
          <Description term="Closed">
            <TimeCell value={detail.closedAt} timeZone={timeZone} now={now} />
          </Description>
        )}
        {detail.closedBy === null ? null : (
          <Description term="Closed by">
            {detail.closedBy.displayName}
          </Description>
        )}
        {detail.outcome === null ? null : (
          <Description term="Outcome">
            {OUTCOME_LABELS[detail.outcome]}
          </Description>
        )}
        {detail.closureReason === null ? null : (
          <Description term="Closure reason">
            {closureReasonLabel(detail.closureReason)}
          </Description>
        )}
        {detail.conclusion === null ? null : (
          <Description term="Conclusion">
            <p className="wrap-break-word whitespace-pre-wrap">
              {detail.conclusion}
            </p>
          </Description>
        )}
        {detail.linkedCases.length === 0 ? null : (
          <Description term="Linked cases">
            <div className="flex flex-col gap-1">
              {detail.linkedCases.map((linked) => (
                <Link
                  key={linked.id}
                  to={caseDetailPath(
                    linked.caseNumber,
                    queueState,
                    defaultCaseDetailState,
                  )}
                  className="wrap-break-word text-primary underline-offset-4 hover:underline"
                >
                  {`#${linked.caseNumber} ${linked.title}`}
                </Link>
              ))}
            </div>
          </Description>
        )}
      </dl>
    </div>
  );
}

function Description({ term, children }: DescriptionProps) {
  return (
    <>
      <dt className="text-xs font-medium text-muted-foreground">{term}</dt>
      <dd className="min-w-0">{children}</dd>
    </>
  );
}

export function AlertsSection({ caseId, timeZone }: AlertsSectionProps) {
  const alertQuery = useCaseAlerts(caseId);
  const caseAccess = useCaseAccessState();
  const [seenAlertAccess] = useState(caseAccess.alert);
  const hiddenForAlertLoss = caseAccess.alert !== seenAlertAccess;
  const now = useMinuteNow();
  const alerts = alertQuery.data?.pages.flatMap((page) => page.data) ?? [];

  if (hiddenForAlertLoss) {
    return (
      <EmptyState
        tone="error"
        icon={TriangleAlertIcon}
        title="You do not have permission to view the case alerts."
      />
    );
  }
  if (alertQuery.isPending) {
    return (
      <div aria-busy="true" className="flex flex-col gap-3">
        <span className="sr-only">Loading alerts…</span>
        {Array.from({ length: 3 }, (_, index) => (
          <div key={index} className="flex items-center justify-between gap-4">
            <div className="skeleton h-4 w-3/5" />
            <div className="skeleton h-4 w-16" />
          </div>
        ))}
      </div>
    );
  }
  if (alertQuery.isError) {
    const accessLost =
      isCaseAccessLoss(alertQuery.error) ||
      alertQuery.error instanceof CaseAccessLostError;
    return (
      <EmptyState
        tone="error"
        icon={TriangleAlertIcon}
        title={
          accessLost
            ? "You do not have permission to view the case alerts."
            : "Could not load the case alerts."
        }
        onRetry={
          accessLost ? undefined : () => void alertQuery.refetch()
        }
      />
    );
  }
  if (alerts.length === 0) {
    return <EmptyState icon={InboxIcon} title="No alerts." />;
  }

  return (
    <div>
      <TableRegion label="Alerts">
        <Table aria-busy={alertQuery.isFetchingNextPage}>
          <TableCaption className="sr-only">Alerts</TableCaption>
          <TableHeader>
            <TableRow>
              <TableHead>Title</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead>Detection</TableHead>
              <TableHead>Evidence</TableHead>
              <TableHead>Occurrences</TableHead>
              <TableHead>First event</TableHead>
              <TableHead>Last event</TableHead>
              <TableHead>Disposition</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {alerts.map((alert) => (
              <AlertRow
                key={alert.id}
                alert={alert}
                timeZone={timeZone}
                now={now}
              />
            ))}
          </TableBody>
        </Table>
      </TableRegion>
      {alertQuery.hasNextPage ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="mt-3"
          disabled={alertQuery.isFetchingNextPage}
          onClick={() => void alertQuery.fetchNextPage()}
        >
          Load more
        </Button>
      ) : null}
    </div>
  );
}

function AlertRow({ alert, timeZone, now }: AlertRowProps) {
  const severity = SEVERITY_STYLES[alert.severity];

  return (
    <TableRow>
      <TableCell className="font-medium">{alert.title}</TableCell>
      <TableCell>
        <Badge className={severity.className}>{severity.label}</Badge>
      </TableCell>
      <TableCell>
        <span className="font-mono">{alert.detectionId}</span>{" "}
        <span className="text-muted-foreground">{alert.detectionVersion}</span>
      </TableCell>
      <TableCell>{alert.evidenceCount}</TableCell>
      <TableCell>{alert.occurrenceCount}</TableCell>
      <TableCell>
        <TimeCell value={alert.firstEventAt} timeZone={timeZone} now={now} />
      </TableCell>
      <TableCell>
        <TimeCell value={alert.lastEventAt} timeZone={timeZone} now={now} />
      </TableCell>
      <TableCell>{alertDisposition(alert)}</TableCell>
    </TableRow>
  );
}

export function TimelineSection({
  caseId,
  kind,
  timeZone,
}: TimelineSectionProps) {
  const timelineQuery = useCaseTimeline(caseId, kind);
  const caseAccess = useCaseAccessState();
  const [seenAlertAccess] = useState(caseAccess.alert);
  const hiddenForAlertLoss = caseAccess.alert !== seenAlertAccess;
  const now = useMinuteNow();
  const entries = ascending(
    timelineQuery.data?.pages.flatMap((page) => page.data) ?? [],
  );
  const items = timelineItems(entries);
  const activityOnly = kind === "ACTIVITY";

  if (hiddenForAlertLoss) {
    return (
      <EmptyState
        tone="error"
        icon={TriangleAlertIcon}
        title={
          activityOnly
            ? "You do not have permission to view the case activity."
            : "You do not have permission to view the case timeline."
        }
      />
    );
  }
  if (timelineQuery.isPending) {
    return (
      <div aria-busy="true" className="flex flex-col gap-3">
        <span className="sr-only">
          {activityOnly ? "Loading activity…" : "Loading timeline…"}
        </span>
        {Array.from({ length: 3 }, (_, index) => (
          <div key={index} className="flex items-center gap-3">
            <div className="skeleton size-2 rounded-full" />
            <div className="skeleton h-4 w-3/5" />
            <div className="skeleton ml-auto h-4 w-16" />
          </div>
        ))}
      </div>
    );
  }
  if (timelineQuery.isError) {
    const accessLost =
      isCaseAccessLoss(timelineQuery.error) ||
      timelineQuery.error instanceof CaseAccessLostError;
    return (
      <EmptyState
        tone="error"
        icon={TriangleAlertIcon}
        title={
          accessLost
            ? activityOnly
              ? "You do not have permission to view the case activity."
              : "You do not have permission to view the case timeline."
            : activityOnly
              ? "Could not load the case activity."
              : "Could not load the case timeline."
        }
        onRetry={
          accessLost ? undefined : () => void timelineQuery.refetch()
        }
      />
    );
  }
  if (entries.length === 0) {
    return (
      <EmptyState
        icon={activityOnly ? ActivityIcon : ListIcon}
        title={activityOnly ? "No activity." : "No timeline entries."}
      />
    );
  }

  return (
    <div>
      <ol
        aria-label={activityOnly ? "Activity" : "Timeline"}
        className="flex flex-col gap-3"
      >
        {items.map((item) =>
          item.kind === "evidence" ? (
            <li key={item.entries[0].id}>
              <EventViewer
                entries={item.entries}
                timeZone={timeZone}
                now={now}
                onCopy={copyText}
              />
            </li>
          ) : (
            <ActivityItem
              key={item.entry.id}
              entry={item.entry}
              timeZone={timeZone}
              now={now}
            />
          ),
        )}
      </ol>
      {timelineQuery.hasNextPage ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="mt-3"
          disabled={timelineQuery.isFetchingNextPage}
          onClick={() => void timelineQuery.fetchNextPage()}
        >
          Load more
        </Button>
      ) : null}
    </div>
  );
}

function ActivityItem({ entry, timeZone, now }: ActivityItemProps) {
  return (
    <li className="flex items-baseline gap-3 text-sm">
      <span className="shrink-0 whitespace-nowrap">
        <TimeCell value={entry.at} timeZone={timeZone} now={now} />
      </span>
      <span className="min-w-0 wrap-break-word">{activitySentence(entry)}</span>
    </li>
  );
}

function alertDisposition(alert: AlertSummary): string {
  const outcome =
    alert.outcome === null ? undefined : OUTCOME_LABELS[alert.outcome];
  const reason =
    alert.closureReason === null
      ? undefined
      : closureReasonLabel(alert.closureReason);
  const words = [outcome, reason].filter((word) => word !== undefined);
  return words.length === 0 ? "—" : words.join(", ");
}

function ascending(entries: TimelineEntry[]): TimelineEntry[] {
  return [...entries].sort((left, right) => {
    const difference = Date.parse(left.at) - Date.parse(right.at);
    return difference !== 0 ? difference : left.id.localeCompare(right.id);
  });
}

function timelineItems(entries: TimelineEntry[]): TimelineItem[] {
  const items: TimelineItem[] = [];
  for (const entry of entries) {
    if (entry.kind === "EVIDENCE") {
      const last = items[items.length - 1];
      if (last?.kind === "evidence") {
        last.entries.push(entry);
      } else {
        items.push({ kind: "evidence", entries: [entry] });
      }
    } else {
      items.push({ kind: "activity", entry });
    }
  }
  return items;
}

function activitySentence(entry: TimelineActivityEntry): string {
  const actor = entry.actor?.displayName ?? "System";

  switch (entry.action) {
    case "CASE_CREATED":
      return "Case created";
    case "ALERT_ADDED":
      return "Alert added";
    case "ASSIGNED": {
      const assignee = nameOf(entry.details.assignee) ?? "Unassigned";
      return `${actor} assigned the case to ${assignee}`;
    }
    case "UNASSIGNED":
      return `${actor} unassigned the case`;
    case "STATUS_CHANGED":
      return `Status changed from ${statusLabel(entry.details.from)} to ${statusLabel(entry.details.to)}`;
    case "CLOSED":
      return `Closed as ${outcomeLabel(entry.details.outcome)}: ${closureReasonLabel(entry.details.closureReason)}`;
    case "RECURRENCE_LINKED": {
      const recurrenceNumber = entry.details.caseNumber;
      return `Linked to recurrence #${
        typeof recurrenceNumber === "number" ? recurrenceNumber : "?"
      }`;
    }
    default:
      return `Activity: ${entry.action}`;
  }
}

function nameOf(value: unknown): string | undefined {
  if (typeof value !== "object" || value === null) {
    return undefined;
  }
  const name = (value as { displayName?: unknown }).displayName;
  return typeof name === "string" ? name : undefined;
}

function statusLabel(value: unknown): string {
  if (typeof value === "string" && value in STATUS_LABELS) {
    return STATUS_LABELS[value as CaseStatus];
  }
  return typeof value === "string" ? value : "unknown";
}

function outcomeLabel(value: unknown): string {
  if (typeof value === "string" && value in OUTCOME_LABELS) {
    return OUTCOME_LABELS[value as CaseOutcome];
  }
  return typeof value === "string" ? value : "unknown";
}
