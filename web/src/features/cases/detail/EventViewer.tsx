import { useEffect, useRef, useState } from "react";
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
import type { TimeZoneSetting } from "../../shell/types";
import { TimeCell } from "../CaseTable";
import { formatExact } from "../timeRange";
import { TableRegion } from "./TableRegion";
import type { TimelineEvidenceEntry } from "./types";

export interface EventViewerProps {
  entries: TimelineEvidenceEntry[];
  timeZone: TimeZoneSetting;
  now: Date;
  onCopy: (value: string) => Promise<boolean>;
}

export interface OcsfField {
  path: string;
  value: string;
}

interface SummarySource {
  path: string;
  label: string;
}

interface SummaryColumn {
  header: string;
  sources: readonly SummarySource[];
  /** Show every present source instead of only the first match. */
  showAll?: boolean;
}

interface SummaryMatch extends SummarySource {
  value: string;
}

interface SummaryValueProps {
  fields: OcsfField[];
  column: SummaryColumn;
}

interface EvidenceRowsProps {
  entry: TimelineEvidenceEntry;
  timeZone: TimeZoneSetting;
  now: Date;
  expanded: boolean;
  rawOpen: boolean;
  onToggle: (id: string) => void;
  onToggleRaw: (id: string) => void;
  onCopy: (value: string) => void;
}

interface FieldTableProps {
  fields: OcsfField[];
  onCopy: (value: string) => void;
}

const SUMMARY_COLUMNS: SummaryColumn[] = [
  {
    header: "User",
    showAll: true,
    sources: [
      { path: "user.name", label: "user" },
      { path: "actor.user.name", label: "actor.user" },
    ],
  },
  {
    header: "Host",
    showAll: true,
    sources: [
      { path: "dst_endpoint.hostname", label: "dst" },
      { path: "src_endpoint.hostname", label: "src" },
    ],
  },
  {
    header: "Status",
    sources: [
      { path: "status", label: "status" },
      { path: "activity_name", label: "activity" },
      { path: "status_id", label: "status_id" },
      { path: "type_uid", label: "type_uid" },
    ],
  },
  {
    header: "Source IP",
    sources: [
      { path: "src_endpoint.ip", label: "src" },
      { path: "dst_endpoint.ip", label: "dst" },
    ],
  },
];

const STATUS_MILLISECONDS = 2_000;

export function EventViewer({
  entries,
  timeZone,
  now,
  onCopy,
}: EventViewerProps) {
  const [expandedIds, setExpandedIds] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  const [rawIds, setRawIds] = useState<ReadonlySet<string>>(() => new Set());
  const [copyStatus, setCopyStatus] = useState<string | null>(null);
  const statusTimer = useRef<number | undefined>(undefined);

  useEffect(() => {
    return () => window.clearTimeout(statusTimer.current);
  }, []);

  async function copy(value: string) {
    let copied = false;
    try {
      copied = await onCopy(value);
    } catch {
      // A rejected clipboard write is reported, not thrown.
    }

    setCopyStatus(copied ? "Copied" : "Could not copy");
    window.clearTimeout(statusTimer.current);
    statusTimer.current = window.setTimeout(
      () => setCopyStatus(null),
      STATUS_MILLISECONDS,
    );
  }

  function toggleExpanded(id: string) {
    setExpandedIds((current) => toggled(current, id));
  }

  function toggleRaw(id: string) {
    setRawIds((current) => toggled(current, id));
  }

  return (
    <div>
      <TableRegion label="Evidence events">
        <Table>
          <TableCaption className="sr-only">Evidence events</TableCaption>
          <TableHeader>
            <TableRow>
              <TableHead>Time</TableHead>
              {SUMMARY_COLUMNS.map((column) => (
                <TableHead key={column.header}>{column.header}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {entries.map((entry) => (
              <EvidenceRows
                key={entry.id}
                entry={entry}
                timeZone={timeZone}
                now={now}
                expanded={expandedIds.has(entry.id)}
                rawOpen={rawIds.has(entry.id)}
                onToggle={toggleExpanded}
                onToggleRaw={toggleRaw}
                onCopy={copy}
              />
            ))}
          </TableBody>
        </Table>
      </TableRegion>
      <p role="status" className="sr-only">
        {copyStatus}
      </p>
    </div>
  );
}

function EvidenceRows({
  entry,
  timeZone,
  now,
  expanded,
  rawOpen,
  onToggle,
  onToggleRaw,
  onCopy,
}: EvidenceRowsProps) {
  if (entry.ocsf === null) {
    return (
      <TableRow>
        <TableCell>
          <TimeCell value={entry.at} timeZone={timeZone} now={now} />
        </TableCell>
        <TableCell
          colSpan={SUMMARY_COLUMNS.length}
          className="whitespace-normal"
        >
          <span>Event no longer cached</span>
          <span className="ml-2 font-mono text-xs text-muted-foreground">
            {`alert ${entry.alertId}, source ${entry.sourceId}`}
          </span>
        </TableCell>
      </TableRow>
    );
  }

  const detailId = `event-fields-${entry.id}`;
  const rawId = `${detailId}-raw`;
  const fields = flattenOcsf(entry.ocsf);

  return (
    <>
      <TableRow>
        <TableCell>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="mr-2"
            aria-expanded={expanded}
            aria-controls={detailId}
            aria-label={`Show fields for ${formatExact(entry.at, timeZone, "timestamp")}`}
            onClick={() => onToggle(entry.id)}
          >
            {expanded ? "Hide" : "Show"}
          </Button>
          <TimeCell value={entry.at} timeZone={timeZone} now={now} />
        </TableCell>
        {SUMMARY_COLUMNS.map((column) => (
          <TableCell key={column.header}>
            <SummaryValue fields={fields} column={column} />
          </TableCell>
        ))}
      </TableRow>
      {expanded ? (
        <TableRow id={detailId}>
          <TableCell
            colSpan={SUMMARY_COLUMNS.length + 1}
            className="bg-muted/30 p-4 whitespace-normal"
          >
            <FieldTable fields={fields} onCopy={onCopy} />
            <div className="mt-3">
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-expanded={rawOpen}
                aria-controls={rawId}
                onClick={() => onToggleRaw(entry.id)}
              >
                Raw JSON
              </Button>
              {rawOpen ? (
                <pre
                  id={rawId}
                  className="mt-2 overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs"
                >
                  {JSON.stringify(entry.ocsf, null, 2)}
                </pre>
              ) : null}
            </div>
          </TableCell>
        </TableRow>
      ) : null}
    </>
  );
}

function SummaryValue({ fields, column }: SummaryValueProps) {
  const matches = summaryMatches(fields, column);
  if (matches.length === 0) {
    return <span className="font-mono">—</span>;
  }
  return (
    <div className="flex flex-col gap-0.5">
      {matches.map((match) => (
        <span
          key={match.path}
          className="flex flex-wrap items-baseline gap-x-1.5"
        >
          <span className="font-mono break-all">{match.value}</span>{" "}
          <span className="font-sans text-xs text-muted-foreground">
            {match.label}
          </span>
        </span>
      ))}
    </div>
  );
}

function summaryMatches(
  fields: OcsfField[],
  column: SummaryColumn,
): SummaryMatch[] {
  const matches: SummaryMatch[] = [];
  for (const source of column.sources) {
    const match = fields.find((field) => field.path === source.path);
    if (match === undefined || match.value === "") {
      continue;
    }
    matches.push({ ...source, value: match.value });
    if (column.showAll !== true) {
      break;
    }
  }
  return matches;
}

function FieldTable({ fields, onCopy }: FieldTableProps) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Field</TableHead>
          <TableHead>Value</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {fields.map((field) => (
          <TableRow key={field.path}>
            <th
              scope="row"
              className="w-px p-2 text-left align-middle font-mono text-xs font-medium whitespace-nowrap"
            >
              {field.path}
            </th>
            <TableCell className="whitespace-normal">
              <div className="flex items-start justify-between gap-2">
                <span className="min-w-0 font-mono break-all">
                  {field.value}
                </span>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="shrink-0"
                  aria-label={`Copy ${field.path}`}
                  onClick={() => onCopy(field.value)}
                >
                  Copy
                </Button>
              </div>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export function flattenOcsf(ocsf: Record<string, unknown>): OcsfField[] {
  const fields: OcsfField[] = [];
  appendFields(ocsf, "", fields);
  return fields;
}

function appendFields(
  value: unknown,
  path: string,
  fields: OcsfField[],
): void {
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      appendFields(item, `${path}[${index}]`, fields);
    });
    return;
  }

  if (isRecord(value)) {
    for (const [key, child] of Object.entries(value)) {
      appendFields(child, path === "" ? key : `${path}.${key}`, fields);
    }
    return;
  }

  fields.push({ path, value: String(value) });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function toggled(current: ReadonlySet<string>, id: string): Set<string> {
  const next = new Set(current);
  if (next.has(id)) {
    next.delete(id);
  } else {
    next.add(id);
  }
  return next;
}
