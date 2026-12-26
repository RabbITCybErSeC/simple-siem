import { useState } from "react";
import { Bar, BarChart, ReferenceArea, XAxis, YAxis } from "recharts";
import { Button } from "../../components/ui/button";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "../../components/ui/chart";
import type { TimeZoneSetting } from "../shell/types";
import {
  formatExact,
  toSecondIso,
  UNIT_MILLISECONDS,
  type TimeUnit,
} from "./timeRange";
import type { CaseHistogram, TimeRange } from "./types";

export interface TrendChartProps {
  histogram: CaseHistogram | undefined;
  timeZone: TimeZoneSetting;
  loading: boolean;
  error: boolean;
  canZoom?: boolean;
  timeWindowLabel?: string;
  onRetry: () => void;
  onZoom: (range: TimeRange) => void;
  onReset?: () => void;
}

interface BucketSeries {
  start: string;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
}

interface DragSelection {
  startIndex: number;
  endIndex: number;
}

// Labels only: ChartStyle skips the inline <style> without color or theme.
const chartConfig = {
  HIGH: { label: "High" },
  MEDIUM: { label: "Medium" },
  LOW: { label: "Low" },
} satisfies ChartConfig;

const severityOrder = ["HIGH", "MEDIUM", "LOW"] as const;

const SEVERITY_SWATCHES: Record<(typeof severityOrder)[number], string> = {
  HIGH: "bg-severity-high",
  MEDIUM: "bg-severity-medium",
  LOW: "bg-severity-low",
};

const TREND_HINT =
  "Drag across the bars to zoom; use the time range picker from the keyboard.";

const tickFormats: Record<TimeZoneSetting, Intl.DateTimeFormat> = {
  local: new Intl.DateTimeFormat("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  }),
  utc: new Intl.DateTimeFormat("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZone: "UTC",
  }),
};

const dateTickFormats: Record<TimeZoneSetting, Intl.DateTimeFormat> = {
  local: new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" }),
  utc: new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  }),
};

export function zoomRange(
  histogram: CaseHistogram | undefined,
  fromIndex: number,
  toIndex: number,
): TimeRange | undefined {
  if (histogram === undefined || fromIndex === toIndex) {
    return undefined;
  }

  const startIndex = Math.min(fromIndex, toIndex);
  const endIndex = Math.max(fromIndex, toIndex);
  const startBucket = histogram.buckets[startIndex];
  const endBucket = histogram.buckets[endIndex];
  if (startBucket === undefined || endBucket === undefined) {
    return undefined;
  }

  const startMilliseconds = Date.parse(startBucket.start);
  const nextStart = histogram.buckets[endIndex + 1]?.start;
  const intervalMilliseconds = parseInterval(histogram.interval);
  const endMilliseconds =
    nextStart === undefined
      ? intervalMilliseconds === undefined
        ? Number.NaN
        : Date.parse(endBucket.start) + intervalMilliseconds
      : Date.parse(nextStart);

  if (
    Number.isNaN(startMilliseconds) ||
    Number.isNaN(endMilliseconds) ||
    endMilliseconds <= startMilliseconds
  ) {
    return undefined;
  }

  return {
    from: toSecondIso(new Date(startMilliseconds)),
    to: toSecondIso(new Date(endMilliseconds)),
  };
}

export function TrendChart({
  histogram,
  timeZone,
  loading,
  error,
  canZoom = true,
  timeWindowLabel,
  onRetry,
  onZoom,
  onReset,
}: TrendChartProps) {
  const [drag, setDrag] = useState<DragSelection | undefined>();

  const buckets = histogram?.buckets ?? [];
  const data: BucketSeries[] = buckets.map((bucket) => ({
    start: bucket.start,
    HIGH: bucket.counts.HIGH,
    MEDIUM: bucket.counts.MEDIUM,
    LOW: bucket.counts.LOW,
  }));
  const intervalMilliseconds = parseInterval(histogram?.interval);
  const hasCases = data.some(
    (bucket) => bucket.HIGH + bucket.MEDIUM + bucket.LOW > 0,
  );
  const dragRange =
    drag === undefined
      ? undefined
      : zoomRange(histogram, drag.startIndex, drag.endIndex);

  function bucketIndex(label: string | undefined): number | undefined {
    if (label === undefined) {
      return undefined;
    }
    const index = buckets.findIndex((bucket) => bucket.start === label);
    return index === -1 ? undefined : index;
  }

  function handleMouseDown(state: unknown) {
    if (!canZoom) {
      return;
    }
    const index = bucketIndex(activeLabel(state));
    if (index !== undefined) {
      setDrag({ startIndex: index, endIndex: index });
    }
  }

  function handleMouseMove(state: unknown) {
    if (drag === undefined || !canZoom) {
      return;
    }
    const index = bucketIndex(activeLabel(state));
    if (index !== undefined && index !== drag.endIndex) {
      setDrag({ ...drag, endIndex: index });
    }
  }

  function handleMouseUp(state: unknown) {
    if (drag === undefined || !canZoom) {
      return;
    }
    const index = bucketIndex(activeLabel(state)) ?? drag.endIndex;
    setDrag(undefined);
    const range = zoomRange(histogram, drag.startIndex, index);
    if (range !== undefined) {
      onZoom(range);
    }
  }

  const selectedFrom =
    drag === undefined
      ? undefined
      : buckets[Math.min(drag.startIndex, drag.endIndex)]?.start;
  const selectedTo =
    drag === undefined
      ? undefined
      : buckets[Math.max(drag.startIndex, drag.endIndex)]?.start;

  return (
    <section
      aria-labelledby="trend-title"
      className="rounded-xl border bg-card px-4 py-3"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span id="trend-title" className="text-sm font-medium">
          Cases over time by severity
        </span>
        {timeWindowLabel === undefined ? null : (
          <span
            data-slot="trend-window"
            className="text-xs text-muted-foreground"
          >
            Chart window: {timeWindowLabel}
          </span>
        )}
        <div className="ml-auto flex items-center gap-2">
          {canZoom && onReset !== undefined && (
            <Button type="button" variant="outline" size="xs" onClick={onReset}>
              Reset zoom
            </Button>
          )}
          <div
            aria-hidden="true"
            data-slot="trend-legend"
            className="flex items-center gap-3 text-xs text-muted-foreground"
          >
            {severityOrder.map((severity) => (
              <span key={severity} className="flex items-center gap-1.5">
                <span
                  className={`size-2 rounded-[2px] ${SEVERITY_SWATCHES[severity]}`}
                />
                {chartConfig[severity].label}
              </span>
            ))}
          </div>
        </div>
      </div>
      <p className="sr-only">{TREND_HINT}</p>
      {dragRange === undefined ? null : (
        <p
          aria-live="polite"
          className="mt-1 text-xs text-muted-foreground tabular-nums"
        >
          {formatExact(dragRange.from, timeZone, "timestamp")} →{" "}
          {formatExact(dragRange.to, timeZone, "timestamp")}
        </p>
      )}

      {loading && histogram === undefined ? (
        <div
          aria-busy="true"
          className="skeleton mt-2 h-24 rounded-lg sm:h-28"
        />
      ) : error && histogram === undefined ? (
        <div
          role="alert"
          className="mt-2 flex h-24 flex-col items-center justify-center gap-2 text-sm text-muted-foreground sm:h-28"
        >
          <span>Could not load the trend.</span>
          <Button type="button" variant="outline" onClick={onRetry}>
            Retry
          </Button>
        </div>
      ) : !hasCases ? (
        <p className="mt-2 flex h-24 items-center justify-center text-sm text-muted-foreground sm:h-28">
          No cases in this range.
        </p>
      ) : (
        <>
          <div aria-hidden="true" className="mt-2">
            <ChartContainer
              config={chartConfig}
              className="h-24 w-full sm:h-28"
              title={TREND_HINT}
            >
              <BarChart
                data={data}
                barCategoryGap={2}
                accessibilityLayer={false}
                onMouseDown={handleMouseDown}
                onMouseMove={handleMouseMove}
                onMouseUp={handleMouseUp}
                onMouseLeave={() => setDrag(undefined)}
              >
                <XAxis
                  dataKey="start"
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={(value: string) =>
                    bucketTick(value, intervalMilliseconds, timeZone)
                  }
                />
                <YAxis hide />
                <ChartTooltip
                  cursor={{ fill: "var(--color-muted)", fillOpacity: 0.25 }}
                  content={
                    <ChartTooltipContent
                      labelFormatter={(_, payload) =>
                        tooltipStartLabel(payload, timeZone)
                      }
                    />
                  }
                />
                <Bar
                  dataKey="HIGH"
                  stackId="severity"
                  fill="var(--color-severity-high)"
                  isAnimationActive={false}
                />
                <Bar
                  dataKey="MEDIUM"
                  stackId="severity"
                  fill="var(--color-severity-medium)"
                  isAnimationActive={false}
                />
                <Bar
                  dataKey="LOW"
                  stackId="severity"
                  fill="var(--color-severity-low)"
                  isAnimationActive={false}
                />
                {dragRange !== undefined &&
                  selectedFrom !== undefined &&
                  selectedTo !== undefined && (
                    <ReferenceArea
                      x1={selectedFrom}
                      x2={selectedTo}
                      fill="var(--color-muted)"
                      fillOpacity={0.4}
                    />
                  )}
              </BarChart>
            </ChartContainer>
          </div>

          <table className="sr-only">
            <caption>Cases over time by severity</caption>
            <thead>
              <tr>
                <th scope="col">Bucket start</th>
                <th scope="col">High</th>
                <th scope="col">Medium</th>
                <th scope="col">Low</th>
              </tr>
            </thead>
            <tbody>
              {buckets.map((bucket) => (
                <tr key={bucket.start}>
                  <th scope="row">{formatExact(bucket.start, timeZone)}</th>
                  <td>{bucket.counts.HIGH}</td>
                  <td>{bucket.counts.MEDIUM}</td>
                  <td>{bucket.counts.LOW}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {error && histogram !== undefined && (
        <div
          role="alert"
          className="mt-2 flex flex-wrap items-center gap-2 text-xs text-destructive"
        >
          <span>Could not refresh the trend.</span>
          <Button type="button" variant="outline" size="xs" onClick={onRetry}>
            Retry
          </Button>
        </div>
      )}
    </section>
  );
}

function tooltipStartLabel(
  payload: readonly { payload?: unknown }[] | undefined,
  timeZone: TimeZoneSetting,
): string {
  const first = payload?.[0]?.payload;
  if (
    typeof first !== "object" ||
    first === null ||
    !("start" in first)
  ) {
    return "";
  }
  const start = (first as { start?: unknown }).start;
  return typeof start === "string"
    ? formatExact(start, timeZone, "timestamp")
    : "";
}

function activeLabel(state: unknown): string | undefined {
  if (
    typeof state !== "object" ||
    state === null ||
    !("activeLabel" in state)
  ) {
    return undefined;
  }
  const label = (state as { activeLabel?: unknown }).activeLabel;
  return typeof label === "string" ? label : undefined;
}

function bucketTick(
  start: string,
  intervalMilliseconds: number | undefined,
  timeZone: TimeZoneSetting,
): string {
  const date = new Date(start);
  if (Number.isNaN(date.getTime())) {
    return start;
  }

  const format =
    intervalMilliseconds !== undefined &&
    intervalMilliseconds < UNIT_MILLISECONDS.d
      ? tickFormats[timeZone]
      : dateTickFormats[timeZone];
  return format.format(date);
}

function parseInterval(interval: string | undefined): number | undefined {
  const match = interval === undefined ? null : /^(\d+)([mhdw])$/.exec(interval);
  if (!match) {
    return undefined;
  }

  return Number(match[1]) * UNIT_MILLISECONDS[match[2] as TimeUnit];
}
