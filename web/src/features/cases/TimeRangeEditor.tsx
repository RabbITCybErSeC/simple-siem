import {
  ArrowRightIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
} from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Label } from "../../components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import type { TimeZoneSetting } from "../shell/types";
import {
  formatExact,
  isTimeExpression,
  parseOffset,
  resolveRange,
  resolveTime,
  timeUnitLabel,
  timeUnitOptions,
  toSecondIso,
  UNIT_MILLISECONDS,
  zoneLabel,
  type TimeUnit,
} from "./timeRange";
import type { TimeRange } from "./types";

export interface TimeRangeEditorProps {
  range: TimeRange;
  timeZone: TimeZoneSetting;
  onApply: (range: TimeRange) => void;
}

type EndpointId = "start" | "end";
type EndpointMode = "absolute" | "relative" | "now";

interface EndpointDraft {
  mode: EndpointMode;
  absolute: string;
  count: string;
  unit: TimeUnit;
  /** The expression the draft came from; kept until the user edits it. */
  expression: string;
  edited: boolean;
}

interface RangeDraft {
  start: EndpointDraft;
  end: EndpointDraft;
}

interface CalendarDay {
  value: string;
  day: number;
  inMonth: boolean;
}

interface Month {
  year: number;
  month: number;
}

interface EndpointButtonProps {
  label: string;
  summary: string;
  isActive: boolean;
  onClick: () => void;
}

interface CalendarGridProps {
  label: string;
  selectedDate: string;
  today: string;
  month: Month;
  onChangeMonth: (change: -1 | 1) => void;
  onSelectDate: (date: string) => void;
}

interface TimeListProps {
  label: string;
  selectedTime: string;
  timeZone: TimeZoneSetting;
  onSelectTime: (time: string) => void;
}

const RANGE_ERROR_ID = "time-range-error";
const INVALID_RANGE_MESSAGE = "The end must be after the start.";
const MODE_LABELS: Record<EndpointMode, string> = {
  absolute: "Absolute",
  relative: "Relative",
  now: "Now",
};
const WEEKDAY_LABELS = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
const TIME_OPTIONS = Array.from({ length: 48 }, (_, index) => {
  const hour = Math.floor(index / 2);
  const minute = index % 2 === 0 ? "00" : "30";
  return `${pad(hour)}:${minute}`;
});
const monthFormat = new Intl.DateTimeFormat("en-US", {
  month: "long",
  year: "numeric",
  timeZone: "UTC",
});
const dayFormat = new Intl.DateTimeFormat("en-US", {
  weekday: "long",
  month: "long",
  day: "numeric",
  year: "numeric",
  timeZone: "UTC",
});

export function TimeRangeEditor({
  range,
  timeZone,
  onApply,
}: TimeRangeEditorProps) {
  const [draft, setDraft] = useState<RangeDraft>(() =>
    draftFromRange(range, timeZone),
  );
  const [activeEndpoint, setActiveEndpoint] = useState<EndpointId>("start");
  const [visibleMonth, setVisibleMonth] = useState<Month>(() =>
    monthFromValue(draft.start.absolute, timeZone),
  );
  const [submitError, setSubmitError] = useState<string | undefined>();

  const activeDraft = draft[activeEndpoint];
  const activeLabel = activeEndpoint === "start" ? "Start" : "End";
  const editedRange: TimeRange = {
    from: endpointExpression(draft.start, timeZone),
    to: endpointExpression(draft.end, timeZone),
  };
  const now = new Date();
  const error = rangeDraftError(editedRange, now) ?? submitError;
  const preview = resolvedPreview(activeDraft, timeZone, now);

  function editEndpoint(
    endpoint: EndpointId,
    changes: Partial<EndpointDraft>,
  ) {
    setSubmitError(undefined);
    setDraft((current) => ({
      ...current,
      [endpoint]: { ...current[endpoint], ...changes, edited: true },
    }));
  }

  function editActive(changes: Partial<EndpointDraft>) {
    editEndpoint(activeEndpoint, changes);
  }

  function selectEndpoint(endpoint: EndpointId) {
    setActiveEndpoint(endpoint);
    setVisibleMonth(monthFromValue(draft[endpoint].absolute, timeZone));
  }

  function changeAbsolute(value: string) {
    editActive({ absolute: value });
    if (/^\d{4}-\d{2}-\d{2}/.test(value)) {
      setVisibleMonth(monthFromDate(value.slice(0, 10)));
    }
  }

  function selectDate(date: string) {
    const time = splitInputValue(activeDraft.absolute)?.time ?? "00:00:00";
    changeAbsolute(`${date}T${time}`);
  }

  function selectTime(time: string) {
    const date =
      splitInputValue(activeDraft.absolute)?.date ??
      todayInputValue(timeZone).slice(0, 10);
    changeAbsolute(`${date}T${time}`);
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const currentError = rangeDraftError(editedRange, new Date());
    if (currentError !== undefined) {
      setSubmitError(currentError);
      return;
    }
    setSubmitError(undefined);
    onApply(editedRange);
  }

  return (
    <form onSubmit={submit}>
      <div className="flex flex-wrap items-center gap-2 border-b p-2">
        <div
          role="group"
          aria-label="Endpoints"
          className="flex min-w-0 flex-1 items-center gap-1"
        >
          <EndpointButton
            label="Start"
            summary={endpointSummary(draft.start, timeZone)}
            isActive={activeEndpoint === "start"}
            onClick={() => selectEndpoint("start")}
          />
          <ArrowRightIcon
            aria-hidden="true"
            className="size-3.5 shrink-0 text-muted-foreground"
          />
          <EndpointButton
            label="End"
            summary={endpointSummary(draft.end, timeZone)}
            isActive={activeEndpoint === "end"}
            onClick={() => selectEndpoint("end")}
          />
        </div>
        <Button
          type="submit"
          size="sm"
          disabled={error !== undefined}
          aria-describedby={error === undefined ? undefined : RANGE_ERROR_ID}
        >
          Apply
        </Button>
      </div>

      <div role="group" aria-label={activeLabel} className="space-y-3 p-3">
        <div
          role="radiogroup"
          aria-label={`${activeLabel} time mode`}
          className="segmented"
        >
          {(Object.keys(MODE_LABELS) as EndpointMode[]).map((mode) => (
            <label key={mode} className="segmented-item cursor-pointer">
              <input
                type="radio"
                name={`${activeEndpoint}-mode`}
                className="sr-only"
                checked={activeDraft.mode === mode}
                onChange={() => editActive({ mode })}
              />
              {MODE_LABELS[mode]}
            </label>
          ))}
        </div>

        {activeDraft.mode === "absolute" && (
          <div className="space-y-2">
            <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_6.5rem]">
              <CalendarGrid
                label={activeLabel}
                selectedDate={
                  splitInputValue(activeDraft.absolute)?.date ?? ""
                }
                today={todayInputValue(timeZone).slice(0, 10)}
                month={visibleMonth}
                onChangeMonth={(change) =>
                  setVisibleMonth((current) =>
                    shiftMonth(current, change),
                  )
                }
                onSelectDate={selectDate}
              />
              <TimeList
                label={activeLabel}
                selectedTime={
                  splitInputValue(activeDraft.absolute)?.time.slice(0, 5) ?? ""
                }
                timeZone={timeZone}
                onSelectTime={selectTime}
              />
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-0 flex-1">
                <Label htmlFor="range-absolute" className="mb-1 text-xs">
                  {activeLabel} time
                </Label>
                <Input
                  id="range-absolute"
                  type="datetime-local"
                  step={1}
                  className="font-mono tabular-nums"
                  value={activeDraft.absolute}
                  onChange={(event) => changeAbsolute(event.target.value)}
                />
              </div>
              <span className="pb-2 text-xs text-muted-foreground">
                {zoneLabel(timeZone)}
              </span>
            </div>
          </div>
        )}

        {activeDraft.mode === "relative" && (
          <div className="flex flex-wrap items-end gap-2">
            <div>
              <Label htmlFor="range-relative-count" className="mb-1 text-xs">
                Count
              </Label>
              <Input
                id="range-relative-count"
                type="number"
                min={1}
                className="w-20"
                value={activeDraft.count}
                onChange={(event) => editActive({ count: event.target.value })}
              />
            </div>
            <div>
              <Label htmlFor="range-relative-unit" className="mb-1 text-xs">
                Unit
              </Label>
              <Select
                value={activeDraft.unit}
                onValueChange={(value) =>
                  editActive({ unit: value as TimeUnit })
                }
              >
                <SelectTrigger
                  id="range-relative-unit"
                  aria-label={`${activeLabel} unit`}
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {timeUnitOptions.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        )}

        {activeDraft.mode === "now" && (
          <p className="text-sm text-muted-foreground">
            Use the current time. Updates whenever the query refreshes.
          </p>
        )}

        {preview !== undefined && (
          <p className="text-xs text-muted-foreground">
            Resolves to <span className="tabular-nums">{preview}</span>
          </p>
        )}

        {error !== undefined && (
          <p id={RANGE_ERROR_ID} className="text-xs text-destructive">
            {error}
          </p>
        )}
      </div>
    </form>
  );
}

function EndpointButton({
  label,
  summary,
  isActive,
  onClick,
}: EndpointButtonProps) {
  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      aria-pressed={isActive}
      onClick={onClick}
      className={
        isActive
          ? "min-w-0 flex-1 justify-start gap-1.5 border-primary bg-muted px-2"
          : "min-w-0 flex-1 justify-start gap-1.5 px-2 font-normal text-muted-foreground"
      }
    >
      <span className="font-medium">{label}</span>
      <span className="truncate font-normal">{summary}</span>
    </Button>
  );
}

function CalendarGrid({
  label,
  selectedDate,
  today,
  month,
  onChangeMonth,
  onSelectDate,
}: CalendarGridProps) {
  const days = calendarDays(month.year, month.month);
  const heading = monthFormat.format(
    new Date(Date.UTC(month.year, month.month, 1)),
  );

  return (
    <div role="group" aria-label={`${label} calendar`} className="min-w-0">
      <div className="mb-1 flex items-center justify-between">
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          aria-label="Previous month"
          onClick={() => onChangeMonth(-1)}
        >
          <ChevronLeftIcon aria-hidden="true" />
        </Button>
        <span
          aria-live="polite"
          className="text-sm font-medium tabular-nums"
        >
          {heading}
        </span>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          aria-label="Next month"
          onClick={() => onChangeMonth(1)}
        >
          <ChevronRightIcon aria-hidden="true" />
        </Button>
      </div>
      <div aria-hidden="true" className="grid grid-cols-7 text-center">
        {WEEKDAY_LABELS.map((weekday) => (
          <span
            key={weekday}
            className="py-1 text-[11px] text-muted-foreground"
          >
            {weekday}
          </span>
        ))}
      </div>
      <div className="grid grid-cols-7 gap-0.5">
        {days.map((day) => (
          <button
            key={day.value}
            type="button"
            aria-label={calendarDayLabel(day.value)}
            aria-pressed={day.value === selectedDate}
            onClick={() => onSelectDate(day.value)}
            className={calendarDayClass(
              day,
              day.value === selectedDate,
              day.value === today,
            )}
          >
            {day.day}
          </button>
        ))}
      </div>
    </div>
  );
}

function calendarDayClass(
  day: CalendarDay,
  isSelected: boolean,
  isToday: boolean,
): string {
  const classes =
    "flex size-7 items-center justify-center justify-self-center rounded-md text-xs tabular-nums outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring";
  if (isSelected) {
    return `${classes} bg-primary text-primary-foreground hover:bg-primary/90`;
  }
  if (!day.inMonth) {
    return `${classes} text-muted-foreground/50`;
  }
  return isToday ? `${classes} ring-1 ring-primary/60 ring-inset` : classes;
}

function TimeList({
  label,
  selectedTime,
  timeZone,
  onSelectTime,
}: TimeListProps) {
  return (
    <div className="flex min-w-0 flex-col">
      <span className="mb-1 text-[11px] text-muted-foreground">
        Time ({zoneLabel(timeZone)})
      </span>
      <div
        role="group"
        aria-label={`${label} time list`}
        className="h-44 overflow-y-auto rounded-md border p-1"
      >
        <div className="grid grid-cols-4 gap-0.5 sm:grid-cols-1">
          {TIME_OPTIONS.map((time) => (
            <button
              key={time}
              type="button"
              aria-pressed={time === selectedTime}
              onClick={() => onSelectTime(`${time}:00`)}
              className={
                time === selectedTime
                  ? "rounded bg-primary px-1.5 py-1 text-xs text-primary-foreground tabular-nums outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  : "rounded px-1.5 py-1 text-xs text-muted-foreground tabular-nums outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
              }
            >
              {time}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

function draftFromRange(
  range: TimeRange,
  timeZone: TimeZoneSetting,
): RangeDraft {
  const now = new Date();
  return {
    start: draftFromExpression(range.from, timeZone, now),
    end: draftFromExpression(range.to, timeZone, now),
  };
}

function draftFromExpression(
  expression: string,
  timeZone: TimeZoneSetting,
  now: Date,
): EndpointDraft {
  const offset = parseOffset(expression);
  const absolute = expressionToInputValue(expression, timeZone, now);
  const draft: EndpointDraft = {
    mode: "absolute",
    absolute,
    count: offset === undefined ? "1" : String(offset.count),
    unit: offset === undefined ? "h" : offset.unit,
    expression,
    edited: false,
  };

  if (expression === "now") {
    return { ...draft, mode: "now" };
  }
  if (offset !== undefined) {
    return { ...draft, mode: "relative" };
  }
  return draft;
}

function endpointExpression(
  draft: EndpointDraft,
  timeZone: TimeZoneSetting,
): string {
  if (!draft.edited) {
    return draft.expression;
  }
  if (draft.mode === "now") {
    return "now";
  }
  if (draft.mode === "relative") {
    const isValid = /^[1-9]\d*$/.test(draft.count);
    return isValid ? `now-${Number(draft.count)}${draft.unit}` : "";
  }
  return inputValueToIso(draft.absolute, timeZone);
}

function rangeDraftError(range: TimeRange, now: Date): string | undefined {
  if (!isTimeExpression(range.from)) {
    return "Enter a valid start time.";
  }
  if (!isTimeExpression(range.to)) {
    return "Enter a valid end time.";
  }
  return resolveRange(range, now) === undefined
    ? INVALID_RANGE_MESSAGE
    : undefined;
}

function resolvedPreview(
  draft: EndpointDraft,
  timeZone: TimeZoneSetting,
  now: Date,
): string | undefined {
  if (draft.mode !== "relative") {
    return undefined;
  }
  const expression = endpointExpression(draft, timeZone);
  if (expression === "") {
    return undefined;
  }
  const resolved = resolveTime(expression, now);
  return resolved === undefined
    ? undefined
    : formatExact(toSecondIso(resolved), timeZone, "timestamp");
}

function endpointSummary(
  draft: EndpointDraft,
  timeZone: TimeZoneSetting,
): string {
  if (!draft.edited) {
    if (draft.expression === "now") {
      return "Now";
    }
    if (draft.expression === "now/d") {
      return "Today";
    }
    if (draft.expression === "now/w") {
      return "This week";
    }
    const offset = parseOffset(draft.expression);
    if (offset !== undefined) {
      return `${offset.count} ${timeUnitLabel(offset.unit, offset.count)} ago`;
    }
  }
  if (draft.mode === "now") {
    return "Now";
  }
  if (draft.mode === "relative") {
    if (!/^[1-9]\d*$/.test(draft.count)) {
      return "Invalid";
    }
    return `${draft.count} ${timeUnitLabel(draft.unit, Number(draft.count))} ago`;
  }
  const iso = inputValueToIso(draft.absolute, timeZone);
  return iso === "" ? "Invalid" : formatExact(iso, timeZone);
}

function expressionToInputValue(
  expression: string,
  timeZone: TimeZoneSetting,
  now: Date,
): string {
  const resolved = resolveTime(expression, now);
  return resolved === undefined ? "" : isoToInputValue(resolved, timeZone);
}

function todayInputValue(timeZone: TimeZoneSetting): string {
  return isoToInputValue(new Date(), timeZone);
}

function dateParts(date: Date, timeZone: TimeZoneSetting): number[] {
  return timeZone === "utc"
    ? [
        date.getUTCFullYear(),
        date.getUTCMonth() + 1,
        date.getUTCDate(),
        date.getUTCHours(),
        date.getUTCMinutes(),
        date.getUTCSeconds(),
      ]
    : [
        date.getFullYear(),
        date.getMonth() + 1,
        date.getDate(),
        date.getHours(),
        date.getMinutes(),
        date.getSeconds(),
      ];
}

function isoToInputValue(date: Date, timeZone: TimeZoneSetting): string {
  const [year, month, day, hour, minute, second] = dateParts(
    date,
    timeZone,
  ).map(pad);
  return `${year}-${month}-${day}T${hour}:${minute}:${second}`;
}

function inputValueToIso(value: string, timeZone: TimeZoneSetting): string {
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(value);
  if (!match) {
    return "";
  }

  const [, year, month, day, hour, minute, second = "00"] = match;
  const date =
    timeZone === "utc"
      ? new Date(
          Date.UTC(
            Number(year),
            Number(month) - 1,
            Number(day),
            Number(hour),
            Number(minute),
            Number(second),
          ),
        )
      : new Date(
          Number(year),
          Number(month) - 1,
          Number(day),
          Number(hour),
          Number(minute),
          Number(second),
        );
  if (Number.isNaN(date.getTime())) {
    return "";
  }

  const actual = dateParts(date, timeZone);
  const expected = [year, month, day, hour, minute, second].map(Number);
  if (actual.some((part, index) => part !== expected[index])) {
    return "";
  }
  return toSecondIso(date);
}

function splitInputValue(
  value: string,
): { date: string; time: string } | undefined {
  const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::(\d{2}))?$/.exec(value);
  if (match === null) {
    return undefined;
  }
  return {
    date: match[1],
    time: `${match[2]}:${match[3] ?? "00"}`,
  };
}

function monthFromValue(value: string, timeZone: TimeZoneSetting): Month {
  const date = splitInputValue(value)?.date;
  return monthFromDate(date ?? todayInputValue(timeZone).slice(0, 10));
}

function monthFromDate(date: string): Month {
  const [year, month] = date.split("-").map(Number);
  return { year, month: month - 1 };
}

function shiftMonth(month: Month, change: -1 | 1): Month {
  const date = new Date(Date.UTC(month.year, month.month + change, 1));
  return { year: date.getUTCFullYear(), month: date.getUTCMonth() };
}

function calendarDays(year: number, month: number): CalendarDay[] {
  const first = new Date(Date.UTC(year, month, 1));
  const offset = (first.getUTCDay() + 6) % 7;
  const start = Date.UTC(year, month, 1 - offset);
  return Array.from({ length: 42 }, (_, index) => {
    const date = new Date(start + index * UNIT_MILLISECONDS.d);
    const value = `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}`;
    return {
      value,
      day: date.getUTCDate(),
      inMonth: date.getUTCMonth() === month,
    };
  });
}

function calendarDayLabel(value: string): string {
  const [year, month, day] = value.split("-").map(Number);
  return dayFormat.format(new Date(Date.UTC(year, month - 1, day)));
}

function pad(value: number): string {
  return String(value).padStart(2, "0");
}
