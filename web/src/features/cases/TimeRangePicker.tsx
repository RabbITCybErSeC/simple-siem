import {
  CalendarIcon,
  CheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
} from "lucide-react";
import { useId, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Label } from "../../components/ui/label";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "../../components/ui/popover";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import type { TimeZoneSetting } from "../shell/types";
import { TimeRangeEditor } from "./TimeRangeEditor";
import {
  commonlyUsedRanges,
  formatExact,
  isTimeExpression,
  parseOffset,
  rangeLabel,
  resolveRange,
  stepRange,
  timeFieldOptions,
  timeUnitOptions,
  toSecondIso,
  zoneLabel,
  type TimeUnit,
} from "./timeRange";
import type { TimeField, TimeRange } from "./types";

export interface TimeRangePickerProps {
  range: TimeRange;
  field: TimeField;
  timeZone: TimeZoneSetting;
  isDisabled?: boolean;
  onRangeChange: (range: TimeRange) => void;
  onFieldChange: (field: TimeField) => void;
}

interface QuickDraft {
  count: string;
  unit: TimeUnit;
}

const RECENT_RANGES_KEY = "simple-siem.recent-ranges";
const RECENT_RANGE_LIMIT = 5;

export function TimeRangePicker({
  range,
  field,
  timeZone,
  isDisabled = false,
  onRangeChange,
  onFieldChange,
}: TimeRangePickerProps) {
  const [isQuickOpen, setIsQuickOpen] = useState(false);
  const [isCustomOpen, setIsCustomOpen] = useState(false);
  const [closedFor, setClosedFor] = useState({
    from: range.from,
    to: range.to,
    isDisabled,
  });
  const [recentRanges, setRecentRanges] =
    useState<TimeRange[]>(readRecentRanges);
  const [quick, setQuick] = useState<QuickDraft>(() =>
    quickDraftFromRange(range),
  );
  const rangeButtonRef = useRef<HTMLButtonElement>(null);
  const dismissedByOutside = useRef(false);
  const resolvedDescriptionId = useId();

  if (
    closedFor.from !== range.from ||
    closedFor.to !== range.to ||
    closedFor.isDisabled !== isDisabled
  ) {
    setClosedFor({ from: range.from, to: range.to, isDisabled });
    if (
      isDisabled ||
      closedFor.from !== range.from ||
      closedFor.to !== range.to
    ) {
      setIsQuickOpen(false);
      setIsCustomOpen(false);
    }
  }

  const editedQuickRange: TimeRange = {
    from: `now-${Number(quick.count)}${quick.unit}`,
    to: "now",
  };
  const isQuickValid = /^[1-9]\d*$/.test(quick.count);
  const resolved = resolveRange(range, new Date());
  const resolvedLabel =
    resolved === undefined
      ? rangeLabel(range, timeZone)
      : `${formatExact(toSecondIso(resolved.from), timeZone, "timestamp")} → ${formatExact(toSecondIso(resolved.to), timeZone, "timestamp")}${timeZone === "utc" ? "" : ` (${zoneLabel(timeZone)})`}`;

  function prepareQuick() {
    setRecentRanges(readRecentRanges());
    setQuick(quickDraftFromRange(range));
  }

  function handleQuickOpenChange(nextOpen: boolean) {
    if (nextOpen) {
      prepareQuick();
      setIsCustomOpen(false);
    }
    setIsQuickOpen(nextOpen);
  }

  function handleCustomOpenChange(nextOpen: boolean) {
    if (nextOpen) {
      dismissedByOutside.current = false;
      setIsQuickOpen(false);
    }
    setIsCustomOpen(nextOpen);
  }

  function openCustomFromQuick() {
    dismissedByOutside.current = false;
    setIsQuickOpen(false);
    setIsCustomOpen(true);
  }

  function applyRange(nextRange: TimeRange) {
    setRecentRanges(rememberRange(nextRange));
    setIsQuickOpen(false);
    setIsCustomOpen(false);
    onRangeChange(nextRange);
  }

  function applyQuick() {
    if (isQuickValid) {
      applyRange(editedQuickRange);
    }
  }

  function handleQuickKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key !== "Enter" || !isQuickValid) {
      return;
    }
    event.preventDefault();
    applyQuick();
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="control-group min-w-0 flex-1 sm:flex-none">
        <Button
          variant="ghost"
          size="icon"
          aria-label="Step back"
          disabled={isDisabled}
          onClick={() => onRangeChange(stepRange(range, -1, new Date()))}
        >
          <ChevronLeftIcon aria-hidden="true" />
        </Button>

        <Popover open={isQuickOpen} onOpenChange={handleQuickOpenChange}>
          <PopoverTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              aria-label="Quick time ranges"
              disabled={isDisabled}
            >
              <CalendarIcon aria-hidden="true" />
            </Button>
          </PopoverTrigger>
          <PopoverContent
            align="start"
            collisionPadding={8}
            className="max-h-[min(calc(100svh-5rem),var(--radix-popover-content-available-height))] w-[23rem] max-w-[calc(100vw-2rem)] overflow-y-auto p-0"
          >
            <section
              role="group"
              aria-labelledby="quick-select-heading"
              className="space-y-3 p-3"
            >
              <h2
                id="quick-select-heading"
                className="text-xs font-medium text-muted-foreground"
              >
                Quick select
              </h2>
              <div className="flex items-center gap-2">
                <Label htmlFor="quick-count">Last</Label>
                <Input
                  id="quick-count"
                  type="number"
                  min={1}
                  className="h-8 w-16 [appearance:textfield]"
                  value={quick.count}
                  onChange={(event) =>
                    setQuick({ ...quick, count: event.target.value })
                  }
                  onKeyDown={handleQuickKeyDown}
                />
                <Select
                  value={quick.unit}
                  onValueChange={(value) =>
                    setQuick({ ...quick, unit: value as TimeUnit })
                  }
                >
                  <SelectTrigger aria-label="Unit" className="h-8">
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
                <Button
                  type="button"
                  size="sm"
                  className="ml-auto"
                  disabled={!isQuickValid}
                  onClick={applyQuick}
                >
                  Apply
                </Button>
              </div>
            </section>

            <section
              role="group"
              aria-labelledby="commonly-used-heading"
              className="space-y-2 border-t p-3"
            >
              <h2
                id="commonly-used-heading"
                className="text-xs font-medium text-muted-foreground"
              >
                Commonly used
              </h2>
              <div className="grid grid-cols-2 gap-1">
                {commonlyUsedRanges.map((option) => {
                  const isCurrent = sameRange(range, option.range);
                  return (
                    <Button
                      key={option.label}
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="justify-start font-normal"
                      aria-pressed={isCurrent}
                      onClick={() => applyRange(option.range)}
                    >
                      <span className="truncate">{option.label}</span>
                      {isCurrent && (
                        <CheckIcon
                          aria-hidden="true"
                          className="ml-auto size-3.5"
                        />
                      )}
                    </Button>
                  );
                })}
              </div>
            </section>

            {recentRanges.length > 0 && (
              <section
                role="group"
                aria-labelledby="recently-used-heading"
                className="space-y-2 border-t p-3"
              >
                <h2
                  id="recently-used-heading"
                  className="text-xs font-medium text-muted-foreground"
                >
                  Recently used
                </h2>
                <div className="flex flex-col items-start gap-1">
                  {recentRanges.map((recent) => (
                    <Button
                      key={`${recent.from}-${recent.to}`}
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="max-w-full justify-start font-normal"
                      onClick={() => applyRange(recent)}
                    >
                      <span className="truncate">
                        {rangeLabel(recent, timeZone)}
                      </span>
                    </Button>
                  ))}
                </div>
              </section>
            )}

            <div className="border-t p-2">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="w-full justify-between"
                onClick={openCustomFromQuick}
              >
                Custom time range
                <ChevronRightIcon aria-hidden="true" />
              </Button>
            </div>
          </PopoverContent>
        </Popover>

        <Popover open={isCustomOpen} onOpenChange={handleCustomOpenChange}>
          <PopoverTrigger asChild>
            <Button
              ref={rangeButtonRef}
              variant="ghost"
              disabled={isDisabled}
              aria-describedby={resolvedDescriptionId}
              title={resolvedLabel}
              className="min-w-0 flex-1 justify-start gap-2 px-3 font-normal sm:w-44 sm:flex-none xl:w-52"
            >
              <span className="truncate">{rangeLabel(range, timeZone)}</span>
            </Button>
          </PopoverTrigger>
          <PopoverContent
            align="start"
            collisionPadding={8}
            className="max-h-[min(calc(100svh-5rem),var(--radix-popover-content-available-height))] w-[32rem] max-w-[calc(100vw-2rem)] overflow-y-auto p-0"
            onInteractOutside={() => {
              dismissedByOutside.current = true;
            }}
            onEscapeKeyDown={() => {
              dismissedByOutside.current = false;
            }}
            onCloseAutoFocus={(event) => {
              event.preventDefault();
              if (!dismissedByOutside.current) {
                rangeButtonRef.current?.focus();
              }
              dismissedByOutside.current = false;
            }}
          >
            <TimeRangeEditor
              range={range}
              timeZone={timeZone}
              onApply={applyRange}
            />
          </PopoverContent>
        </Popover>

        <Button
          variant="ghost"
          size="icon"
          aria-label="Step forward"
          disabled={isDisabled}
          onClick={() => onRangeChange(stepRange(range, 1, new Date()))}
        >
          <ChevronRightIcon aria-hidden="true" />
        </Button>
      </div>
      <span id={resolvedDescriptionId} className="sr-only">
        {`Showing ${resolvedLabel}`}
      </span>

      <Select
        value={field}
        disabled={isDisabled}
        onValueChange={(value) => onFieldChange(value as TimeField)}
      >
        <SelectTrigger aria-label="Time field" className="w-32">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {timeFieldOptions.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

function quickDraftFromRange(range: TimeRange): QuickDraft {
  const offset = range.to === "now" ? parseOffset(range.from) : undefined;
  return offset === undefined
    ? { count: "24", unit: "h" }
    : { count: String(offset.count), unit: offset.unit };
}

function readRecentRanges(): TimeRange[] {
  try {
    const stored = window.localStorage.getItem(RECENT_RANGES_KEY);
    if (stored === null) {
      return [];
    }
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(isStoredRange).slice(0, RECENT_RANGE_LIMIT);
  } catch {
    return [];
  }
}

function rememberRange(range: TimeRange): TimeRange[] {
  const next = [
    range,
    ...readRecentRanges().filter((entry) => !sameRange(entry, range)),
  ].slice(0, RECENT_RANGE_LIMIT);
  try {
    window.localStorage.setItem(RECENT_RANGES_KEY, JSON.stringify(next));
  } catch {
    // Storage can be unavailable; the applied range still takes effect.
  }
  return next;
}

function isStoredRange(value: unknown): value is TimeRange {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const { from, to } = value as { from?: unknown; to?: unknown };
  return (
    typeof from === "string" &&
    typeof to === "string" &&
    isTimeExpression(from) &&
    isTimeExpression(to)
  );
}

function sameRange(left: TimeRange, right: TimeRange): boolean {
  return left.from === right.from && left.to === right.to;
}
