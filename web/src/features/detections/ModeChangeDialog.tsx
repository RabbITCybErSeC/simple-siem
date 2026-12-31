import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import { z } from "zod";
import { ApiError, post } from "../../api/client";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "../../components/ui/dialog";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "../../components/ui/field";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Textarea } from "../../components/ui/textarea";
import type {
  DetectionItem,
  DetectionMode,
  DetectionRuntimeResponse,
  DetectionStatus,
} from "./types";

const MODE_OPTIONS: { value: DetectionMode; label: string }[] = [
  { value: "ENABLED", label: "Enabled" },
  { value: "SHADOW", label: "Shadow" },
  { value: "DISABLED", label: "Disabled" },
];

const STATUS_LABELS: Record<DetectionStatus, string> = {
  ENABLED: "Enabled",
  SHADOW: "Shadow",
  DISABLED: "Disabled",
  AUTO_DISABLED: "Auto-disabled",
  MISSING: "Missing",
};

const INACTIVE_STATUSES: DetectionStatus[] = [
  "DISABLED",
  "AUTO_DISABLED",
  "MISSING",
];

const MODE_REASON_CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/;
const MODE_REASON_MAX_LENGTH = 500;
const VERSION_CONFLICT_MESSAGE =
  "This detection changed since it was loaded. Reload the detection, then try again.";
const DIALOG_LAYOUT = {
  content: "flex max-h-[calc(100svh-2rem)] flex-col gap-0 p-0 sm:max-w-md",
  body: "min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-4",
  footer: "mx-0 mb-0 flex-row justify-end gap-2 border-t px-6 py-4",
} as const;

const modeSchema = z.object({
  mode: z.enum(["ENABLED", "SHADOW", "DISABLED"], {
    error: "Choose a new mode.",
  }),
  resumeFrom: z.enum(["NOW", "LAST_WINDOW"]),
  reason: z
    .string()
    .trim()
    .min(1, "Enter a reason.")
    .refine((value) => [...value].length <= MODE_REASON_MAX_LENGTH, {
      message: "The reason is too long.",
    })
    .refine((value) => !MODE_REASON_CONTROL.test(value), {
      message: "Remove control characters from the reason.",
    }),
});

type ModeValues = z.infer<typeof modeSchema>;

interface ModeRequest {
  path: string;
  body: {
    mode?: DetectionMode;
    reason: string;
    resumeFrom?: "NOW" | "LAST_WINDOW";
    version: number;
  };
}

interface ModeChangeDialogProps {
  detection: DetectionItem;
  onChanged: (status: DetectionStatus) => void;
  onReload: () => Promise<void>;
}

export function ModeChangeDialog({
  detection,
  onChanged,
  onReload,
}: ModeChangeDialogProps) {
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [reloading, setReloading] = useState(false);
  const submitting = useRef(false);
  const form = useForm<ModeValues>({
    resolver: zodResolver(modeSchema),
    defaultValues: { reason: "", resumeFrom: "NOW" },
    shouldFocusError: true,
  });
  const changeMode = useMutation({
    mutationFn: (request: ModeRequest) =>
      post<DetectionRuntimeResponse>(request.path, request.body),
  });

  const selectedMode = useWatch({ control: form.control, name: "mode" });
  const reason = useWatch({ control: form.control, name: "reason" });
  const resumeFrom = useWatch({
    control: form.control,
    name: "resumeFrom",
  });
  const isInactive = INACTIVE_STATUSES.includes(detection.status);
  const targetMode =
    selectedMode !== undefined && selectedMode !== detection.status
      ? selectedMode
      : undefined;
  const showResume =
    isInactive && (targetMode === "ENABLED" || targetMode === "SHADOW");
  const hasReason = (reason ?? "").trim().length > 0;
  const canSubmit =
    targetMode !== undefined &&
    hasReason &&
    !changeMode.isPending &&
    !reloading;

  const handleOpenChange = (next: boolean) => {
    if (!next && changeMode.isPending) {
      return;
    }
    if (next) {
      form.reset({ reason: "", resumeFrom: "NOW" });
      setFailure(null);
    }
    setOpen(next);
  };

  const submitMode = async (values: ModeValues) => {
    if (submitting.current || values.mode === detection.status) {
      return;
    }
    submitting.current = true;
    setFailure(null);
    const normalizedReason = values.reason.trim();
    const useResume = isInactive && (values.mode === "ENABLED" || values.mode === "SHADOW");
    const request: ModeRequest =
      values.mode === "DISABLED"
        ? {
            path: `/detections/${detection.id}/disable`,
            body: {
              reason: normalizedReason,
              version: detection.version,
            },
          }
        : {
            path: `/detections/${detection.id}/enable`,
            body: {
              mode: values.mode,
              reason: normalizedReason,
              version: detection.version,
              ...(useResume ? { resumeFrom: values.resumeFrom } : {}),
            },
          };
    try {
      const result = await changeMode.mutateAsync(request);
      await queryClient.invalidateQueries({ queryKey: ["detections"] });
      setOpen(false);
      onChanged(result.status);
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        void queryClient.invalidateQueries({ queryKey: ["me"] });
      }
      setFailure(describeModeFailure(error));
    } finally {
      submitting.current = false;
    }
  };

  const submitHandler = (event: FormEvent<HTMLFormElement>) => {
    void form.handleSubmit(submitMode)(event);
  };

  const reloadDetection = async () => {
    setReloading(true);
    try {
      await onReload();
      setFailure(null);
    } finally {
      setReloading(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button type="button" variant="outline">
          Change mode
        </Button>
      </DialogTrigger>
      <DialogContent className={DIALOG_LAYOUT.content}>
        <DialogHeader className="px-6 pt-6">
          <DialogTitle>Change mode</DialogTitle>
          <DialogDescription>
            {detection.name}
            <span className="mt-1 block">
              {`Current mode: ${STATUS_LABELS[detection.status]}`}
            </span>
          </DialogDescription>
        </DialogHeader>

        <form
          className="flex min-h-0 flex-1 flex-col"
          onSubmit={submitHandler}
          noValidate
        >
          <div className={DIALOG_LAYOUT.body}>
            <FieldGroup className="gap-4">
              <Field>
                <FieldLabel htmlFor="detection-mode-select">New mode</FieldLabel>
                <Controller
                  control={form.control}
                  name="mode"
                  render={({ field }) => (
                    <Select
                      value={field.value ?? ""}
                      onValueChange={field.onChange}
                    >
                      <SelectTrigger
                        id="detection-mode-select"
                        className="w-full"
                        aria-invalid={
                          form.formState.errors.mode === undefined
                            ? undefined
                            : true
                        }
                      >
                        <SelectValue placeholder="Select a mode" />
                      </SelectTrigger>
                      <SelectContent>
                        {MODE_OPTIONS.map((option) => (
                          <SelectItem key={option.value} value={option.value}>
                            {option.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )}
                />
                <FieldError errors={[form.formState.errors.mode]} />
              </Field>

              {showResume ? (
                <Field>
                  <FieldLabel htmlFor="detection-resume-select">
                    Resume from
                  </FieldLabel>
                  <Controller
                    control={form.control}
                    name="resumeFrom"
                    render={({ field }) => (
                      <Select value={field.value} onValueChange={field.onChange}>
                        <SelectTrigger
                          id="detection-resume-select"
                          className="w-full"
                        >
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="NOW">Now</SelectItem>
                          <SelectItem value="LAST_WINDOW">Last window</SelectItem>
                        </SelectContent>
                      </Select>
                    )}
                  />
                  <FieldDescription>
                    {resumeFrom === "LAST_WINDOW"
                      ? "Missed windows are backfilled within input retention."
                      : "Missed windows are skipped; evaluation starts at the current window."}
                  </FieldDescription>
                </Field>
              ) : null}

              <div
                aria-live="polite"
                className="rounded-lg border bg-muted px-3 py-2 text-sm"
              >
                {modeConsequence(targetMode)}
              </div>

              <Field>
                <FieldLabel htmlFor="detection-mode-reason">
                  Reason (required)
                </FieldLabel>
                <Textarea
                  id="detection-mode-reason"
                  rows={3}
                  maxLength={MODE_REASON_MAX_LENGTH}
                  placeholder="Why is this change needed?"
                  aria-invalid={
                    form.formState.errors.reason === undefined ? undefined : true
                  }
                  {...form.register("reason")}
                />
                <FieldError errors={[form.formState.errors.reason]} />
              </Field>
            </FieldGroup>

            {failure === null ? null : (
              <div
                role="alert"
                className="flex flex-col gap-2 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-sm text-foreground"
              >
                <span>{failure}</span>
                {failure === VERSION_CONFLICT_MESSAGE ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="self-start"
                    disabled={reloading}
                    onClick={() => void reloadDetection()}
                  >
                    Reload detection
                  </Button>
                ) : null}
              </div>
            )}
          </div>

          <DialogFooter className={DIALOG_LAYOUT.footer}>
            <DialogClose asChild>
              <Button type="button" variant="outline" disabled={changeMode.isPending}>
                Cancel
              </Button>
            </DialogClose>
            <Button
              type="submit"
              disabled={!canSubmit}
              aria-busy={changeMode.isPending || undefined}
            >
              {submitLabel(targetMode)}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function modeConsequence(target: DetectionMode | undefined): string {
  switch (target) {
    case "ENABLED":
      return "Scheduled windows will run and matching findings will create live alerts and cases.";
    case "SHADOW":
      return "Scheduled windows will run and store proposals for review. No live alerts or cases will be created.";
    case "DISABLED":
      return "No new scheduled windows will start. A run already in progress finishes with its recorded mode. New runs stop by the next scheduler tick.";
    default:
      return "Choose a different mode to see how future runs are affected.";
  }
}

function submitLabel(target: DetectionMode | undefined): string {
  switch (target) {
    case "ENABLED":
      return "Enable detection";
    case "SHADOW":
      return "Change to Shadow";
    case "DISABLED":
      return "Disable detection";
    default:
      return "Change mode";
  }
}

function describeModeFailure(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) {
      return "You do not have permission to change the detection mode.";
    }
    if (error.code === "VERSION_CONFLICT") {
      return VERSION_CONFLICT_MESSAGE;
    }
    if (error.code === "NETWORK_ERROR") {
      return "Cannot reach Simple SIEM. Try again.";
    }
    if (error.code === "VALIDATION_ERROR" || error.code === "STATE_CONFLICT") {
      return error.message || "The mode change could not be applied.";
    }
  }
  return "Could not change the mode. Try again.";
}
