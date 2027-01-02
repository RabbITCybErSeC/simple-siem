import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { ApiError } from "../../api/client";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "../../components/ui/field";
import { Input } from "../../components/ui/input";
import { Label } from "../../components/ui/label";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../../components/ui/tabs";
import { ME_QUERY_KEY, useCurrentUser } from "../auth/session";
import { recoverResource } from "./queries";
import type {
  RecoveryRead,
  RecoveryResource,
  RecoveryVariables,
} from "./types";

const REASON_MAX_LENGTH = 500;

type ResultRow = [string, string];

function recoveryErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) {
      return "Administrator access is required. Results were cleared.";
    }
    if (error.code === "AUDIT_UNAVAILABLE" || error.status === 503) {
      return "Recovery audit is unavailable. No resource data was returned.";
    }
    if (error.status === 404) {
      return "No matching case or alert was found.";
    }
    if (error.status === 400) {
      return "Enter a valid identifier and a reason of 1 to 500 characters.";
    }
  }
  return "Recovery read failed. Try again.";
}

function resourceName(resource: RecoveryResource): string {
  return resource === "CASE" ? "case" : "alert";
}

function tagsLabel(tags: string[]): string {
  return tags.length === 0 ? "No access tags" : tags.join(", ");
}

export function RecoveryPage() {
  const { data: user } = useCurrentUser();
  const queryClient = useQueryClient();
  const [resource, setResource] = useState<RecoveryResource>("CASE");
  const [identifier, setIdentifier] = useState("");
  const [reason, setReason] = useState("");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [result, setResult] = useState<RecoveryRead | null>(null);
  const [accessDenied, setAccessDenied] = useState(false);
  const reviewButtonRef = useRef<HTMLButtonElement>(null);
  const requestIdRef = useRef(0);

  const recovery = useMutation({
    mutationFn: (variables: RecoveryVariables) => recoverResource(variables),
  });

  if (user === undefined) {
    return (
      <>
        <title>Recovery read · Simple SIEM</title>
        <p aria-busy="true" className="text-sm text-muted-foreground">
          Loading…
        </p>
      </>
    );
  }

  if (accessDenied || !user.roles.includes("ADMIN")) {
    return (
      <>
        <title>Recovery read · Simple SIEM</title>
        <div role="alert" className="flex max-w-xl flex-col gap-2">
          <h1
            tabIndex={-1}
            className="text-xl leading-8 font-semibold tracking-tight outline-none"
          >
            Administrator access is required.
          </h1>
          <p className="text-sm text-muted-foreground">
            Recovery reads are restricted to the ADMIN role. Results were
            cleared and no resource data is displayed.
          </p>
        </div>
      </>
    );
  }

  const trimmedIdentifier = identifier.trim();
  const trimmedReason = reason.trim();
  const isValid =
    trimmedIdentifier.length > 0 &&
    trimmedReason.length > 0 &&
    trimmedReason.length <= REASON_MAX_LENGTH &&
    !/[\u0000-\u001f\u007f]/.test(trimmedReason);

  const openConfirmation = (event: FormEvent) => {
    event.preventDefault();
    if (!isValid) {
      return;
    }
    recovery.reset();
    setConfirmed(false);
    setDialogOpen(true);
  };

  const submitRecovery = () => {
    if (!confirmed || recovery.isPending) {
      return;
    }
    requestIdRef.current += 1;
    const requestId = requestIdRef.current;
    setResult(null);
    recovery.mutate(
      {
        resource,
        identifier: trimmedIdentifier,
        reason: trimmedReason,
      },
      {
        onSuccess: (data) => {
          if (requestId !== requestIdRef.current) {
            return;
          }
          setResult(data);
          setDialogOpen(false);
          setConfirmed(false);
        },
        onError: (error) => {
          if (requestId !== requestIdRef.current) {
            return;
          }
          setResult(null);
          if (error instanceof ApiError && error.status === 403) {
            setAccessDenied(true);
            setDialogOpen(false);
            void queryClient.invalidateQueries({ queryKey: ME_QUERY_KEY });
          }
        },
      },
    );
  };

  const changeResource = (value: string) => {
    if (value !== "CASE" && value !== "ALERT") {
      return;
    }
    requestIdRef.current += 1;
    setResource(value);
    recovery.reset();
    setResult(null);
    setDialogOpen(false);
    setConfirmed(false);
  };

  return (
    <>
      <title>Recovery read · Simple SIEM</title>
      <div className="flex max-w-3xl flex-col gap-5">
        <div className="space-y-1">
          <h1
            tabIndex={-1}
            className="text-xl leading-8 font-semibold tracking-tight outline-none"
          >
            Recovery read
          </h1>
          <p className="text-sm text-muted-foreground">
            Read one restricted case or alert with a mandatory reason. The read
            is recorded in the audit log before results are shown and does not
            grant persistent access.
          </p>
        </div>

        <form
          className="flex flex-col gap-4 rounded-xl border border-border p-4"
          onSubmit={openConfirmation}
          noValidate
        >
          <Tabs value={resource} onValueChange={changeResource}>
            <TabsList aria-label="Recovery resource">
              <TabsTrigger value="CASE">Case</TabsTrigger>
              <TabsTrigger value="ALERT">Alert</TabsTrigger>
            </TabsList>
            <TabsContent value="CASE" tabIndex={-1} />
            <TabsContent value="ALERT" tabIndex={-1} />
          </Tabs>
          <FieldGroup className="gap-4">
            <Field>
              <FieldLabel htmlFor="recovery-identifier">
                Case or alert identifier
              </FieldLabel>
              <Input
                id="recovery-identifier"
                value={identifier}
                onChange={(event) => setIdentifier(event.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
              <FieldDescription>
                {resource === "CASE"
                  ? "Enter a case UUID or case number."
                  : "Enter an alert UUID."}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="recovery-reason">Reason</FieldLabel>
              <Input
                id="recovery-reason"
                value={reason}
                maxLength={REASON_MAX_LENGTH}
                onChange={(event) => setReason(event.target.value)}
                autoComplete="off"
              />
              <FieldDescription>
                Required, 1 to 500 characters. Recorded in the audit log.
              </FieldDescription>
            </Field>
          </FieldGroup>
          <div>
            <Button
              ref={reviewButtonRef}
              type="submit"
              disabled={!isValid}
            >
              Review recovery
            </Button>
          </div>
        </form>

        {result === null ? null : (
          <RecoveryResult
            result={result}
            onClear={() => {
              requestIdRef.current += 1;
              setResult(null);
              recovery.reset();
            }}
          />
        )}
      </div>

      <Dialog
        open={dialogOpen}
        onOpenChange={(open) => {
          if (!open) {
            requestIdRef.current += 1;
            setConfirmed(false);
          }
          setDialogOpen(open);
        }}
      >
        <DialogContent
          className="sm:max-w-lg"
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            reviewButtonRef.current?.focus();
          }}
        >
          <DialogHeader>
            <DialogTitle>Confirm recovery read</DialogTitle>
            <DialogDescription>
              This reads a single {resourceName(resource)} only. The read is
              recorded in the audit log before results are shown and does not
              grant persistent access.
            </DialogDescription>
          </DialogHeader>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 rounded-lg border border-border bg-muted/40 p-3 text-sm">
            <dt className="text-muted-foreground">Resource</dt>
            <dd>{resource === "CASE" ? "Case" : "Alert"}</dd>
            <dt className="text-muted-foreground">Identifier</dt>
            <dd className="break-all">{trimmedIdentifier}</dd>
            <dt className="text-muted-foreground">Reason</dt>
            <dd className="break-words">{trimmedReason}</dd>
          </dl>
          <div className="flex items-start gap-3 rounded-lg border border-border p-3">
            <Checkbox
              id="recovery-confirm"
              checked={confirmed}
              onCheckedChange={(value) => setConfirmed(value === true)}
            />
            <Label htmlFor="recovery-confirm" className="leading-snug">
              I confirm this audited read is necessary.
            </Label>
          </div>
          {recovery.isError ? (
            <p
              role="alert"
              className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
            >
              {recoveryErrorMessage(recovery.error)}
            </p>
          ) : null}
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="outline">
                Cancel
              </Button>
            </DialogClose>
            <Button
              type="button"
              disabled={!confirmed || recovery.isPending}
              onClick={submitRecovery}
            >
              {recovery.isPending
                ? "Reading…"
                : recovery.isError
                  ? "Try again"
                  : `Recover ${resourceName(resource)}`}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function resultRows(result: RecoveryRead): ResultRow[] {
  if (result.case !== undefined) {
    const recovered = result.case;
    return [
      ["Title", recovered.title],
      ["Case number", String(recovered.caseNumber)],
      ["Case ID", recovered.id],
      ["Status", recovered.status],
      ["Severity", recovered.severity],
      ["Outcome", recovered.outcome ?? "None"],
      ["Closure reason", recovered.closureReason ?? "None"],
      ["Access classification", recovered.accessClassification],
      ["Access tags", tagsLabel(recovered.accessTags)],
      ["First event", recovered.firstEventAt],
      ["Last event", recovered.lastEventAt],
      ["Last activity", recovered.lastActivityAt],
      ["Version", String(recovered.version)],
    ];
  }
  if (result.alert !== undefined) {
    const recovered = result.alert;
    return [
      ["Title", recovered.title],
      ["Alert ID", recovered.id],
      ["Status", recovered.status],
      ["Severity", recovered.severity],
      ["Detection", recovered.detectionId],
      ["Detection version", recovered.detectionVersion],
      ["Evidence count", String(recovered.evidenceCount)],
      ["Occurrence count", String(recovered.occurrenceCount)],
      ["Access classification", recovered.accessClassification],
      ["Access tags", tagsLabel(recovered.accessTags)],
      ["First event", recovered.firstEventAt],
      ["Last event", recovered.lastEventAt],
    ];
  }
  return [];
}

function RecoveryResult({
  result,
  onClear,
}: {
  result: RecoveryRead;
  onClear: () => void;
}) {
  const rows = resultRows(result);

  return (
    <section
      aria-labelledby="recovery-result-heading"
      className="flex flex-col gap-3 rounded-xl border border-border p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2
            id="recovery-result-heading"
            className="text-base font-semibold"
          >
            Recovery read result
          </h2>
          <p className="text-sm text-muted-foreground">
            This was an audited, read-only recovery read and did not grant
            access.
          </p>
        </div>
        <Button type="button" variant="outline" onClick={onClear}>
          Clear result
        </Button>
      </div>
      <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-sm sm:grid-cols-[minmax(9rem,auto)_minmax(0,1fr)]">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="min-w-0 break-words">{value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
