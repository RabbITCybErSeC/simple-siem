import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { RefreshCwIcon } from "lucide-react";
import { ApiError } from "../../api/client";
import { Badge } from "../../components/ui/badge";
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
import { Separator } from "../../components/ui/separator";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import { Textarea } from "../../components/ui/textarea";
import {
  useActivatePolicy,
  useApplyHistoricalMapping,
  useHistoricalMappingPreview,
} from "./queries";
import {
  describePolicyError,
  usePolicyWorkspace,
} from "./PolicyLayout";
import type {
  HistoricalMappingPreview,
  PolicyGrant,
  PolicyPreview,
  PolicySnapshot,
} from "./types";

const DIALOG_LAYOUT =
  "flex max-h-[calc(100svh-2rem)] flex-col gap-0 p-0 sm:max-w-lg";

export function PolicyPage() {
  const workspace = usePolicyWorkspace();
  const {
    snapshot,
    draftRevision,
    yamlText,
    setYamlText,
    resetDraft,
    draftDirty,
    preview,
    previewing,
    previewError,
    applying,
    applyError,
    applyNotice,
    previewCurrentDraft,
    previewYaml,
    refreshPreview,
    applyPreview,
    refreshPolicy,
    refreshing,
    refreshFailed,
  } = workspace;
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [activationNotice, setActivationNotice] = useState<string | null>(null);

  const serverRevision = Math.max(snapshot.revision, draftRevision);
  const previewStaleByRevision =
    preview !== null && snapshot.revision > preview.revision;
  const draftBehindServer = snapshot.revision > draftRevision;
  const versionMismatch = draftBehindServer || previewStaleByRevision;
  const canApply =
    preview !== null &&
    preview.status === "applicable" &&
    preview.revision === draftRevision &&
    preview.revision >= snapshot.revision &&
    !previewing &&
    !applying;

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <section
        aria-labelledby="policy-preview-heading"
        className="flex min-w-0 flex-col gap-4 rounded-xl border border-border p-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2 id="policy-preview-heading" className="text-lg font-semibold">
              Review policy changes
            </h2>
            <p className="text-sm text-muted-foreground">
              Preview the role editor draft or a YAML import before applying it.
              Saved policy revision {snapshot.revision}.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={previewing || applying}
              onClick={() => {
                setExportNotice(null);
                void previewCurrentDraft();
              }}
            >
              {previewing ? "Checking draft…" : "Preview role draft"}
            </Button>
            <Button
              type="button"
              variant="outline"
              aria-busy={refreshing || undefined}
              disabled={refreshing}
              onClick={() => void refreshPolicy()}
            >
              <RefreshCwIcon
                aria-hidden="true"
                className={
                  refreshing
                    ? "animate-spin motion-reduce:animate-none"
                    : undefined
                }
              />
              Refresh policy review
            </Button>
          </div>
        </div>

        {refreshFailed ? (
          <div
            role="alert"
            className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            <span>Could not refresh the policy. Showing the last loaded state.</span>
            <Button
              type="button"
              variant="outline"
              onClick={() => void refreshPolicy()}
            >
              Retry
            </Button>
          </div>
        ) : null}

        {applyNotice === null ? null : (
          <p role="status" className="text-sm text-muted-foreground">
            {applyNotice}
          </p>
        )}
        {previewError === null ? null : (
          <p
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            {previewError}
          </p>
        )}
        {versionMismatch && preview === null ? (
          <p
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            A newer policy revision is available. Preview the current draft again
            before applying.
          </p>
        ) : null}
        {applyError === null ? null : (
          <p
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            {applyError}
          </p>
        )}

        {preview === null ? (
          <p className="text-sm text-muted-foreground">
            No preview yet. Toggle grants in Roles or edit the YAML below, then
            preview to see the grant differences and affected accounts.
          </p>
        ) : (
          <>
            <PreviewStatus
              preview={preview}
              versionMismatch={versionMismatch}
              previewing={previewing}
              onRefresh={() => void refreshPreview()}
            />
            <PolicyDiffSummary preview={preview} />
            <div className="min-w-0">
              <h3 className="text-sm font-medium">Proposed YAML</h3>
              <pre className="mt-1 max-h-64 w-full overflow-auto rounded-lg border border-border bg-muted/40 p-3 font-mono text-[13px]">
                {preview.yaml}
              </pre>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                disabled={!canApply}
                onClick={() => void applyPreview()}
              >
                {applying ? "Applying…" : "Apply policy"}
              </Button>
              <span className="text-xs text-muted-foreground">
                {preview.status === "stale" || versionMismatch
                  ? "Refresh the preview to apply your preserved draft."
                  : preview.status === "unchanged"
                    ? "No changes to apply."
                    : snapshot.state === "ACTIVE"
                      ? "Saving updates the active policy immediately for existing sessions."
                      : "Saving stages the policy in PREVIEW; activation stays separate."}
              </span>
            </div>
          </>
        )}
        <p className="text-xs text-muted-foreground">
          Server revision {serverRevision} · your draft is based on revision{" "}
          {draftRevision}.
        </p>
        {draftDirty ? (
          <Button
            type="button"
            variant="outline"
            className="self-start"
            disabled={previewing || applying}
            onClick={() => {
              resetDraft();
              setExportNotice(null);
            }}
          >
            Discard draft changes
          </Button>
        ) : null}
      </section>

      <section
        aria-labelledby="policy-yaml-heading"
        className="flex min-w-0 flex-col gap-3 rounded-xl border border-border p-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2 id="policy-yaml-heading" className="text-lg font-semibold">
              YAML export and import
            </h2>
            <p className="text-sm text-muted-foreground">
              Version 1, bounded YAML containing roles and scoped grants only.
              It never contains users, identities, or credentials.
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            disabled={previewing || applying}
            onClick={() => {
              setYamlText(snapshot.yaml);
              setExportNotice("Loaded the saved policy YAML for export.");
            }}
          >
            Export YAML
          </Button>
        </div>
        {exportNotice === null ? null : (
          <p role="status" className="text-sm text-muted-foreground">
            {exportNotice}
          </p>
        )}
        <Field>
          <FieldLabel htmlFor="policy-yaml">Policy YAML</FieldLabel>
          <Textarea
            id="policy-yaml"
            value={yamlText}
            spellCheck={false}
            rows={12}
            className="max-h-96 min-h-48 font-mono text-[13px]"
            onChange={(event) => {
              setYamlText(event.target.value);
              setExportNotice(null);
            }}
          />
          <FieldDescription>
            Edit and preview imported YAML before applying. Invalid input keeps
            your draft intact.
          </FieldDescription>
        </Field>
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={previewing || applying}
            onClick={() => {
              setExportNotice(null);
              void previewYaml();
            }}
          >
            {previewing ? "Checking YAML…" : "Preview YAML import"}
          </Button>
        </div>
      </section>

      <ActivationSection
        onNotice={setActivationNotice}
        activationNotice={activationNotice}
      />
    </div>
  );
}

function PreviewStatus({
  preview,
  versionMismatch,
  previewing,
  onRefresh,
}: {
  preview: PolicyPreview;
  versionMismatch: boolean;
  previewing: boolean;
  onRefresh: () => void;
}) {
  const isStale = preview.status === "stale" || versionMismatch;
  const label = isStale
    ? "Stale preview"
    : preview.status === "unchanged"
      ? "Unchanged"
      : "Applicable preview";
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Badge
        variant={isStale ? "outline" : "secondary"}
        className="rounded-md"
      >
        {label}
      </Badge>
      <span className="text-sm text-muted-foreground">
        {isStale
          ? "Someone saved a newer policy. Refresh the preview before applying; your edits are preserved."
          : preview.status === "unchanged"
            ? "The proposed policy matches the saved policy."
            : `Preview bound to revision ${preview.revision}.`}
      </span>
      {isStale ? (
        <Button
          type="button"
          variant="outline"
          disabled={previewing}
          onClick={onRefresh}
        >
          {previewing ? "Refreshing…" : "Refresh preview"}
        </Button>
      ) : null}
    </div>
  );
}

function PolicyDiffSummary({ preview }: { preview: PolicyPreview }) {
  const addedGrantCount = preview.diff.addedGrants.length;
  const removedGrantCount = preview.diff.removedGrants.length;
  const changedRoleCount =
    new Set([
      ...preview.diff.addedRoles,
      ...preview.diff.removedRoles,
      ...preview.diff.addedGrants.map((grant) => grant.role),
      ...preview.diff.removedGrants.map((grant) => grant.role),
    ]).size;
  const unchanged =
    preview.diff.addedRoles.length === 0 &&
    preview.diff.removedRoles.length === 0 &&
    addedGrantCount === 0 &&
    removedGrantCount === 0;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm">
        {unchanged
          ? "No role or grant differences."
          : `${changedRoleCount} ${changedRoleCount === 1 ? "role" : "roles"} changed · ${addedGrantCount + removedGrantCount} ${addedGrantCount + removedGrantCount === 1 ? "grant" : "grants"} changed · ${preview.affectedAccounts.length} ${preview.affectedAccounts.length === 1 ? "account" : "accounts"} affected`}
      </p>
      {preview.diff.addedRoles.length > 0 ? (
        <DiffList
          label="Roles added"
          entries={preview.diff.addedRoles.map((role) => `+ ${role}`)}
        />
      ) : null}
      {preview.diff.removedRoles.length > 0 ? (
        <DiffList
          label="Roles removed"
          entries={preview.diff.removedRoles.map((role) => `− ${role}`)}
        />
      ) : null}
      {preview.diff.addedGrants.length + preview.diff.removedGrants.length > 0 ? (
        <div>
          <h3 className="text-sm font-medium">Grant differences</h3>
          <ul
            aria-label="Grant differences"
            className="mt-1 flex flex-col gap-1 rounded-lg border border-border bg-muted/40 p-3 font-mono text-[13px]"
          >
            {preview.diff.addedGrants.map((grant) => (
              <li key={`add-${grantKey(grant)}`} className="break-words">
                + {grantLabel(grant)}
              </li>
            ))}
            {preview.diff.removedGrants.map((grant) => (
              <li key={`remove-${grantKey(grant)}`} className="break-words">
                − {grantLabel(grant)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <div>
        <h3 className="text-sm font-medium">
          Affected accounts ({preview.affectedAccounts.length})
        </h3>
        {preview.affectedAccounts.length === 0 ? (
          <p className="mt-1 text-sm text-muted-foreground">
            No active account&apos;s effective scoped grants would change.
          </p>
        ) : (
          <ul
            aria-label="Affected accounts"
            className="mt-1 flex flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3 text-sm"
          >
            {preview.affectedAccounts.map((account) => (
              <li key={account.userId} className="break-words">
                <span className="font-medium">{account.displayName}</span>
                <span className="text-muted-foreground">
                  {" "}
                  · {account.roles.join(", ") || "No roles"}
                </span>
                <ul className="mt-1 flex flex-col gap-0.5 pl-3 font-mono text-[13px]">
                  {account.addedGrants.map((grant) => (
                    <li key={`add-${grantKey(grant)}`}>
                      + {grantLabel(grant)}
                    </li>
                  ))}
                  {account.removedGrants.map((grant) => (
                    <li key={`remove-${grantKey(grant)}`}>
                      − {grantLabel(grant)}
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function DiffList({ label, entries }: { label: string; entries: string[] }) {
  return (
    <div>
      <h3 className="text-sm font-medium">{label}</h3>
      <ul className="mt-1 flex flex-col gap-1 rounded-lg border border-border bg-muted/40 p-3 font-mono text-[13px]">
        {entries.map((entry) => (
          <li key={entry}>{entry}</li>
        ))}
      </ul>
    </div>
  );
}

function grantLabel(grant: PolicyGrant): string {
  return `${grant.role} · ${grant.accessTag} · ${grant.permission}`;
}

function grantKey(grant: PolicyGrant): string {
  return `${grant.role}\x00${grant.accessTag}\x00${grant.permission}`;
}

function ActivationSection({
  onNotice,
  activationNotice,
}: {
  onNotice: (message: string | null) => void;
  activationNotice: string | null;
}) {
  const workspace = usePolicyWorkspace();
  const { snapshot, refreshPolicy, refreshing, refreshFailed, denyAccess, syncRevision } =
    workspace;
  const activation = useActivatePolicy();
  const mappingPreview = useHistoricalMappingPreview();
  const mappingApply = useApplyHistoricalMapping();
  const [lossConfirmedFor, setLossConfirmedFor] = useState<string | null>(null);
  const [writersConfirmedFor, setWritersConfirmedFor] = useState<string | null>(
    null,
  );
  const [dialogOpen, setDialogOpen] = useState(false);
  const [activationError, setActivationError] = useState<string | null>(null);
  const submitting = useRef(false);
  const reviewButtonRef = useRef<HTMLButtonElement>(null);

  const [mappingDetectionId, setMappingDetectionId] = useState("");
  const [mappingVersion, setMappingVersion] = useState("");
  const [mappingTags, setMappingTags] = useState("");
  const [mappingResult, setMappingResult] =
    useState<HistoricalMappingPreview | null>(null);
  const [mappingError, setMappingError] = useState<string | null>(null);
  const [mappingStale, setMappingStale] = useState(false);
  const [mappingNotice, setMappingNotice] = useState<string | null>(null);
  const [mappingDialogOpen, setMappingDialogOpen] = useState(false);
  const [mappingConfirmed, setMappingConfirmed] = useState(false);
  const [mappingApplyError, setMappingApplyError] = useState<string | null>(
    null,
  );
  const mappingReviewButtonRef = useRef<HTMLButtonElement>(null);

  const preview = snapshot.activationPreview;
  const activationReady =
    snapshot.state === "PREVIEW" &&
    preview.revision === snapshot.revision &&
    preview.fingerprint !== "";
  const lossConfirmed =
    preview.fingerprint !== "" && lossConfirmedFor === preview.fingerprint;
  const writersConfirmed =
    preview.fingerprint !== "" && writersConfirmedFor === preview.fingerprint;

  const mappingEligibleAlerts =
    mappingResult?.rules.reduce(
      (total, rule) => total + rule.unresolvedAlerts,
      0,
    ) ?? 0;
  const mappingExcludedAlerts =
    mappingResult?.rules.reduce(
      (total, rule) => total + rule.excludedAlerts,
      0,
    ) ?? 0;
  const mappingStateBlocked =
    mappingResult !== null &&
    (mappingResult.state !== "PREVIEW" || snapshot.state !== "PREVIEW");
  const mappingCurrent =
    mappingResult !== null &&
    !mappingStale &&
    !mappingStateBlocked &&
    mappingResult.revision === snapshot.revision;
  const mappingReviewReady = mappingCurrent && mappingEligibleAlerts > 0;
  const mappingReviewDisabled =
    !mappingReviewReady || mappingPreview.isPending || mappingApply.isPending;

  const resetMappingPreview = () => {
    setMappingResult(null);
    setMappingError(null);
    setMappingStale(false);
    setMappingNotice(null);
    setMappingApplyError(null);
    setMappingConfirmed(false);
  };

  const submitMapping = async (event: FormEvent) => {
    event.preventDefault();
    resetMappingPreview();
    const tags = mappingTags
      .split(",")
      .map((tag) => tag.trim())
      .filter((tag) => tag.length > 0);
    if (
      mappingDetectionId.trim() === "" ||
      mappingVersion.trim() === "" ||
      tags.length === 0
    ) {
      setMappingError("Enter a detection ID, version, and at least one access tag.");
      return;
    }
    try {
      const result = await mappingPreview.mutateAsync([
        {
          detectionId: mappingDetectionId.trim(),
          detectionVersion: mappingVersion.trim(),
          accessTags: tags,
        },
      ]);
      setMappingResult(result);
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        denyAccess();
        return;
      }
      setMappingError(describePolicyError(error, "mapping"));
    }
  };

  const openMappingDialog = () => {
    if (!mappingReviewReady || mappingApply.isPending) {
      return;
    }
    setMappingApplyError(null);
    setMappingConfirmed(false);
    setMappingDialogOpen(true);
  };

  const applyMapping = async () => {
    if (
      mappingResult === null ||
      !mappingCurrent ||
      !mappingConfirmed ||
      mappingApply.isPending
    ) {
      return;
    }
    setMappingApplyError(null);
    try {
      const applied = await mappingApply.mutateAsync({
        expectedRevision: mappingResult.revision,
        previewFingerprint: mappingResult.fingerprint,
        rules: mappingResult.rules.map((rule) => ({
          detectionId: rule.detectionId,
          detectionVersion: rule.detectionVersion,
          accessTags: rule.accessTags,
        })),
        confirmClassification: true,
      });
      setMappingDialogOpen(false);
      setMappingResult(null);
      setMappingStale(false);
      setMappingApplyError(null);
      setMappingConfirmed(false);
      setMappingNotice(
        applied.replayed
          ? "These historical mappings were already applied. No changes were made."
          : `Classified ${applied.classifiedAlerts} historical ${applied.classifiedAlerts === 1 ? "alert" : "alerts"}. Activation preview refreshed; review activation again.`,
      );
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        denyAccess();
        return;
      }
      if (error instanceof ApiError && error.code === "VERSION_CONFLICT") {
        setMappingStale(true);
      }
      setMappingApplyError(describePolicyError(error, "mappingApply"));
    }
  };

  const openActivation = () => {
    if (!activationReady || !lossConfirmed || !writersConfirmed) {
      return;
    }
    setActivationError(null);
    setDialogOpen(true);
  };

  const activate = async () => {
    if (
      submitting.current ||
      !lossConfirmed ||
      !writersConfirmed ||
      !activationReady
    ) {
      return;
    }
    submitting.current = true;
    setActivationError(null);
    try {
      const activated = await activation.mutateAsync({
        expectedRevision: preview.revision,
        previewFingerprint: preview.fingerprint,
        confirmAccessLoss: lossConfirmed,
        confirmWritersUpgraded: writersConfirmed,
      });
      setDialogOpen(false);
      syncRevision(activated);
      onNotice(`Scoped enforcement activated at revision ${activated.revision}.`);
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        denyAccess();
        return;
      }
      setActivationError(describePolicyError(error, "activate"));
    } finally {
      submitting.current = false;
    }
  };

  return (
    <section
      aria-labelledby="activation-heading"
      className="flex min-w-0 flex-col gap-4 rounded-xl border border-border p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="activation-heading" className="text-lg font-semibold">
            Scoped enforcement activation
          </h2>
          <p className="text-sm text-muted-foreground">
            Activation is separate from policy edits. Review the current staged
            revision, historical classifications, and affected accounts before
            an explicit activation.
          </p>
        </div>
        <Button
          type="button"
          variant="outline"
          aria-busy={refreshing || undefined}
          disabled={refreshing}
          onClick={() => void refreshPolicy()}
        >
          <RefreshCwIcon
            aria-hidden="true"
            className={
              refreshing
                ? "animate-spin motion-reduce:animate-none"
                : undefined
            }
          />
          Refresh activation review
        </Button>
      </div>

      {activationNotice === null ? null : (
        <p role="status" className="text-sm text-muted-foreground">
          {activationNotice}
        </p>
      )}
      {refreshFailed ? (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
        >
          <span>Could not refresh the activation review.</span>
          <Button
            type="button"
            variant="outline"
            onClick={() => void refreshPolicy()}
          >
            Retry
          </Button>
        </div>
      ) : null}

      {snapshot.state === "ACTIVE" ? (
        <div className="flex flex-col gap-2">
          <p className="text-sm">
            Scoped enforcement is active. Policy edits now take effect on the
            next request for every existing session.
          </p>
          <dl className="grid grid-cols-1 gap-x-4 gap-y-2 rounded-lg border border-border bg-muted/40 p-3 text-sm sm:grid-cols-[minmax(10rem,auto)_minmax(0,1fr)]">
            <dt className="text-muted-foreground">Activated</dt>
            <dd className="break-words">
              {snapshot.activatedAt ?? "Unavailable"}
            </dd>
            <dt className="text-muted-foreground">Activated by</dt>
            <dd className="font-mono text-[13px] break-all">
              {snapshot.activatedBy ?? "Unavailable"}
            </dd>
            <dt className="text-muted-foreground">Preview fingerprint</dt>
            <dd className="font-mono text-[13px] break-all">
              {snapshot.activationFingerprint ?? "Unavailable"}
            </dd>
          </dl>
        </div>
      ) : (
        <>
          {!activationReady ? (
            <p
              role="alert"
              className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
            >
              <span>
                The activation preview is out of date. Refresh the review
                before activating.
              </span>
              <Button
                type="button"
                variant="outline"
                disabled={refreshing}
                onClick={() => void refreshPolicy()}
              >
                Refresh review
              </Button>
            </p>
          ) : (
            <p className="text-sm text-muted-foreground">
              Reviewed staged revision {preview.revision} · fingerprint{" "}
              <span className="font-mono text-[13px]">
                {preview.fingerprint.slice(0, 12)}…
              </span>
            </p>
          )}

          <div className="grid gap-3 sm:grid-cols-3">
            <SummaryCount
              label="Unresolved alerts"
              value={preview.unresolvedAlerts}
            />
            <SummaryCount
              label="Unresolved cases"
              value={preview.unresolvedCases}
            />
            <SummaryCount
              label="Affected accounts"
              value={preview.affectedAccounts.length}
            />
          </div>

          <div className="min-w-0">
            <h3 className="text-sm font-medium">
              Historical classifications
            </h3>
            <p className="text-xs text-muted-foreground">
              Stored alert and case requirements grouped by detection and
              version. This review never rewrites legacy records.
            </p>
            <InventoryTable preview={preview} />
          </div>

          <div className="min-w-0">
            <h3 className="text-sm font-medium">
              Affected accounts ({preview.affectedAccounts.length})
            </h3>
            {preview.affectedAccounts.length === 0 ? (
              <p className="mt-1 text-sm text-muted-foreground">
                No active account would lose currently held scoped access.
              </p>
            ) : (
              <div
                role="region"
                aria-label="Affected accounts on activation"
                tabIndex={0}
                className="mt-1 overflow-x-auto rounded-xl border border-border outline-none focus-visible:ring-3 focus-visible:ring-ring [&>[data-slot=table-container]]:overflow-visible"
              >
                <Table className="[&_td]:h-9 [&_td]:px-3 [&_th]:h-9 [&_th]:px-3">
                  <TableCaption className="sr-only">
                    Affected accounts on activation
                  </TableCaption>
                  <TableHeader className="bg-muted/50 text-xs font-medium text-muted-foreground">
                    <TableRow className="h-9">
                      <TableHead className="text-muted-foreground">
                        Account
                      </TableHead>
                      <TableHead className="text-muted-foreground">
                        Roles
                      </TableHead>
                      <TableHead className="text-muted-foreground">
                        Denied scoped actions
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {preview.affectedAccounts.map((account) => (
                      <TableRow key={account.userId} className="h-9">
                        <TableCell className="max-w-56 font-medium whitespace-normal break-words">
                          {account.displayName}
                        </TableCell>
                        <TableCell className="max-w-56 whitespace-normal break-words">
                          {account.roles.join(", ") || "None"}
                        </TableCell>
                        <TableCell className="font-mono text-[13px] whitespace-normal break-words">
                          {account.deniedActions.join(", ")}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </div>

          <div className="min-w-0 rounded-lg border border-border p-3">
            <h3 className="text-sm font-medium">
              Preview historical mapping
            </h3>
            <p className="text-xs text-muted-foreground">
              Check which explicit reviewed mappings cover eligible historical
              alerts. Previewing writes nothing; applying requires an explicit
              confirmation while the policy stays in PREVIEW.
            </p>
            <form
              className="mt-2 flex flex-col gap-3"
              onSubmit={submitMapping}
              noValidate
            >
              <FieldGroup className="gap-3 sm:flex-row sm:items-end">
                <Field>
                  <FieldLabel htmlFor="mapping-detection">
                    Detection ID
                  </FieldLabel>
                  <Input
                    id="mapping-detection"
                    value={mappingDetectionId}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => {
                      resetMappingPreview();
                      setMappingDetectionId(event.target.value);
                    }}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="mapping-version">
                    Detection version
                  </FieldLabel>
                  <Input
                    id="mapping-version"
                    value={mappingVersion}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="1.0.0"
                    onChange={(event) => {
                      resetMappingPreview();
                      setMappingVersion(event.target.value);
                    }}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="mapping-tags">Access tags</FieldLabel>
                  <Input
                    id="mapping-tags"
                    value={mappingTags}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="identity, hr"
                    onChange={(event) => {
                      resetMappingPreview();
                      setMappingTags(event.target.value);
                    }}
                  />
                </Field>
              </FieldGroup>
              <FieldDescription>
                Comma-separated canonical access tags for one detection version.
              </FieldDescription>
              {mappingError === null ? null : (
                <p
                  role="alert"
                  className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
                >
                  {mappingError}
                </p>
              )}
              <div>
                <Button
                  type="submit"
                  variant="outline"
                  disabled={mappingPreview.isPending}
                >
                  {mappingPreview.isPending
                    ? "Previewing mapping…"
                    : "Preview mapping"}
                </Button>
              </div>
            </form>
            {mappingNotice === null ? null : (
              <p role="status" className="mt-3 text-sm text-muted-foreground">
                {mappingNotice}
              </p>
            )}
            {mappingResult === null ? null : (
              <div className="mt-3 flex min-w-0 flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3 text-sm">
                <p className="break-words">
                  Policy state {mappingResult.state} · revision{" "}
                  {mappingResult.revision} · fingerprint{" "}
                  <span className="font-mono text-[13px] break-all">
                    {mappingResult.fingerprint}
                  </span>
                </p>
                <p>
                  {mappingResult.uncoveredAlerts} uncovered alerts ·{" "}
                  {mappingResult.resolvableCases} resolvable cases ·{" "}
                  {mappingResult.remainingUnresolvedCases} remaining unresolved
                  cases
                </p>
                <p>
                  {mappingEligibleAlerts} eligible alerts ·{" "}
                  {mappingExcludedAlerts} excluded alerts
                </p>
                <ul className="flex flex-col gap-1 font-mono text-[13px]">
                  {mappingResult.rules.map((rule) => (
                    <li
                      key={`${rule.detectionId}@${rule.detectionVersion}`}
                      className="break-words"
                    >
                      {rule.detectionId}@{rule.detectionVersion} ·{" "}
                      {rule.accessTags.join(", ")} · {rule.unresolvedAlerts}{" "}
                      alerts · {rule.unresolvedCases} cases ·{" "}
                      {rule.excludedAlerts} excluded
                    </li>
                  ))}
                </ul>
                {mappingStale ? (
                  <p
                    role="status"
                    className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
                  >
                    Mapping preview is stale. Preview it again before
                    classifying.
                  </p>
                ) : mappingStateBlocked ? (
                  <p className="text-sm text-muted-foreground">
                    Historical classification requires the policy to remain in
                    PREVIEW.
                  </p>
                ) : mappingResult.revision !== snapshot.revision ? (
                  <p className="text-sm text-muted-foreground">
                    The policy revision changed. Preview the mapping again
                    before classifying.
                  </p>
                ) : mappingEligibleAlerts === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No eligible historical alerts match these reviewed rules.
                  </p>
                ) : null}
                <div>
                  <Button
                    ref={mappingReviewButtonRef}
                    type="button"
                    variant="outline"
                    disabled={mappingReviewDisabled}
                    onClick={openMappingDialog}
                  >
                    Review historical classification
                  </Button>
                </div>
              </div>
            )}
          </div>

          <Separator />

          <div className="flex flex-col gap-3">
            <h3 className="text-sm font-medium">Operator acknowledgements</h3>
            <div className="flex items-start gap-3">
              <Checkbox
                id="activation-loss-confirm"
                checked={lossConfirmed}
                onCheckedChange={(checked) =>
                  setLossConfirmedFor(
                    checked === true ? preview.fingerprint : null,
                  )
                }
              />
              <Label htmlFor="activation-loss-confirm" className="leading-snug">
                I acknowledge that the accounts shown above will lose scoped
                access when enforcement is activated.
              </Label>
            </div>
            <div className="flex items-start gap-3">
              <Checkbox
                id="activation-writers-confirm"
                checked={writersConfirmed}
                onCheckedChange={(checked) =>
                  setWritersConfirmedFor(
                    checked === true ? preview.fingerprint : null,
                  )
                }
              />
              <Label htmlFor="activation-writers-confirm" className="leading-snug">
                I confirm every running writer and legacy entry point has been
                upgraded to enforce the active policy.
              </Label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                ref={reviewButtonRef}
                type="button"
                disabled={
                  !activationReady || !lossConfirmed || !writersConfirmed
                }
                onClick={openActivation}
              >
                Review activation
              </Button>
              <span className="text-xs text-muted-foreground">
                Activation is irreversible after it commits.
              </span>
            </div>
          </div>
        </>
      )}

      <Dialog
        open={dialogOpen}
        onOpenChange={(open) => {
          if (activation.isPending) {
            return;
          }
          if (!open) {
            setActivationError(null);
          }
          setDialogOpen(open);
        }}
      >
        <DialogContent
          className={DIALOG_LAYOUT}
          onCloseAutoFocus={(event) => {
            if (reviewButtonRef.current === null) {
              return;
            }
            event.preventDefault();
            reviewButtonRef.current.focus();
          }}
        >
          <DialogHeader className="px-6 pt-6">
            <DialogTitle>Activate scoped enforcement</DialogTitle>
            <DialogDescription>
              Enforce this reviewed policy immediately for every request and
              existing session. This cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-6 py-4">
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 rounded-lg border border-border bg-muted/40 p-3 text-sm">
              <dt className="text-muted-foreground">Revision</dt>
              <dd className="tabular-nums">{preview.revision}</dd>
              <dt className="text-muted-foreground">Fingerprint</dt>
              <dd className="font-mono text-[13px] break-all">
                {preview.fingerprint}
              </dd>
              <dt className="text-muted-foreground">Unresolved</dt>
              <dd>
                {preview.unresolvedAlerts} alerts · {preview.unresolvedCases}{" "}
                cases
              </dd>
              <dt className="text-muted-foreground">Affected accounts</dt>
              <dd>{preview.affectedAccounts.length}</dd>
            </dl>
            {activationError === null ? null : (
              <p
                role="alert"
                className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
              >
                {activationError}
              </p>
            )}
          </div>
          <DialogFooter className="mx-0 mb-0 flex-row justify-end gap-2 border-t px-6 py-4">
            <DialogClose asChild>
              <Button type="button" variant="outline">
                Cancel
              </Button>
            </DialogClose>
            <Button
              type="button"
              disabled={
                activation.isPending ||
                !activationReady ||
                !lossConfirmed ||
                !writersConfirmed
              }
              onClick={() => void activate()}
            >
              {activation.isPending
                ? "Activating…"
                : activationError === null
                  ? "Activate scoped enforcement"
                  : "Try activation again"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={mappingDialogOpen}
        onOpenChange={(open) => {
          if (mappingApply.isPending) {
            return;
          }
          if (!open) {
            setMappingApplyError(null);
          }
          setMappingDialogOpen(open);
        }}
      >
        <DialogContent
          className={DIALOG_LAYOUT}
          onCloseAutoFocus={(event) => {
            if (mappingReviewButtonRef.current === null) {
              return;
            }
            event.preventDefault();
            mappingReviewButtonRef.current.focus();
          }}
        >
          <DialogHeader className="px-6 pt-6">
            <DialogTitle>Confirm historical classification</DialogTitle>
            <DialogDescription>
              Classify only the exact reviewed historical alerts below. This
              does not activate scoped enforcement; the refreshed activation
              preview must be reviewed separately.
            </DialogDescription>
          </DialogHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-6 py-4">
            {mappingResult === null ? null : (
              <>
                <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 rounded-lg border border-border bg-muted/40 p-3 text-sm">
                  <dt className="text-muted-foreground">Policy state</dt>
                  <dd>{mappingResult.state}</dd>
                  <dt className="text-muted-foreground">Revision</dt>
                  <dd className="tabular-nums">{mappingResult.revision}</dd>
                  <dt className="text-muted-foreground">Fingerprint</dt>
                  <dd className="font-mono text-[13px] break-all">
                    {mappingResult.fingerprint}
                  </dd>
                  <dt className="text-muted-foreground">Eligible alerts</dt>
                  <dd className="tabular-nums">{mappingEligibleAlerts}</dd>
                  <dt className="text-muted-foreground">Excluded alerts</dt>
                  <dd className="tabular-nums">{mappingExcludedAlerts}</dd>
                </dl>
                <ul className="flex flex-col gap-1 font-mono text-[13px]">
                  {mappingResult.rules.map((rule) => (
                    <li
                      key={`dialog-${rule.detectionId}@${rule.detectionVersion}`}
                      className="break-words"
                    >
                      {rule.detectionId}@{rule.detectionVersion} ·{" "}
                      {rule.accessTags.join(", ")} · {rule.unresolvedAlerts}{" "}
                      alerts · {rule.excludedAlerts} excluded
                    </li>
                  ))}
                </ul>
                <div className="flex items-start gap-3">
                  <Checkbox
                    id="mapping-confirm-classification"
                    checked={mappingConfirmed}
                    onCheckedChange={(checked) =>
                      setMappingConfirmed(checked === true)
                    }
                  />
                  <Label
                    htmlFor="mapping-confirm-classification"
                    className="leading-snug"
                  >
                    I confirm these exact reviewed mappings may classify the
                    matching historical alerts.
                  </Label>
                </div>
              </>
            )}
            {mappingApplyError === null ? null : (
              <p
                role="alert"
                className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
              >
                {mappingApplyError}
              </p>
            )}
          </div>
          <DialogFooter className="mx-0 mb-0 flex-row justify-end gap-2 border-t px-6 py-4">
            <DialogClose asChild>
              <Button type="button" variant="outline">
                Cancel
              </Button>
            </DialogClose>
            <Button
              type="button"
              disabled={
                mappingApply.isPending ||
                !mappingConfirmed ||
                !mappingReviewReady
              }
              onClick={() => void applyMapping()}
            >
              {mappingApply.isPending
                ? "Classifying…"
                : mappingApplyError !== null && !mappingStale
                  ? "Try classification again"
                  : "Classify historical alerts"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  );
}

function SummaryCount({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-border bg-muted/40 px-3 py-2">
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <p className="text-lg font-semibold tabular-nums">{value}</p>
    </div>
  );
}

function InventoryTable({
  preview,
}: {
  preview: PolicySnapshot["activationPreview"];
}) {
  const rows = [
    ...preview.inventory.alerts.map((entry) => ({
      key: `alert-${entry.detectionId}-${entry.detectionVersion}-${entry.classification}-${entry.tags.join(",")}`,
      type: "Alert",
      detectionId: entry.detectionId,
      detectionVersion: entry.detectionVersion,
      classification: entry.classification,
      tags: entry.tags,
      count: entry.count,
    })),
    ...preview.inventory.cases.map((entry) => ({
      key: `case-${entry.detectionId}-${entry.classification}-${entry.tags.join(",")}`,
      type: "Case",
      detectionId: entry.detectionId,
      detectionVersion: "—",
      classification: entry.classification,
      tags: entry.tags,
      count: entry.count,
    })),
  ];
  if (rows.length === 0) {
    return (
      <p className="mt-1 text-sm text-muted-foreground">
        No historical alerts or cases are stored yet.
      </p>
    );
  }
  return (
    <div
      role="region"
      aria-label="Historical classifications by detection and version"
      tabIndex={0}
      className="mt-1 overflow-x-auto rounded-xl border border-border outline-none focus-visible:ring-3 focus-visible:ring-ring [&>[data-slot=table-container]]:overflow-visible"
    >
      <Table className="[&_td]:h-9 [&_td]:px-3 [&_th]:h-9 [&_th]:px-3">
        <TableCaption className="sr-only">
          Historical classifications by detection and version
        </TableCaption>
        <TableHeader className="bg-muted/50 text-xs font-medium text-muted-foreground">
          <TableRow className="h-9">
            <TableHead className="text-muted-foreground">Type</TableHead>
            <TableHead className="text-muted-foreground">Detection</TableHead>
            <TableHead className="text-muted-foreground">Version</TableHead>
            <TableHead className="text-muted-foreground">
              Classification
            </TableHead>
            <TableHead className="text-muted-foreground">Access tags</TableHead>
            <TableHead className="text-right text-muted-foreground">
              Count
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow key={row.key} className="h-9">
              <TableCell>{row.type}</TableCell>
              <TableCell className="max-w-56 whitespace-normal break-words">
                {row.detectionId}
              </TableCell>
              <TableCell className="font-mono text-[13px]">
                {row.detectionVersion}
              </TableCell>
              <TableCell>{row.classification}</TableCell>
              <TableCell className="max-w-56 whitespace-normal break-words">
                {row.tags.length === 0 ? "None" : row.tags.join(", ")}
              </TableCell>
              <TableCell className="text-right tabular-nums">
                {row.count}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
