import { useQueryClient } from "@tanstack/react-query";
import { ShieldAlertIcon, TriangleAlertIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Outlet, useLocation, useOutletContext } from "react-router";
import { ApiError } from "../../api/client";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { useCurrentUser } from "../auth/session";
import { EmptyState } from "../shell/EmptyState";
import {
  policyQueryKey,
  useApplyPolicy,
  usePolicySnapshot,
  usePreviewPolicy,
} from "./queries";
import type {
  PolicyApplyRequest,
  PolicyDocument,
  PolicyDraftRequest,
  PolicyPreview,
  PolicySnapshot,
  PolicySource,
} from "./types";

export interface PolicyWorkspaceValue {
  snapshot: PolicySnapshot;
  draft: PolicyDocument;
  draftRevision: number;
  yamlText: string;
  draftDirty: boolean;
  setYamlText: (value: string) => void;
  updateDraft: (updater: (current: PolicyDocument) => PolicyDocument) => void;
  resetDraft: () => void;
  preview: PolicyPreview | null;
  previewing: boolean;
  previewError: string | null;
  applying: boolean;
  applyError: string | null;
  applyNotice: string | null;
  previewCurrentDraft: () => Promise<boolean>;
  previewYaml: () => Promise<boolean>;
  refreshPreview: () => Promise<void>;
  applyPreview: () => Promise<void>;
  refreshPolicy: () => Promise<void>;
  refreshing: boolean;
  refreshFailed: boolean;
  denyAccess: () => void;
  syncRevision: (snapshot: PolicySnapshot) => void;
}

export function usePolicyWorkspace(): PolicyWorkspaceValue {
  return useOutletContext<PolicyWorkspaceValue>();
}

export function clonePolicy(policy: PolicyDocument): PolicyDocument {
  return {
    version: 1,
    roles: policy.roles.map((role) => ({
      name: role.name,
      grants: role.grants.map((grant) => ({
        accessTag: grant.accessTag,
        permissions: [...grant.permissions],
      })),
    })),
  };
}

export function canonicalPolicyJSON(policy: PolicyDocument): string {
  const roles = [...policy.roles]
    .sort((left, right) => left.name.localeCompare(right.name))
    .map((role) => ({
      name: role.name,
      grants: [...role.grants]
        .sort((left, right) => left.accessTag.localeCompare(right.accessTag))
        .map((grant) => ({
          accessTag: grant.accessTag,
          permissions: [...grant.permissions].sort(),
        })),
    }));
  return JSON.stringify({ version: policy.version, roles });
}

export function describePolicyError(
  error: unknown,
  action: "preview" | "apply" | "activate" | "mapping" | "mappingApply",
): string {
  if (error instanceof ApiError) {
    if (error.status === 403) {
      return "Administrator access is required. Restricted policy data was cleared.";
    }
    if (error.code === "AUDIT_UNAVAILABLE" || error.status === 503) {
      return "Policy audit is unavailable. No changes were saved. Try again.";
    }
    if (error.code === "VERSION_CONFLICT" || error.status === 409) {
      if (action === "mappingApply") {
        if (error.message.includes("eligible")) {
          return "No eligible historical alerts match this reviewed mapping.";
        }
        if (error.message.includes("PREVIEW")) {
          return "Historical classification requires the policy to remain in PREVIEW.";
        }
        return "The policy or historical records changed. Refresh the mapping preview before classifying.";
      }
      if (error.message.includes("no changes")) {
        return "There are no changes to apply.";
      }
      if (error.message.includes("already active")) {
        return "Scoped enforcement is already active.";
      }
      if (error.message.includes("assigned")) {
        return "A removed role is still assigned to users. Remove it from those accounts first.";
      }
      return "The policy changed in another session. Refresh the preview before applying.";
    }
    if (error.status === 400) {
      return error.message;
    }
    if (error.code === "NETWORK_ERROR") {
      if (action === "mappingApply") {
        return "Cannot reach Simple SIEM. Your mapping preview is preserved; try again.";
      }
      return "Cannot reach Simple SIEM. Your draft is preserved; try again.";
    }
  }
  if (action === "activate") {
    return "Activation failed. Nothing was changed; try again.";
  }
  if (action === "mapping") {
    return "Could not preview historical mappings. Enter valid detection versions and tags.";
  }
  if (action === "mappingApply") {
    return "Could not classify historical alerts. Nothing was changed; try again.";
  }
  return "The policy request failed. Your draft is preserved; try again.";
}

export function PolicyLayout() {
  const { data: user, isPending: userPending } = useCurrentUser();
  const queryClient = useQueryClient();
  const location = useLocation();
  const isPolicyPage = location.pathname.endsWith("/policy");
  const title = isPolicyPage ? "Policy preview" : "Roles & access tags";
  const canManagePolicy = user?.roles.includes("ADMIN") ?? false;
  const [denied, setDenied] = useState(false);

  const denyAccess = useCallback(() => {
    setDenied(true);
  }, []);

  const snapshotQuery = usePolicySnapshot(
    user !== undefined && canManagePolicy && !denied,
  );
  const snapshot = snapshotQuery.data;
  const forbidden =
    snapshotQuery.error instanceof ApiError && snapshotQuery.error.status === 403;
  const showDenied =
    denied || (user !== undefined && !canManagePolicy) || forbidden;

  useEffect(() => {
    if (!showDenied) {
      return;
    }
    void queryClient.cancelQueries({ queryKey: policyQueryKey });
    queryClient.removeQueries({ queryKey: policyQueryKey });
    void queryClient.invalidateQueries({ queryKey: ["me"] });
  }, [queryClient, showDenied]);

  if (userPending) {
    return (
      <>
        <title>{`${title} · Simple SIEM`}</title>
        <h1
          tabIndex={-1}
          className="text-xl leading-8 font-semibold tracking-tight outline-none"
        >
          {title}
        </h1>
      </>
    );
  }

  if (showDenied) {
    return <PolicyDenied />;
  }

  if (snapshotQuery.isPending || snapshot === undefined) {
    if (snapshotQuery.isError) {
      return (
        <>
          <title>{`${title} · Simple SIEM`}</title>
          <div className="@container flex flex-col gap-4">
            <h1
              tabIndex={-1}
              className="text-xl leading-8 font-semibold tracking-tight outline-none"
            >
              {title}
            </h1>
            <section className="rounded-xl border border-border">
              <EmptyState
                tone="error"
                icon={TriangleAlertIcon}
                title="Could not load the access policy."
                onRetry={() => void snapshotQuery.refetch()}
              />
            </section>
          </div>
        </>
      );
    }
    return (
      <>
        <title>{`${title} · Simple SIEM`}</title>
        <div className="@container flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <h1
              tabIndex={-1}
              className="text-xl leading-8 font-semibold tracking-tight outline-none"
            >
              {title}
            </h1>
          </div>
          <div aria-busy="true" className="flex flex-col gap-3">
            <div className="skeleton h-8 w-48" />
            <div className="skeleton h-4 w-full" />
            <div className="skeleton h-4 w-2/3" />
            <span className="sr-only">Loading policy…</span>
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <title>{`${title} · Simple SIEM`}</title>
      <div className="@container flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <h1
            tabIndex={-1}
            className="text-xl leading-8 font-semibold tracking-tight outline-none"
          >
            {title}
          </h1>
          <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
            <span className="text-xs text-muted-foreground tabular-nums">
              Revision {snapshot.revision}
            </span>
            <Badge
              variant={snapshot.state === "ACTIVE" ? "secondary" : "outline"}
              className="rounded-md"
            >
              {snapshot.state === "ACTIVE" ? "Active" : "Preview"}
            </Badge>
          </div>
        </div>
        {snapshotQuery.isError ? (
          <div
            role="alert"
            className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            <span>
              Could not refresh the policy. Showing the last loaded policy.
            </span>
            <Button
              type="button"
              variant="outline"
              onClick={() => void snapshotQuery.refetch()}
            >
              Retry
            </Button>
          </div>
        ) : null}
        <PolicyWorkspace
          snapshot={snapshot}
          denyAccess={denyAccess}
          refreshPolicy={async () => {
            const result = await snapshotQuery.refetch();
            if (result.error instanceof ApiError && result.error.status === 403) {
              denyAccess();
            }
          }}
          refreshing={snapshotQuery.isFetching}
          refreshFailed={snapshotQuery.isError && snapshot !== undefined}
        />
      </div>
    </>
  );
}

function PolicyWorkspace({
  snapshot,
  denyAccess,
  refreshPolicy,
  refreshing,
  refreshFailed,
}: {
  snapshot: PolicySnapshot;
  denyAccess: () => void;
  refreshPolicy: () => Promise<void>;
  refreshing: boolean;
  refreshFailed: boolean;
}) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<PolicyDocument>(() =>
    clonePolicy(snapshot.policy),
  );
  const [draftRevision, setDraftRevision] = useState(snapshot.revision);
  const [yamlText, setYamlTextState] = useState(snapshot.yaml);
  const [preview, setPreview] = useState<PolicyPreview | null>(null);
  const [previewSource, setPreviewSource] = useState<PolicySource | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const [applyError, setApplyError] = useState<string | null>(null);
  const [applyNotice, setApplyNotice] = useState<string | null>(null);
  const previewGenerationRef = useRef(0);
  const previewMutation = usePreviewPolicy();
  const applyMutation = useApplyPolicy();
  const snapshotPolicyJSON = canonicalPolicyJSON(snapshot.policy);
  const draftPolicyJSON = canonicalPolicyJSON(draft);

  const updateDraft = (updater: (current: PolicyDocument) => PolicyDocument) => {
    previewGenerationRef.current += 1;
    setPreviewing(false);
    setDraft((current) => updater(clonePolicy(current)));
    setPreview(null);
    setPreviewSource(null);
    setPreviewError(null);
    setApplyError(null);
    setApplyNotice(null);
  };

  const setYamlText = (value: string) => {
    previewGenerationRef.current += 1;
    setPreviewing(false);
    setYamlTextState(value);
    setPreview(null);
    setPreviewSource(null);
    setPreviewError(null);
    setApplyError(null);
    setApplyNotice(null);
  };

  const resetDraft = () => {
    previewGenerationRef.current += 1;
    setPreviewing(false);
    setDraft(clonePolicy(snapshot.policy));
    setDraftRevision(snapshot.revision);
    setYamlTextState(snapshot.yaml);
    setPreview(null);
    setPreviewSource(null);
    setPreviewError(null);
    setApplyError(null);
    setApplyNotice("Draft reset to the saved policy.");
  };

  const runPreview = async (
    source: PolicySource,
    revision: number,
  ): Promise<PolicyPreview | null> => {
    const generation = (previewGenerationRef.current += 1);
    setPreviewing(true);
    setPreviewError(null);
    setApplyError(null);
    setApplyNotice(null);
    try {
      const request: PolicyDraftRequest =
        source.kind === "policy"
          ? { expectedRevision: revision, policy: source.policy }
          : { expectedRevision: revision, yaml: source.yaml };
      const result = await previewMutation.mutateAsync(request);
      if (generation !== previewGenerationRef.current) {
        return null;
      }
      setPreview(result);
      setPreviewSource(source);
      if (source.kind === "yaml") {
        setDraft(clonePolicy(result.proposed));
      }
      if (result.status !== "stale") {
        setDraftRevision(result.revision);
      }
      const cached = queryClient.getQueryData<PolicySnapshot>(policyQueryKey);
      if (cached !== undefined && result.revision !== cached.revision) {
        void queryClient.invalidateQueries({ queryKey: policyQueryKey });
      }
      return result;
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        denyAccess();
        return null;
      }
      if (generation !== previewGenerationRef.current) {
        return null;
      }
      setPreview(null);
      setPreviewSource(null);
      setPreviewError(describePolicyError(error, "preview"));
      return null;
    } finally {
      if (generation === previewGenerationRef.current) {
        setPreviewing(false);
      }
    }
  };

  const previewCurrentDraft = async () => {
    if (previewing || applying) {
      return false;
    }
    const result = await runPreview(
      { kind: "policy", policy: clonePolicy(draft) },
      draftRevision,
    );
    return result !== null;
  };

  const previewYaml = async () => {
    if (previewing || applying) {
      return false;
    }
    const result = await runPreview({ kind: "yaml", yaml: yamlText }, draftRevision);
    return result !== null;
  };

  const refreshPreview = async () => {
    if (previewSource === null || previewing || applying) {
      return;
    }
    const source = previewSource;
    const startRevision = preview?.revision ?? draftRevision;
    const first = await runPreview(source, startRevision);
    if (first?.status === "stale") {
      await runPreview(source, first.revision);
    }
  };

  const applyPreview = async () => {
    if (
      preview === null ||
      preview.status !== "applicable" ||
      previewSource === null ||
      previewing ||
      applying
    ) {
      return;
    }
    previewGenerationRef.current += 1;
    setApplying(true);
    setApplyError(null);
    setApplyNotice(null);
    const source = previewSource;
    const request: PolicyApplyRequest =
      source.kind === "policy"
        ? {
            expectedRevision: preview.expectedRevision,
            previewFingerprint: preview.fingerprint,
            policy: source.policy,
          }
        : {
            expectedRevision: preview.expectedRevision,
            previewFingerprint: preview.fingerprint,
            yaml: source.yaml,
          };
    try {
      const saved = await applyMutation.mutateAsync(request);
      setDraft(clonePolicy(saved.policy));
      setDraftRevision(saved.revision);
      setYamlTextState(saved.yaml);
      setPreview(null);
      setPreviewSource(null);
      setPreviewError(null);
      setApplyError(null);
      setApplyNotice(`Policy saved at revision ${saved.revision}.`);
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        denyAccess();
        return;
      }
      if (
        error instanceof ApiError &&
        error.code === "VERSION_CONFLICT" &&
        !error.message.includes("assigned") &&
        !error.message.includes("no changes")
      ) {
        setPreview((current) =>
          current === null ? null : { ...current, status: "stale" },
        );
      }
      setApplyError(describePolicyError(error, "apply"));
    } finally {
      setApplying(false);
    }
  };

  const syncRevision = (saved: PolicySnapshot) => {
    if (
      canonicalPolicyJSON(draft) === canonicalPolicyJSON(saved.policy) &&
      preview === null
    ) {
      setDraftRevision(saved.revision);
      setYamlTextState(saved.yaml);
    }
  };

  const value: PolicyWorkspaceValue = {
    snapshot,
    draft,
    draftRevision,
    yamlText,
    draftDirty: draftPolicyJSON !== snapshotPolicyJSON,
    setYamlText,
    updateDraft,
    resetDraft,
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
    denyAccess,
    syncRevision,
  };

  return <Outlet context={value} />;
}

function PolicyDenied() {
  return (
    <>
      <title>Roles & policy · Simple SIEM</title>
      <div className="@container flex flex-col gap-4">
        <h1
          tabIndex={-1}
          className="text-xl leading-8 font-semibold tracking-tight outline-none"
        >
          Administrator access is required.
        </h1>
        <section className="rounded-xl border border-border">
          <EmptyState
            icon={ShieldAlertIcon}
            title="Roles and policy are restricted to the ADMIN role."
            description="Restricted policy data was cleared and no policy content is displayed."
          />
        </section>
      </div>
    </>
  );
}
