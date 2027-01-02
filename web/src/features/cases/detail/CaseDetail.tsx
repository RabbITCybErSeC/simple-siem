import { useQueryClient } from "@tanstack/react-query";
import {
  LinkIcon,
  Maximize2Icon,
  Minimize2Icon,
  TriangleAlertIcon,
  XIcon,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import { ApiError } from "../../../api/client";
import { hasPermission, useCurrentUser } from "../../auth/session";
import { Badge } from "../../../components/ui/badge";
import { Button } from "../../../components/ui/button";
import { Input } from "../../../components/ui/input";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../../../components/ui/tabs";
import { EmptyState } from "../../shell/EmptyState";
import type {
  CaseCommands,
  TimeZoneSetting,
} from "../../shell/types";
import { setCaseCommands } from "../../shell/commands";
import { hasOpenOverlay } from "../../shell/shortcuts";
import { SEVERITY_STYLES } from "../CaseTable";
import type {
  CaseDetailLayout,
  CaseDetailView,
  CaseQueueState,
} from "../types";
import { absoluteLink, copyText } from "./clipboard";
import { CloseCaseDialog } from "./CloseCaseDialog";
import {
  AlertsSection,
  Overview,
  STATUS_LABELS,
  TimelineSection,
} from "./CaseSections";
import { describeCaseFailure } from "./failures";
import {
  CaseAccessLostError,
  isCaseAccessLoss,
  useCaseAccessState,
} from "../queries";
import { caseQueryKey, useAssignCase, useCaseDetail } from "./queries";
import type { CaseActionFailure, CaseDetail as CaseDetailData } from "./types";

export interface CaseDetailProps {
  caseNumber: number;
  view: CaseDetailView;
  layout: CaseDetailLayout;
  queueState: CaseQueueState;
  timeZone: TimeZoneSetting;
  /** A row's `e` asks for the close dialog once this detail has loaded. */
  closeRequested?: boolean;
  onCloseRequestHandled?: () => void;
  onViewChange: (view: CaseDetailView) => void;
  onLayoutChange: (layout: CaseDetailLayout) => void;
  onClose: () => void;
}

interface DetailFailure {
  message: string;
  retry: boolean;
}

export interface CaseActionAlertProps {
  failure: CaseActionFailure;
  onReload: () => void;
}

const COPY_STATUS_MILLISECONDS = 2_000;

export function describeAssignFailure(error: unknown): CaseActionFailure {
  return describeCaseFailure(error, {
    versionConflict: "This case changed since you opened it.",
    stateConflict: "This case is closed.",
    forbidden: "You do not have permission to assign this case.",
    validation: "This user cannot be assigned.",
  });
}

export function CaseActionAlert({ failure, onReload }: CaseActionAlertProps) {
  return (
    <div
      role="alert"
      className="rounded-lg border border-destructive/30 bg-destructive/10 p-4 text-sm text-foreground"
    >
      <p>{failure.message}</p>
      {failure.reload ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="mt-3"
          onClick={onReload}
        >
          Reload case
        </Button>
      ) : null}
    </div>
  );
}

export function CaseDetail({
  caseNumber,
  view,
  layout,
  queueState,
  timeZone,
  closeRequested = false,
  onCloseRequestHandled,
  onViewChange,
  onLayoutChange,
  onClose,
}: CaseDetailProps) {
  const queryClient = useQueryClient();
  const detailQuery = useCaseDetail(caseNumber);
  const caseAccess = useCaseAccessState();
  const [seenDetailAccess] = useState(caseAccess.detail);
  const hiddenForAccessLoss = caseAccess.detail !== seenDetailAccess;
  const accessLost =
    hiddenForAccessLoss ||
    (detailQuery.isError &&
      (detailQuery.error instanceof CaseAccessLostError ||
        isCaseAccessLoss(detailQuery.error)));
  const loadedCaseId = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (detailQuery.data !== undefined) {
      loadedCaseId.current = detailQuery.data.id;
    }
  }, [detailQuery.data]);
  useEffect(() => {
    if (!hiddenForAccessLoss) {
      return;
    }
    const caseId = loadedCaseId.current;
    if (caseId !== undefined) {
      queryClient.removeQueries({ queryKey: ["case", caseId] });
    }
    queryClient.removeQueries({
      queryKey: caseQueryKey(caseNumber),
      exact: true,
    });
  }, [hiddenForAccessLoss, queryClient, caseNumber]);
  const detail = accessLost ? undefined : detailQuery.data;
  const { data: currentUser } = useCurrentUser();
  const canWrite = hasPermission(currentUser, "case:write");
  const canClose = hasPermission(currentUser, "case:close");
  const {
    mutate: assignCaseMutation,
    isPending: assignPending,
  } = useAssignCase();
  const [assignFailed, setAssignFailed] = useState<CaseActionFailure | null>(
    null,
  );
  const [closeOpen, setCloseOpen] = useState(false);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const fallbackInputRef = useRef<HTMLInputElement>(null);
  const copyTimer = useRef<number | undefined>(undefined);
  const [announcement, setAnnouncement] = useState<string | null>(null);
  const [fallbackLink, setFallbackLink] = useState<string | null>(null);

  const announce = useCallback((message: string) => {
    setAnnouncement(message);
    window.clearTimeout(copyTimer.current);
    copyTimer.current = window.setTimeout(
      () => setAnnouncement(null),
      COPY_STATUS_MILLISECONDS,
    );
  }, []);

  useEffect(() => {
    headingRef.current?.focus();
  }, [caseNumber]);

  useEffect(() => {
    return () => window.clearTimeout(copyTimer.current);
  }, []);

  useEffect(() => {
    if (fallbackLink !== null) {
      fallbackInputRef.current?.focus();
      fallbackInputRef.current?.select();
    }
  }, [fallbackLink]);

  const copyLink = useCallback(async () => {
    const link = absoluteLink(window.location, new Date());
    const copied = await copyText(link);
    if (!copied) {
      setFallbackLink(link);
      setAnnouncement(null);
      return;
    }

    setFallbackLink(null);
    announce("Link copied");
  }, [announce]);

  const closeCase = useCallback(
    (closed: CaseDetailData) => {
      setCloseOpen(false);
      onCloseRequestHandled?.();
      headingRef.current?.focus();
      announce(`Case #${closed.caseNumber} closed`);
    },
    [announce, onCloseRequestHandled],
  );

  const changeCloseOpen = (open: boolean) => {
    if (!open && closeRequested) {
      onCloseRequestHandled?.();
    }
    setCloseOpen(open);
  };

  const closeDialogOpen =
    canClose &&
    (closeOpen ||
      (closeRequested && detail !== undefined && detail.status !== "CLOSED"));

  // A requested close that this account or case cannot satisfy must not leak
  // into the next case.
  useEffect(() => {
    if (closeRequested && (!canClose || detail?.status === "CLOSED")) {
      onCloseRequestHandled?.();
    }
  }, [canClose, closeRequested, detail, onCloseRequestHandled]);

  const assign = useCallback(
    (assigneeId: string | null) => {
      if (detail === undefined) {
        return;
      }
      setAssignFailed(null);
      assignCaseMutation(
        {
          caseId: detail.id,
          caseNumber,
          request: { assigneeId, version: detail.version },
        },
        { onError: (error) => setAssignFailed(describeAssignFailure(error)) },
      );
    },
    [assignCaseMutation, caseNumber, detail],
  );

  const assignedToMe =
    currentUser !== undefined && detail?.assignee?.id === currentUser.id;

  const assignCase = useCallback(() => {
    if (currentUser === undefined) {
      return;
    }
    assign(assignedToMe ? null : currentUser.id);
  }, [assign, assignedToMe, currentUser]);

  const canStartWork = canWrite && assignedToMe && detail?.status === "OPEN";

  // The palette runs the same actions as the pane, so the detail stays the
  // single owner of assign, close, copy link, and the layout toggle. Row and
  // route commands register even while the case is loading or missing.
  useEffect(() => {
    const commands: CaseCommands = {
      caseNumber,
      copyLink: () => void copyLink(),
      closeDetail: onClose,
      toggleFullPage: () =>
        onLayoutChange(layout === "full" ? "split" : "full"),
    };
    if (detail !== undefined && detail.status !== "CLOSED") {
      if (canWrite) {
        commands.assignLabel = assignedToMe ? "Unassign" : "Assign to me";
        commands.assign = assignCase;
      }
      if (canClose) {
        commands.close = () => setCloseOpen(true);
      }
    }
    setCaseCommands(commands);
    return () => setCaseCommands(undefined);
  }, [
    assignCase,
    assignedToMe,
    canClose,
    canWrite,
    caseNumber,
    copyLink,
    detail,
    layout,
    onClose,
    onLayoutChange,
  ]);

  function handleKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    if (event.key !== "Escape" || hasOpenOverlay()) {
      return;
    }
    event.preventDefault();
    onClose();
  }

  const loadFailure =
    detailQuery.isError && detailQuery.error !== null
      ? describeDetailFailure(detailQuery.error, caseNumber)
      : hiddenForAccessLoss
        ? { message: "You no longer have access to this case.", retry: false }
        : null;

  return (
    <section
      aria-label={`Case #${caseNumber}`}
      onKeyDown={handleKeyDown}
      className="min-w-0"
    >
      <div
        data-case-header
        className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background pb-3"
      >
        <div className="flex items-start gap-2">
          <h2
            ref={headingRef}
            tabIndex={-1}
            title={detail?.title}
            className="min-w-0 flex-1 truncate text-lg leading-8 font-semibold tracking-tight outline-none"
          >
            #{caseNumber}
            {detail === undefined ? "" : ` ${detail.title}`}
          </h2>
          <div className="flex shrink-0 items-center">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Copy link"
              title="Copy link"
              onClick={() => void copyLink()}
            >
              <LinkIcon aria-hidden="true" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Toggle full page"
              title={layout === "full" ? "Show the queue" : "Full page"}
              aria-pressed={layout === "full"}
              onClick={() =>
                onLayoutChange(layout === "full" ? "split" : "full")
              }
            >
              {layout === "full" ? (
                <Minimize2Icon aria-hidden="true" />
              ) : (
                <Maximize2Icon aria-hidden="true" />
              )}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Close case detail"
              title="Close (Esc)"
              onClick={onClose}
            >
              <XIcon aria-hidden="true" />
            </Button>
          </div>
        </div>
        {detail === undefined ? null : (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <div className="flex min-w-0 flex-wrap items-center gap-2 text-sm text-muted-foreground">
              <Badge className={SEVERITY_STYLES[detail.severity].className}>
                {SEVERITY_STYLES[detail.severity].label}
              </Badge>
              <Badge variant="outline" className="rounded-md">
                {STATUS_LABELS[detail.status]}
              </Badge>
              <span aria-hidden="true">·</span>
              <span className="min-w-0 truncate">
                {detail.assignee?.displayName ?? "Unassigned"}
              </span>
            </div>
            {detail.status === "CLOSED" || (!canWrite && !canClose) ? null : (
              <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
                {currentUser !== undefined && canStartWork ? (
                  <Button
                    type="button"
                    disabled={assignPending}
                    onClick={() => assign(currentUser.id)}
                  >
                    Start work
                  </Button>
                ) : null}
                {canWrite ? (
                  <Button
                    type="button"
                    variant={canStartWork ? "outline" : undefined}
                    disabled={assignPending || currentUser === undefined}
                    onClick={assignCase}
                  >
                    {assignedToMe ? "Unassign" : "Assign to me"}
                  </Button>
                ) : null}
                {canClose ? (
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => setCloseOpen(true)}
                  >
                    Close case
                  </Button>
                ) : null}
              </div>
            )}
          </div>
        )}
      </div>

      <p role="status" className="sr-only">
        {announcement}
      </p>
      {assignFailed === null ? null : (
        <div className="mt-3">
          <CaseActionAlert
            failure={assignFailed}
            onReload={() => {
              setAssignFailed(null);
              void detailQuery.refetch();
            }}
          />
        </div>
      )}
      {fallbackLink === null ? null : (
        <div className="mt-3">
          <label htmlFor="case-link" className="text-xs text-muted-foreground">
            Case link
          </label>
          <Input
            id="case-link"
            ref={fallbackInputRef}
            readOnly
            value={fallbackLink}
            className="mt-1 font-mono text-xs"
            onFocus={(event) => event.currentTarget.select()}
          />
        </div>
      )}

      {loadFailure === null ? null : (
        <div className="mt-4">
          <EmptyState
            tone="error"
            icon={TriangleAlertIcon}
            title={loadFailure.message}
            onRetry={
              loadFailure.retry
                ? () => void detailQuery.refetch()
                : undefined
            }
          />
        </div>
      )}

      {detail === undefined ? (
        loadFailure === null ? (
          <div aria-busy="true" className="mt-4 space-y-4">
            <span className="sr-only">Loading case…</span>
            <div className="skeleton h-6 w-1/2" />
            <div className="rounded-xl border bg-card px-4 py-3">
              <div className="space-y-2">
                {Array.from({ length: 4 }, (_, index) => (
                  <div
                    key={index}
                    className="grid grid-cols-[8rem_minmax(0,1fr)] gap-4"
                  >
                    <div className="skeleton h-4 w-20" />
                    <div className="skeleton h-4 w-2/5" />
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : null
      ) : (
        <Tabs
          value={view}
          onValueChange={(value) => onViewChange(value as CaseDetailView)}
          className="mt-4"
        >
          <div className="max-w-full overflow-x-auto">
            <TabsList aria-label="Case sections">
              <TabsTrigger value="overview">Overview</TabsTrigger>
              <TabsTrigger value="alerts">
                {`Alerts ${detail.alertCount}`}
              </TabsTrigger>
              <TabsTrigger value="timeline">Timeline</TabsTrigger>
              <TabsTrigger value="activity">Activity</TabsTrigger>
            </TabsList>
          </div>
          <TabsContent value="overview">
            <Overview
              detail={detail}
              queueState={queueState}
              timeZone={timeZone}
            />
          </TabsContent>
          <TabsContent value="alerts">
            <AlertsSection caseId={detail.id} timeZone={timeZone} />
          </TabsContent>
          <TabsContent value="timeline">
            <TimelineSection caseId={detail.id} timeZone={timeZone} />
          </TabsContent>
          <TabsContent value="activity">
            <TimelineSection
              caseId={detail.id}
              kind="ACTIVITY"
              timeZone={timeZone}
            />
          </TabsContent>
        </Tabs>
      )}

      {detail === undefined ? null : (
        <CloseCaseDialog
          key={detail.caseNumber}
          detail={detail}
          open={closeDialogOpen}
          onOpenChange={changeCloseOpen}
          onReload={() => void detailQuery.refetch()}
          onClosed={closeCase}
        />
      )}
    </section>
  );
}

function describeDetailFailure(
  error: Error,
  caseNumber: number,
): DetailFailure {
  if (error instanceof CaseAccessLostError) {
    return {
      message: "You no longer have access to this case.",
      retry: false,
    };
  }
  if (error instanceof ApiError) {
    if (error.status === 404) {
      return {
        message: `Case #${caseNumber} was not found.`,
        retry: false,
      };
    }
    if (error.status === 403) {
      return {
        message: "You do not have permission to view this case.",
        retry: false,
      };
    }
    if (error.code === "NETWORK_ERROR") {
      return { message: "Cannot reach Simple SIEM. Try again.", retry: true };
    }
  }
  return { message: "Something went wrong. Try again.", retry: true };
}
