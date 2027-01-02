import { useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeftIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
  UserXIcon,
  UsersIcon,
} from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { RefObject } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { cn } from "@/lib/utils";
import { ApiError } from "../../api/client";
import type { User, UserStatus } from "../../api/types";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Field } from "../../components/ui/field";
import { Label } from "../../components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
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
import { hasPermission, useCurrentUser } from "../auth/session";
import type { CurrentUser } from "../auth/session";
import { EmptyState } from "../shell/EmptyState";
import { hasOpenOverlay, isTextEntryTarget } from "../shell/shortcuts";
import { CreateUserDialog } from "./CreateUserDialog";
import {
  adminQueryKey,
  useAssignRole,
  useRemoveRole,
  useRoles,
  useSetUserStatus,
  useUserDetail,
  useUsersList,
} from "./queries";
import type { RoleDefinition, UserListResponse } from "./types";

interface AdminActionFailure {
  message: string;
  reload: boolean;
}

interface UserListTableProps {
  data: UserListResponse | undefined;
  loading: boolean;
  fetching: boolean;
  page: number;
  selectedUserId: string | undefined;
  onPageChange: (page: number) => void;
  onRetry: () => void;
}

interface DetailPanelProps {
  user: User | undefined;
  detailLoading: boolean;
  detailError: Error | null;
  refreshFailed: boolean;
  roles: RoleDefinition[] | undefined;
  rolesLoading: boolean;
  rolesFailed: boolean;
  onRetryRoles: () => void;
  permissions: string[];
  scopedAccess: { accessTag: string; permissions: string[] }[];
  availableRoles: RoleDefinition[];
  roleToAssign: string;
  onRoleToAssignChange: (role: string) => void;
  canWriteUsers: boolean;
  canAssignRoles: boolean;
  isCurrentUser: boolean;
  assigningRole: boolean;
  removingRole: boolean;
  changingStatus: boolean;
  actionMessage: string | null;
  actionFailure: AdminActionFailure | null;
  headingRef: RefObject<HTMLHeadingElement | null>;
  onAssignRole: () => void;
  onRemoveRole: (role: string) => void;
  onChangeStatus: (action: "disable" | "enable") => void;
  onBack: () => void;
  onReload: () => void;
  onRetry: () => void;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_USER_PAGE = 100_000;
const SKELETON_ROWS = 5;

const STATUS_LABELS: Record<UserStatus, string> = {
  ACTIVE: "Active",
  INVITED: "Invited",
  DISABLED: "Disabled",
};

export function UsersPage() {
  const currentUser = useCurrentUser();
  const queryClient = useQueryClient();
  const canReadUsers = hasPermission(currentUser.data, "user:read");

  useEffect(() => {
    if (canReadUsers) {
      return;
    }
    void queryClient.cancelQueries({ queryKey: adminQueryKey });
    queryClient.removeQueries({ queryKey: adminQueryKey });
  }, [canReadUsers, queryClient]);

  if (currentUser.data === undefined || !canReadUsers) {
    return <UsersDenied />;
  }

  return <UsersAdmin currentUser={currentUser.data} />;
}

function UsersAdmin({ currentUser }: { currentUser: CurrentUser }) {
  const queryClient = useQueryClient();
  const [accessDenied, setAccessDenied] = useState(false);

  useEffect(() => {
    if (!accessDenied) {
      return;
    }
    // The workspace unmounts its query hooks first, so clearing cached
    // account data cannot trigger another round of 403 requests.
    void queryClient.cancelQueries({ queryKey: adminQueryKey });
    queryClient.removeQueries({ queryKey: adminQueryKey });
    void queryClient.invalidateQueries({ queryKey: ["me"] });
  }, [accessDenied, queryClient]);

  if (accessDenied) {
    return <UsersDenied />;
  }

  return (
    <UsersAdminWorkspace
      currentUser={currentUser}
      onAccessDenied={() => setAccessDenied(true)}
    />
  );
}

function UsersAdminWorkspace({
  currentUser,
  onAccessDenied,
}: {
  currentUser: CurrentUser;
  onAccessDenied: () => void;
}) {
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const page = parseUserPage(location.search);
  const selectedUserId = parseSelectedUserId(location.search);
  const canWriteUsers = hasPermission(currentUser, "user:write");
  const canAssignRoles = hasPermission(currentUser, "role:assign");
  const [createOpen, setCreateOpen] = useState(false);
  const [roleToAssign, setRoleToAssign] = useState("");
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [actionFailure, setActionFailure] = useState<AdminActionFailure | null>(
    null,
  );
  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const selectedUserIdRef = useRef(selectedUserId);
  const previousSelected = useRef(selectedUserId);
  const pendingDetailFocus = useRef(false);
  const createdSelection = useRef<string | undefined>(undefined);

  const listQuery = useUsersList(page);
  const rolesQuery = useRoles();
  const detailQuery = useUserDetail(selectedUserId);
  const assignRoleMutation = useAssignRole();
  const removeRoleMutation = useRemoveRole();
  const statusMutation = useSetUserStatus();

  const forbidden = [listQuery.error, rolesQuery.error, detailQuery.error].some(
    isForbiddenError,
  );

  useLayoutEffect(() => {
    if (forbidden) {
      onAccessDenied();
    }
  }, [forbidden, onAccessDenied]);

  useEffect(() => {
    if (
      createdSelection.current !== undefined &&
      createdSelection.current === selectedUserId
    ) {
      createdSelection.current = undefined;
      setActionFailure(null);
      setRoleToAssign("");
      return;
    }
    setActionMessage(null);
    setActionFailure(null);
    setRoleToAssign("");
  }, [selectedUserId]);

  useEffect(() => {
    const previous = previousSelected.current;
    previousSelected.current = selectedUserId;
    selectedUserIdRef.current = selectedUserId;
    if (selectedUserId !== undefined && selectedUserId !== previous) {
      pendingDetailFocus.current = true;
    }
    if (selectedUserId === undefined && previous !== undefined) {
      document
        .querySelector<HTMLElement>(`[data-user-id="${previous}"] a`)
        ?.focus();
    }
    if (
      pendingDetailFocus.current &&
      selectedUserId !== undefined &&
      detailQuery.data?.id === selectedUserId
    ) {
      pendingDetailFocus.current = false;
      detailHeadingRef.current?.focus();
    }
  }, [selectedUserId, detailQuery.data?.id]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        selectedUserId === undefined ||
        event.key !== "Escape" ||
        event.defaultPrevented ||
        hasOpenOverlay() ||
        isTextEntryTarget(event.target)
      ) {
        return;
      }
      navigate(adminUsersPath(page));
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [navigate, page, selectedUserId]);

  if (forbidden) {
    return null;
  }

  const selectedUser =
    selectedUserId === undefined ? undefined : detailQuery.data;
  const roles = rolesQuery.data?.data;
  const permissions =
    selectedUser === undefined || roles === undefined
      ? []
      : effectivePermissions(selectedUser.roles, roles);
  const scopedAccess =
    selectedUser === undefined || roles === undefined
      ? []
      : effectiveScopedAccess(selectedUser.roles, roles);
  const availableRoles =
    selectedUser === undefined || roles === undefined
      ? []
      : roles.filter(
          (role) =>
            !selectedUser.roles.some((assigned) => assigned === role.name),
        );
  const permissionNote = permissionSummary(canWriteUsers, canAssignRoles);
  const listData = listQuery.data;

  const refreshAll = () => {
    void listQuery.refetch();
    void rolesQuery.refetch();
    if (selectedUserId !== undefined) {
      void detailQuery.refetch();
    }
  };

  const reloadSelectedUser = () => {
    setActionFailure(null);
    void listQuery.refetch();
    void detailQuery.refetch();
  };

  const refreshMeAfterForbidden = (error: unknown) => {
    if (error instanceof ApiError && error.status === 403) {
      void queryClient.invalidateQueries({ queryKey: ["me"] });
    }
  };

  const assignSelectedRole = async () => {
    if (
      selectedUser === undefined ||
      roleToAssign === "" ||
      assignRoleMutation.isPending
    ) {
      return;
    }
    setActionFailure(null);
    setActionMessage(null);
    const role = roleToAssign;
    const targetUserId = selectedUser.id;
    try {
      const updated = await assignRoleMutation.mutateAsync({
        userId: targetUserId,
        role,
      });
      if (selectedUserIdRef.current !== targetUserId) {
        return;
      }
      setRoleToAssign("");
      setActionMessage(`Assigned ${role} to ${updated.displayName}.`);
    } catch (error) {
      refreshMeAfterForbidden(error);
      if (selectedUserIdRef.current === targetUserId) {
        setActionFailure(describeAdminActionFailure(error));
      }
    }
  };

  const removeSelectedRole = async (role: string) => {
    if (selectedUser === undefined || removeRoleMutation.isPending) {
      return;
    }
    setActionFailure(null);
    setActionMessage(null);
    const targetUserId = selectedUser.id;
    try {
      const updated = await removeRoleMutation.mutateAsync({
        userId: targetUserId,
        role,
      });
      if (selectedUserIdRef.current !== targetUserId) {
        return;
      }
      setActionMessage(`Removed ${role} from ${updated.displayName}.`);
    } catch (error) {
      refreshMeAfterForbidden(error);
      if (selectedUserIdRef.current === targetUserId) {
        setActionFailure(describeAdminActionFailure(error));
      }
    }
  };

  const changeSelectedStatus = async (action: "disable" | "enable") => {
    if (selectedUser === undefined || statusMutation.isPending) {
      return;
    }
    setActionFailure(null);
    setActionMessage(null);
    const targetUserId = selectedUser.id;
    try {
      const updated = await statusMutation.mutateAsync({
        userId: targetUserId,
        action,
        version: selectedUser.version,
      });
      if (selectedUserIdRef.current !== targetUserId) {
        return;
      }
      setActionMessage(
        action === "disable"
          ? `Disabled ${updated.displayName}.`
          : `Enabled ${updated.displayName}.`,
      );
    } catch (error) {
      refreshMeAfterForbidden(error);
      if (selectedUserIdRef.current === targetUserId) {
        setActionFailure(describeAdminActionFailure(error));
      }
    }
  };

  const closeDetail = () => {
    navigate(adminUsersPath(page));
  };

  const changePage = (nextPage: number) => {
    navigate(adminUsersPath(nextPage, selectedUserId));
  };

  return (
    <>
      <title>Users · Simple SIEM</title>
      <div className="@container flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <h1
            tabIndex={-1}
            className="text-xl leading-8 font-semibold tracking-tight outline-none"
          >
            Users
          </h1>
          <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
            <Button
              type="button"
              variant="outline"
              size="icon"
              aria-label="Refresh users"
              aria-busy={
                listQuery.isFetching || detailQuery.isFetching || undefined
              }
              onClick={refreshAll}
            >
              <RefreshCwIcon
                aria-hidden="true"
                className={
                  listQuery.isFetching
                    ? "animate-spin motion-reduce:animate-none"
                    : undefined
                }
              />
            </Button>
            {canWriteUsers ? (
              <Button type="button" onClick={() => setCreateOpen(true)}>
                <PlusIcon aria-hidden="true" />
                Create user
              </Button>
            ) : null}
          </div>
        </div>

        {permissionNote === null ? null : (
          <p className="text-sm text-muted-foreground">{permissionNote}</p>
        )}

        {listQuery.isError && listData !== undefined ? (
          <div
            role="alert"
            className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            <span>Could not refresh users. Showing the last loaded list.</span>
            <Button
              type="button"
              variant="outline"
              onClick={() => void listQuery.refetch()}
            >
              Retry
            </Button>
          </div>
        ) : null}

        <div
          className={cn(
            "grid gap-4",
            selectedUserId !== undefined &&
              "@[64rem]:grid-cols-[minmax(18rem,22rem)_minmax(0,1fr)] @[64rem]:items-start",
          )}
        >
          <section
            aria-label="User list"
            className={cn(
              "min-w-0",
              selectedUserId !== undefined && "@max-[64rem]:hidden",
            )}
          >
            <UserListTable
              data={listData}
              loading={listQuery.isPending}
              fetching={listQuery.isFetching}
              page={page}
              selectedUserId={selectedUserId}
              onPageChange={changePage}
              onRetry={() => void listQuery.refetch()}
            />
          </section>

          {selectedUserId !== undefined ? (
            <DetailPanel
              user={selectedUser}
              detailLoading={detailQuery.isPending}
              detailError={detailQuery.error}
              refreshFailed={
                detailQuery.isError && detailQuery.data !== undefined
              }
              roles={roles}
              rolesLoading={rolesQuery.isPending}
              rolesFailed={rolesQuery.isError}
              onRetryRoles={() => void rolesQuery.refetch()}
              permissions={permissions}
              scopedAccess={scopedAccess}
              availableRoles={availableRoles}
              roleToAssign={roleToAssign}
              onRoleToAssignChange={setRoleToAssign}
              canWriteUsers={canWriteUsers}
              canAssignRoles={canAssignRoles}
              isCurrentUser={selectedUser?.id === currentUser.id}
              assigningRole={assignRoleMutation.isPending}
              removingRole={removeRoleMutation.isPending}
              changingStatus={statusMutation.isPending}
              actionMessage={actionMessage}
              actionFailure={actionFailure}
              headingRef={detailHeadingRef}
              onAssignRole={() => void assignSelectedRole()}
              onRemoveRole={(role) => void removeSelectedRole(role)}
              onChangeStatus={(action) => void changeSelectedStatus(action)}
              onBack={closeDetail}
              onReload={reloadSelectedUser}
              onRetry={() => void detailQuery.refetch()}
            />
          ) : null}
        </div>

        {canWriteUsers ? (
          <CreateUserDialog
            open={createOpen}
            onOpenChange={setCreateOpen}
            roles={roles ?? []}
            rolesLoading={rolesQuery.isPending}
            rolesFailed={rolesQuery.isError}
            onRetryRoles={() => void rolesQuery.refetch()}
            canAssignRoles={canAssignRoles}
            onCreated={(created) => {
              createdSelection.current = created.id;
              setActionFailure(null);
              setRoleToAssign("");
              setActionMessage(`Created ${created.displayName}.`);
              navigate(adminUsersPath(page, created.id));
            }}
          />
        ) : null}
      </div>
    </>
  );
}

function DetailPanel({
  user,
  detailLoading,
  detailError,
  refreshFailed,
  roles,
  rolesLoading,
  rolesFailed,
  onRetryRoles,
  permissions,
  scopedAccess,
  availableRoles,
  roleToAssign,
  onRoleToAssignChange,
  canWriteUsers,
  canAssignRoles,
  isCurrentUser,
  assigningRole,
  removingRole,
  changingStatus,
  actionMessage,
  actionFailure,
  headingRef,
  onAssignRole,
  onRemoveRole,
  onChangeStatus,
  onBack,
  onReload,
  onRetry,
}: DetailPanelProps) {
  const isRoleMutationPending = assigningRole || removingRole;

  if (detailLoading) {
    return (
      <section
        aria-label="User details"
        className="flex min-w-0 flex-col gap-4 rounded-xl border border-border p-4"
      >
        <BackButton onBack={onBack} />
        <UserDetailSkeleton />
      </section>
    );
  }

  if (user === undefined) {
    const notFound =
      detailError instanceof ApiError && detailError.status === 404;
    return (
      <section
        aria-label="User details"
        className="flex min-w-0 flex-col gap-4 rounded-xl border border-border p-4"
      >
        {notFound ? (
          <EmptyState
            icon={UserXIcon}
            title="User not found."
            description="This account does not exist or is no longer available."
            action={
              <Button type="button" variant="outline" onClick={onBack}>
                Back to users
              </Button>
            }
          />
        ) : (
          <EmptyState
            tone="error"
            icon={TriangleAlertIcon}
            title="Could not load this user."
            onRetry={onRetry}
          />
        )}
      </section>
    );
  }

  const accessNote = effectiveAccessStatusNote(user.status);

  return (
    <section
      aria-label="User details"
      className="flex min-w-0 flex-col gap-4 rounded-xl border border-border p-4"
    >
      <BackButton onBack={onBack} />

      <header className="flex flex-wrap items-start gap-2">
        <div className="min-w-0">
          <h2
            ref={headingRef}
            tabIndex={-1}
            className="text-lg font-semibold outline-none"
          >
            {user.displayName}
          </h2>
          <p className="text-sm break-all text-muted-foreground">{user.email}</p>
        </div>
      </header>

      {refreshFailed ? (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
        >
          <span>Could not refresh this user. Showing the last loaded details.</span>
          <Button type="button" variant="outline" onClick={onReload}>
            Retry
          </Button>
        </div>
      ) : null}

      {actionFailure === null ? null : (
        <div
          role="alert"
          className="rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-sm text-foreground"
        >
          <p>{actionFailure.message}</p>
          {actionFailure.reload ? (
            <Button
              type="button"
              variant="outline"
              className="mt-2"
              onClick={onReload}
            >
              Reload user
            </Button>
          ) : null}
        </div>
      )}

      {actionMessage === null ? null : (
        <p role="status" className="text-sm text-muted-foreground">
          {actionMessage}
        </p>
      )}

      <Separator />

      <section
        aria-labelledby="assigned-roles-heading"
        className="flex flex-col gap-2"
      >
        <h3 id="assigned-roles-heading" className="text-sm font-medium">
          Assigned roles
        </h3>
        {user.roles.length === 0 ? (
          <p className="text-sm text-muted-foreground">No roles assigned.</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {user.roles.map((role) => (
              <li
                key={role}
                className="flex flex-wrap items-center justify-between gap-2"
              >
                <Badge variant="secondary" className="rounded-md">
                  {role}
                </Badge>
                {canAssignRoles ? (
                  <Button
                    type="button"
                    variant="outline"
                    aria-label={`Remove ${role} role`}
                    disabled={isRoleMutationPending}
                    onClick={() => onRemoveRole(role)}
                  >
                    Remove
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}

        {canAssignRoles ? (
          rolesLoading ? (
            <p aria-busy="true" className="text-sm text-muted-foreground">
              Loading roles…
            </p>
          ) : roles === undefined ? (
            <RolesError onRetry={onRetryRoles} />
          ) : availableRoles.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              All roles are assigned.
            </p>
          ) : (
            <div className="flex flex-wrap items-end gap-2 pt-1">
              <Field className="w-full max-w-56">
                <Label htmlFor="assign-role">Assign role</Label>
                <Select
                  value={roleToAssign}
                  onValueChange={onRoleToAssignChange}
                  disabled={isRoleMutationPending}
                >
                  <SelectTrigger id="assign-role" className="w-full">
                    <SelectValue placeholder="Choose a role" />
                  </SelectTrigger>
                  <SelectContent>
                    {availableRoles.map((role) => (
                      <SelectItem key={role.name} value={role.name}>
                        {role.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Button
                type="button"
                disabled={roleToAssign === "" || isRoleMutationPending}
                onClick={onAssignRole}
              >
                Assign role
              </Button>
            </div>
          )
        ) : (
          <p className="text-sm text-muted-foreground">
            Role changes require role:assign.
          </p>
        )}

        {roles !== undefined && rolesFailed ? (
          <div
            role="alert"
            className="flex flex-wrap items-center gap-2 text-sm text-foreground"
          >
            <span>Could not refresh role definitions.</span>
            <Button type="button" variant="outline" onClick={onRetryRoles}>
              Retry
            </Button>
          </div>
        ) : null}
      </section>

      <Separator />

      <section
        aria-labelledby="effective-access-heading"
        className="flex flex-col gap-2"
      >
        <div>
          <h3 id="effective-access-heading" className="text-sm font-medium">
            Effective access
          </h3>
          <p className="text-xs text-muted-foreground">
            Combined permissions from every assigned role.
          </p>
          {accessNote === null ? null : (
            <p className="mt-1 text-sm text-muted-foreground">{accessNote}</p>
          )}
        </div>
        {user.roles.length === 0 ? (
          <p className="text-sm">No permissions.</p>
        ) : rolesLoading ? (
          <p aria-busy="true" className="text-sm text-muted-foreground">
            Loading permissions…
          </p>
        ) : roles === undefined ? (
          <RolesError onRetry={onRetryRoles} />
        ) : permissions.length === 0 && scopedAccess.length === 0 ? (
          <p className="text-sm">No permissions.</p>
        ) : (
          <>
            {permissions.length === 0 ? (
              <p className="text-sm">No global permissions.</p>
            ) : (
              <ul
                aria-label="Effective permissions"
                className="grid gap-1 rounded-lg border border-border bg-muted/40 p-3 sm:grid-cols-2"
              >
                {permissions.map((permission) => (
                  <li key={permission} className="font-mono text-[13px]">
                    {permission}
                  </li>
                ))}
              </ul>
            )}
            <div className="flex flex-col gap-1">
              <p className="text-xs font-medium text-muted-foreground">
                Scoped access by tag
              </p>
              {scopedAccess.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No scoped access grants.
                </p>
              ) : (
                <ul
                  aria-label="Effective scoped access"
                  className="flex flex-col gap-1 rounded-lg border border-border bg-muted/40 p-3"
                >
                  {scopedAccess.map((entry) => (
                    <li key={entry.accessTag} className="text-sm break-words">
                      <span className="font-mono text-[13px] font-medium">
                        {entry.accessTag}
                      </span>
                      <span className="text-muted-foreground">
                        {" "}
                        · {entry.permissions.join(", ")}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </>
        )}
      </section>

      <Separator />

      <section
        aria-labelledby="account-status-heading"
        className="flex flex-col gap-2"
      >
        <h3 id="account-status-heading" className="text-sm font-medium">
          Account status
        </h3>
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge status={user.status} />
          {canWriteUsers ? (
            user.status === "DISABLED" ? (
              <Button
                type="button"
                variant="outline"
                disabled={changingStatus}
                onClick={() => onChangeStatus("enable")}
              >
                Enable account
              </Button>
            ) : (
              <>
                <Button
                  type="button"
                  variant="outline"
                  disabled={changingStatus || isCurrentUser}
                  aria-describedby={
                    isCurrentUser ? "self-disable-hint" : undefined
                  }
                  onClick={() => onChangeStatus("disable")}
                >
                  Disable account
                </Button>
                {isCurrentUser ? (
                  <p
                    id="self-disable-hint"
                    className="text-xs text-muted-foreground"
                  >
                    You cannot disable your own account.
                  </p>
                ) : null}
              </>
            )
          ) : (
            <p className="text-sm text-muted-foreground">
              Account changes require user:write.
            </p>
          )}
        </div>
      </section>
    </section>
  );
}

function UserListTable({
  data,
  loading,
  fetching,
  page,
  selectedUserId,
  onPageChange,
  onRetry,
}: UserListTableProps) {
  const pagination = data?.pagination;
  const pageOutOfRange =
    data !== undefined &&
    data.data.length === 0 &&
    data.pagination.totalPages > 0 &&
    page > data.pagination.totalPages;
  const currentPage =
    pagination === undefined
      ? 1
      : Math.min(page, Math.max(pagination.totalPages, 1));
  const previousPage =
    pagination !== undefined && pageOutOfRange
      ? pagination.totalPages
      : currentPage - 1;

  return (
    <>
      <div className="@container/table overflow-hidden rounded-xl border border-border">
        <Table
          aria-busy={loading}
          className="[&_td]:h-9 [&_td]:px-3 [&_th]:h-9 [&_th]:px-3"
        >
          <TableCaption className="sr-only">Users</TableCaption>
          <TableHeader className="bg-muted/50 text-xs font-medium text-muted-foreground">
            <TableRow className="h-9">
              <TableHead className="w-full max-w-0 min-w-32 text-muted-foreground">
                Name
              </TableHead>
              <TableHead className="w-px text-muted-foreground @max-[40rem]/table:hidden">
                Email
              </TableHead>
              <TableHead className="w-px text-muted-foreground">
                Status
              </TableHead>
              <TableHead className="w-px text-muted-foreground">
                Roles
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading ? (
              <UserListSkeleton />
            ) : data === undefined ? (
              <TableRow>
                <TableCell colSpan={4}>
                  <EmptyState
                    tone="error"
                    icon={TriangleAlertIcon}
                    title="Could not load users."
                    onRetry={onRetry}
                  />
                </TableCell>
              </TableRow>
            ) : data.data.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4}>
                  {pageOutOfRange ? (
                    <EmptyState
                      icon={TriangleAlertIcon}
                      title="No users on this page."
                      description={`Available pages: 1 to ${data.pagination.totalPages}.`}
                      action={
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => onPageChange(1)}
                        >
                          Go to first page
                        </Button>
                      }
                    />
                  ) : (
                    <EmptyState
                      icon={UsersIcon}
                      title="No users found."
                      description="No accounts are available in this view."
                    />
                  )}
                </TableCell>
              </TableRow>
            ) : (
              data.data.map((item) => (
                <TableRow
                  key={item.id}
                  data-user-id={item.id}
                  data-state={
                    item.id === selectedUserId ? "selected" : undefined
                  }
                  className={cn(
                    "h-9",
                    item.id === selectedUserId && "bg-muted",
                  )}
                >
                  <TableCell className="w-full max-w-0 min-w-32 truncate font-medium">
                    <Link
                      to={adminUsersPath(page, item.id)}
                      aria-current={
                        item.id === selectedUserId ? "page" : undefined
                      }
                      className="rounded-md font-medium text-foreground underline-offset-4 outline-none hover:underline focus-visible:ring-3 focus-visible:ring-ring"
                    >
                      {item.displayName}
                    </Link>
                  </TableCell>
                  <TableCell className="w-px max-w-56 truncate text-muted-foreground @max-[40rem]/table:hidden">
                    {item.email}
                  </TableCell>
                  <TableCell className="w-px">
                    <StatusBadge status={item.status} />
                  </TableCell>
                  <TableCell className="w-px">
                    <RoleBadges roles={item.roles} />
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>
      {pagination !== undefined && pagination.totalItems > 0 ? (
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-muted-foreground">
          <span className="tabular-nums">
            {pagination.totalItems}{" "}
            {pagination.totalItems === 1 ? "user" : "users"}
          </span>
          {pagination.totalPages > 0 && !pageOutOfRange ? (
            <span className="tabular-nums" aria-live="polite">
              Page {currentPage} of {pagination.totalPages}
            </span>
          ) : null}
          <div className="flex items-center gap-2 sm:ml-auto">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={previousPage <= 0 || fetching}
              onClick={() => onPageChange(previousPage)}
            >
              <ChevronLeftIcon aria-hidden="true" />
              Previous page
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={
                pagination.totalPages === 0 ||
                currentPage >= pagination.totalPages ||
                fetching
              }
              onClick={() => onPageChange(currentPage + 1)}
            >
              Next page
              <ChevronRightIcon aria-hidden="true" />
            </Button>
          </div>
        </div>
      ) : null}
    </>
  );
}

function BackButton({ onBack }: { onBack: () => void }) {
  return (
    <Button
      type="button"
      variant="ghost"
      className="-ml-2 self-start @[64rem]:hidden"
      onClick={onBack}
    >
      <ArrowLeftIcon aria-hidden="true" />
      Back to users
    </Button>
  );
}

function StatusBadge({ status }: { status: UserStatus }) {
  return (
    <Badge
      variant={status === "ACTIVE" ? "secondary" : "outline"}
      className="rounded-md"
    >
      {STATUS_LABELS[status]}
    </Badge>
  );
}

function RoleBadges({ roles }: { roles: readonly string[] }) {
  if (roles.length === 0) {
    return <span className="text-xs text-muted-foreground">None</span>;
  }
  return (
    <span className="flex flex-wrap gap-1">
      {roles.map((role) => (
        <Badge key={role} variant="outline" className="rounded-md">
          {role}
        </Badge>
      ))}
    </span>
  );
}

function RolesError({ onRetry }: { onRetry: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-2 text-sm text-foreground"
    >
      <span>Could not load role permissions.</span>
      <Button type="button" variant="outline" onClick={onRetry}>
        Retry
      </Button>
    </div>
  );
}

function UserListSkeleton() {
  return (
    <>
      {Array.from({ length: SKELETON_ROWS }, (_, index) => (
        <TableRow key={index} className="h-9">
          <TableCell>
            <div className="skeleton h-4 w-32" />
          </TableCell>
          <TableCell className="@max-[40rem]/table:hidden">
            <div className="skeleton h-4 w-40" />
          </TableCell>
          <TableCell>
            <div className="skeleton h-5 w-14" />
          </TableCell>
          <TableCell>
            <div className="skeleton h-5 w-16" />
          </TableCell>
        </TableRow>
      ))}
    </>
  );
}

function UserDetailSkeleton() {
  return (
    <div aria-busy="true" className="flex flex-col gap-4">
      <div className="skeleton h-6 w-40" />
      <div className="skeleton h-4 w-56" />
      <div className="skeleton h-4 w-full" />
      <div className="skeleton h-4 w-2/3" />
      <span className="sr-only">Loading user…</span>
    </div>
  );
}

function UsersDenied() {
  return (
    <>
      <title>Users · Simple SIEM</title>
      <div className="@container flex flex-col gap-4">
        <h1
          tabIndex={-1}
          className="text-xl leading-8 font-semibold tracking-tight outline-none"
        >
          Users
        </h1>
        <section className="rounded-xl border border-border">
          <EmptyState
            icon={ShieldAlertIcon}
            title="You do not have permission to view users."
            description="This page requires the user:read permission."
            action={
              <Link
                to="/cases"
                className="rounded-md text-sm text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-3 focus-visible:ring-ring"
              >
                Go to Cases
              </Link>
            }
          />
        </section>
      </div>
    </>
  );
}

function parseSelectedUserId(search: string): string | undefined {
  const rawUser = new URLSearchParams(search).get("user");
  return rawUser !== null && UUID_PATTERN.test(rawUser)
    ? rawUser.toLowerCase()
    : undefined;
}

function parseUserPage(search: string): number {
  const rawPage = new URLSearchParams(search).get("page");
  if (rawPage === null || !/^[1-9]\d*$/.test(rawPage)) {
    return 1;
  }
  const parsed = Number(rawPage);
  return Number.isSafeInteger(parsed) && parsed <= MAX_USER_PAGE ? parsed : 1;
}

function adminUsersPath(page = 1, selectedUserId?: string): string {
  const parameters = new URLSearchParams();
  if (page > 1) {
    parameters.set("page", String(page));
  }
  if (selectedUserId !== undefined) {
    parameters.set("user", selectedUserId);
  }
  const query = parameters.toString();
  return query === "" ? "/admin/users" : `/admin/users?${query}`;
}

function effectiveAccessStatusNote(status: UserStatus): string | null {
  if (status === "INVITED") {
    return "This account is invited. Assigned role permissions apply after the account is activated.";
  }
  if (status === "DISABLED") {
    return "This account is disabled. Assigned role permissions do not apply until the account is enabled.";
  }
  return null;
}

function effectivePermissions(
  roles: readonly string[],
  definitions: readonly RoleDefinition[],
): string[] {
  const permissions = new Set<string>();
  for (const definition of definitions) {
    if (!roles.includes(definition.name)) {
      continue;
    }
    for (const permission of definition.permissions) {
      permissions.add(permission);
    }
  }
  return [...permissions].sort();
}

function effectiveScopedAccess(
  roles: readonly string[],
  definitions: readonly RoleDefinition[],
): { accessTag: string; permissions: string[] }[] {
  const byTag = new Map<string, Set<string>>();
  for (const definition of definitions) {
    if (!roles.includes(definition.name)) {
      continue;
    }
    for (const grant of definition.grants ?? []) {
      const permissions = byTag.get(grant.accessTag) ?? new Set<string>();
      for (const permission of grant.permissions) {
        permissions.add(permission);
      }
      byTag.set(grant.accessTag, permissions);
    }
  }
  return [...byTag.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([accessTag, permissions]) => ({
      accessTag,
      permissions: [...permissions].sort(),
    }));
}

function permissionSummary(
  canWriteUsers: boolean,
  canAssignRoles: boolean,
): string | null {
  if (canWriteUsers && canAssignRoles) {
    return null;
  }
  if (!canWriteUsers && !canAssignRoles) {
    return "Read-only access: you can view users and their effective permissions.";
  }
  if (!canWriteUsers) {
    return "You can assign and remove roles, but creating, disabling, or enabling accounts requires user:write.";
  }
  return "You can create, disable, and enable accounts, but changing roles requires role:assign.";
}

function isForbiddenError(error: Error | null): boolean {
  return error instanceof ApiError && error.status === 403;
}

function describeAdminActionFailure(error: unknown): AdminActionFailure {
  if (error instanceof ApiError) {
    if (error.code === "VERSION_CONFLICT") {
      return {
        message:
          "This user changed in another session. Reload the user before trying again.",
        reload: true,
      };
    }
    if (error.code === "STATE_CONFLICT") {
      if (error.message.includes("last active admin")) {
        return {
          message:
            "The last active admin cannot be removed or disabled. Assign ADMIN to another active user first.",
          reload: false,
        };
      }
      if (error.message.includes("cannot disable your own account")) {
        return {
          message: "You cannot disable your own account.",
          reload: false,
        };
      }
      if (error.message.includes("user is disabled")) {
        return { message: "This user is already disabled.", reload: true };
      }
      if (error.message.includes("user is not disabled")) {
        return { message: "This user is already active.", reload: true };
      }
      return {
        message: "The account state changed. Reload the user and try again.",
        reload: true,
      };
    }
    if (error.status === 403) {
      return {
        message: "You do not have permission to make this change.",
        reload: false,
      };
    }
    if (error.status === 404) {
      return { message: "This user is no longer available.", reload: true };
    }
    if (error.code === "NETWORK_ERROR") {
      return { message: "Cannot reach Simple SIEM. Try again.", reload: false };
    }
  }
  return { message: "The change could not be saved. Try again.", reload: false };
}
