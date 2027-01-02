import { ArrowLeftIcon, PlusIcon, TriangleAlertIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { cn } from "@/lib/utils";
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
  DialogTrigger,
} from "../../components/ui/dialog";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldLabel,
} from "../../components/ui/field";
import { Input } from "../../components/ui/input";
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
import { useRoles } from "../admin/queries";
import { EmptyState } from "../shell/EmptyState";
import { hasOpenOverlay, isTextEntryTarget } from "../shell/shortcuts";
import { usePolicyWorkspace } from "./PolicyLayout";
import type { PolicyDocument, PolicyRole, ScopedAction } from "./types";

const BUILTIN_NAMES = [
  "ADMIN",
  "GLOBAL_AUDITOR",
  "SECURITY_ENGINEER",
  "ANALYST",
  "READ_ONLY",
  "SERVICE",
];

const ROLE_NAME_PATTERN = /^[A-Z][A-Z_]{0,63}$/;
const TAG_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;

const GRANT_ACTIONS: { permission: ScopedAction; label: string }[] = [
  { permission: "case:read", label: "Read cases" },
  { permission: "alert:read", label: "Read alerts" },
  { permission: "case:write", label: "Work cases" },
  { permission: "case:close", label: "Close cases" },
  { permission: "case:merge", label: "Merge cases" },
];

function isBuiltIn(name: string, builtInNames: Set<string>): boolean {
  return builtInNames.has(name) || BUILTIN_NAMES.includes(name);
}

function hasGrant(
  role: PolicyRole | undefined,
  accessTag: string,
  permission: ScopedAction,
): boolean {
  if (role === undefined) {
    return false;
  }
  return role.grants.some(
    (grant) =>
      grant.accessTag === accessTag && grant.permissions.includes(permission),
  );
}

function sortPolicy(policy: PolicyDocument): PolicyDocument {
  return {
    version: 1,
    roles: [...policy.roles]
      .sort((left, right) => left.name.localeCompare(right.name))
      .map((role) => ({
        name: role.name,
        grants: [...role.grants]
          .map((grant) => ({
            accessTag: grant.accessTag,
            permissions: [...grant.permissions].sort() as ScopedAction[],
          }))
          .sort((left, right) => left.accessTag.localeCompare(right.accessTag)),
      })),
  };
}

function selectedRoleFromSearch(
  search: string,
  available: Set<string>,
): string | undefined {
  const requested = new URLSearchParams(search).get("role");
  return requested !== null && available.has(requested) ? requested : undefined;
}

function rolesPath(role?: string): string {
  return role === undefined
    ? "/admin/roles"
    : `/admin/roles?role=${encodeURIComponent(role)}`;
}

export function RolesPage() {
  const {
    snapshot,
    draft,
    updateDraft,
    resetDraft,
    draftDirty,
    previewCurrentDraft,
    previewing,
    previewError,
  } = usePolicyWorkspace();
  const rolesQuery = useRoles();
  const location = useLocation();
  const navigate = useNavigate();
  const [extraTags, setExtraTags] = useState<string[]>([]);
  const [tagInput, setTagInput] = useState("");
  const [tagError, setTagError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const editorHeading = useRef<HTMLHeadingElement>(null);
  const previousRole = useRef<string | undefined>(undefined);
  const skipDialogRestore = useRef(false);

  const roleDefinitions = rolesQuery.data?.data ?? [];
  const builtInNames = new Set(
    roleDefinitions
      .filter((role) => role.builtIn ?? BUILTIN_NAMES.includes(role.name))
      .map((role) => role.name),
  );
  const customRoles = draft.roles
    .filter((role) => !isBuiltIn(role.name, builtInNames))
    .map((role) => role.name)
    .sort();
  const builtInRoles = roleDefinitions
    .filter((role) => role.builtIn ?? BUILTIN_NAMES.includes(role.name))
    .map((role) => role.name)
    .sort();
  const availableRoles = new Set([...customRoles, ...builtInRoles]);
  const allKnownNames = new Set([
    ...availableRoles,
    ...roleDefinitions.map((role) => role.name),
    ...BUILTIN_NAMES,
  ]);
  const selectedRoleName = selectedRoleFromSearch(location.search, availableRoles);
  const selectedRole = draft.roles.find((role) => role.name === selectedRoleName);
  const selectedBuiltIn =
    selectedRoleName !== undefined &&
    isBuiltIn(selectedRoleName, builtInNames);
  const builtInDefinition = roleDefinitions.find(
    (role) => role.name === selectedRoleName,
  );
  const visibleTags = [
    ...new Set([
      ...draft.roles.flatMap((role) =>
        role.grants.map((grant) => grant.accessTag),
      ),
      ...extraTags,
    ]),
  ].sort();

  useEffect(() => {
    if (rolesQuery.isPending) {
      return;
    }
    const previous = previousRole.current;
    previousRole.current = selectedRoleName;
    if (selectedRoleName !== undefined) {
      editorHeading.current?.focus();
    } else if (previous !== undefined) {
      document
        .querySelector<HTMLElement>(`[data-policy-role="${previous}"]`)
        ?.focus();
    }
  }, [rolesQuery.isPending, selectedRoleName]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        selectedRoleName === undefined ||
        event.key !== "Escape" ||
        event.defaultPrevented ||
        hasOpenOverlay() ||
        isTextEntryTarget(event.target)
      ) {
        return;
      }
      navigate("/admin/roles");
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [navigate, selectedRoleName]);

  const toggleGrant = (
    accessTag: string,
    permission: ScopedAction,
    checked: boolean,
  ) => {
    if (selectedRoleName === undefined) {
      return;
    }
    setActionMessage(null);
    updateDraft((current) => {
      const existing = current.roles.find((role) => role.name === selectedRoleName);
      const grants = (existing?.grants ?? []).map((grant) => ({
        accessTag: grant.accessTag,
        permissions: [...grant.permissions],
      }));
      let tagGrants = grants.find((grant) => grant.accessTag === accessTag);
      if (checked) {
        if (tagGrants === undefined) {
          tagGrants = { accessTag, permissions: [] };
          grants.push(tagGrants);
        }
        if (!tagGrants.permissions.includes(permission)) {
          tagGrants.permissions.push(permission);
        }
      } else if (tagGrants !== undefined) {
        tagGrants.permissions = tagGrants.permissions.filter(
          (value) => value !== permission,
        );
      }
      const cleaned = grants.filter((grant) => grant.permissions.length > 0);
      const roles = current.roles.filter((role) => role.name !== selectedRoleName);
      if (!selectedBuiltIn || cleaned.length > 0) {
        roles.push({ name: selectedRoleName, grants: cleaned });
      }
      return sortPolicy({ version: 1, roles });
    });
  };

  const addTag = (event: FormEvent) => {
    event.preventDefault();
    const tag = tagInput.trim();
    if (!TAG_PATTERN.test(tag)) {
      setTagError("Use a lower-case tag: letters, digits, _ or -, up to 64 characters.");
      return;
    }
    if (visibleTags.includes(tag)) {
      setTagError("This access tag is already in the table.");
      return;
    }
    setTagError(null);
    setExtraTags((current) => [...current, tag]);
    setTagInput("");
  };

  const createRole = (name: string) => {
    updateDraft((current) => ({
      version: 1,
      roles: [...current.roles, { name, grants: [] }].sort((left, right) =>
        left.name.localeCompare(right.name),
      ),
    }));
    setActionMessage(`Added ${name} to the draft.`);
    navigate(rolesPath(name));
  };

  const removeRole = () => {
    if (selectedRoleName === undefined || selectedBuiltIn) {
      return;
    }
    const removed = selectedRoleName;
    updateDraft((current) => ({
      version: 1,
      roles: current.roles.filter((role) => role.name !== removed),
    }));
    setActionMessage(`Removed ${removed} from the draft.`);
    navigate("/admin/roles");
  };

  const previewChange = async () => {
    setActionMessage(null);
    const ok = await previewCurrentDraft();
    if (ok) {
      navigate("/admin/policy");
    }
  };

  if (rolesQuery.isPending) {
    return (
      <div aria-busy="true" className="flex flex-col gap-3">
        <div className="skeleton h-8 w-48" />
        <div className="skeleton h-4 w-full" />
        <span className="sr-only">Loading roles…</span>
      </div>
    );
  }

  if (rolesQuery.isError) {
    return (
      <section className="rounded-xl border border-border">
        <EmptyState
          tone="error"
          icon={TriangleAlertIcon}
          title="Could not load roles."
          onRetry={() => void rolesQuery.refetch()}
        />
      </section>
    );
  }

  const notFound =
    new URLSearchParams(location.search).has("role") &&
    selectedRoleName === undefined;

  return (
    <div className="grid gap-4 @[64rem]:grid-cols-[minmax(14rem,20rem)_minmax(0,1fr)] @[64rem]:items-start">
      {actionMessage === null ? null : (
        <p role="status" className="col-span-full text-sm text-muted-foreground">
          {actionMessage}
        </p>
      )}
      <section
        aria-label="Roles"
        className={cn(
          "flex min-w-0 flex-col gap-3 rounded-xl border border-border p-3",
          (selectedRoleName !== undefined || notFound) &&
            "@max-[64rem]:hidden",
        )}
      >
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-medium">Custom roles</h2>
          <Dialog open={createOpen} onOpenChange={setCreateOpen}>
            <DialogTrigger asChild>
              <Button type="button" size="sm" variant="outline">
                <PlusIcon aria-hidden="true" />
                Create role
              </Button>
            </DialogTrigger>
            <DialogContent
              className="sm:max-w-md"
              onCloseAutoFocus={(event) => {
                if (skipDialogRestore.current) {
                  skipDialogRestore.current = false;
                  event.preventDefault();
                }
              }}
            >
              <CreateRoleDialog
                existingNames={allKnownNames}
                onCancel={() => setCreateOpen(false)}
                onCreated={(name) => {
                  skipDialogRestore.current = true;
                  setCreateOpen(false);
                  createRole(name);
                }}
              />
            </DialogContent>
          </Dialog>
        </div>
        <Separator />
        {customRoles.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No custom roles yet. Create one to draft its scoped grants.
          </p>
        ) : (
          <ul className="flex flex-col gap-1">
            {customRoles.map((name) => (
              <RoleLink
                key={name}
                name={name}
                selected={name === selectedRoleName}
                onSelect={() => setActionMessage(null)}
              />
            ))}
          </ul>
        )}
        <Separator />
        <h2 className="text-sm font-medium">Built-in roles</h2>
        <ul className="flex flex-col gap-1">
          {builtInRoles.map((name) => (
            <RoleLink
              key={name}
              name={name}
              selected={name === selectedRoleName}
              onSelect={() => setActionMessage(null)}
            />
          ))}
        </ul>
      </section>

      {selectedRoleName !== undefined ? (
        <section
          aria-label="Role grants editor"
          className="flex min-w-0 flex-col gap-4 rounded-xl border border-border p-4"
        >
          <Button
            type="button"
            variant="ghost"
            className="-ml-2 self-start @[64rem]:hidden"
            onClick={() => navigate("/admin/roles")}
          >
            <ArrowLeftIcon aria-hidden="true" />
            Back to roles
          </Button>
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2
                ref={editorHeading}
                tabIndex={-1}
                className="text-lg font-semibold outline-none"
              >
                {selectedRoleName}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">
                Every required tag on a case must be covered for each action.
                Reading is also required for mutation.
              </p>
            </div>
            <Badge variant="outline" className="rounded-md">
              {selectedBuiltIn ? "Built-in" : "Custom"}
            </Badge>
          </div>

          {selectedBuiltIn ? (
            <p
              id="builtin-ceiling-note"
              className="rounded-lg border border-border bg-muted/40 px-3 py-2 text-sm text-muted-foreground"
            >
              Built-in role global permissions are fixed ceilings. Actions this
              role does not hold globally cannot be granted here.
            </p>
          ) : (
            <p className="text-sm text-muted-foreground">
              A custom role derives its global permissions from its scoped
              grants. Changes apply to sessions only after the policy is saved.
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

          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={addTag}
            noValidate
          >
            <Field className="w-full max-w-56">
              <FieldLabel htmlFor="policy-access-tag">Add access tag</FieldLabel>
              <Input
                id="policy-access-tag"
                value={tagInput}
                autoComplete="off"
                spellCheck={false}
                aria-invalid={tagError !== null || undefined}
                aria-describedby={
                  tagError === null ? "policy-access-tag-hint" : "policy-access-tag-error"
                }
                onChange={(event) => {
                  setTagInput(event.target.value);
                  setTagError(null);
                }}
              />
              <FieldDescription id="policy-access-tag-hint">
                Lower-case letters, digits, _ or -.
              </FieldDescription>
              {tagError === null ? null : (
                <FieldError id="policy-access-tag-error">{tagError}</FieldError>
              )}
            </Field>
            <Button type="submit" variant="outline">
              Add tag
            </Button>
          </form>

          {visibleTags.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              Add an access tag to grant scoped access for this role.
            </p>
          ) : (
            <div
              role="region"
              aria-label={`${selectedRoleName} scoped grants`}
              tabIndex={0}
              className="@container/table overflow-x-auto rounded-xl border border-border outline-none focus-visible:ring-3 focus-visible:ring-ring [&>[data-slot=table-container]]:overflow-visible"
            >
              <Table
                aria-label={`${selectedRoleName} scoped grants`}
                className="[&_td]:h-9 [&_td]:px-3 [&_th]:h-9 [&_th]:px-3"
              >
                <TableCaption className="sr-only">
                  Scoped grants for {selectedRoleName}
                </TableCaption>
                <TableHeader className="bg-muted/50 text-xs font-medium text-muted-foreground">
                  <TableRow className="h-9">
                    <TableHead className="text-muted-foreground">
                      Permission
                    </TableHead>
                    {visibleTags.map((tag) => (
                      <TableHead
                        key={tag}
                        className="text-center text-muted-foreground"
                      >
                        {tag}
                      </TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {GRANT_ACTIONS.map((action) => {
                    const ceilingDenied =
                      selectedBuiltIn &&
                      !(builtInDefinition?.permissions ?? []).includes(
                        action.permission,
                      );
                    return (
                      <TableRow key={action.permission} className="h-9">
                        <TableCell className="font-medium">
                          <span className="block">{action.label}</span>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            {action.permission}
                          </span>
                        </TableCell>
                        {visibleTags.map((tag) => (
                          <TableCell key={tag} className="text-center">
                            <Checkbox
                              aria-label={`Grant ${action.label} on ${tag}`}
                              aria-describedby={
                                ceilingDenied ? "builtin-ceiling-note" : undefined
                              }
                              checked={hasGrant(
                                selectedRole,
                                tag,
                                action.permission,
                              )}
                              disabled={
                                ceilingDenied || previewing
                              }
                              onCheckedChange={(checked) =>
                                toggleGrant(tag, action.permission, checked === true)
                              }
                            />
                          </TableCell>
                        ))}
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}

          <p className="text-sm text-muted-foreground">
            A case tagged with several access tags is available only when the
            user has a grant for every tag. Combining roles can cover different
            tags.
          </p>

          <Separator />
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              disabled={previewing}
              onClick={() => void previewChange()}
            >
              {previewing ? "Previewing…" : "Preview change"}
            </Button>
            {draftDirty ? (
              <Button
                type="button"
                variant="outline"
                disabled={previewing}
                onClick={() => {
                  resetDraft();
                  setExtraTags([]);
                  setActionMessage(null);
                }}
              >
                Discard changes
              </Button>
            ) : null}
            {selectedBuiltIn ? null : (
              <Button
                type="button"
                variant="outline"
                className="sm:ml-auto"
                disabled={previewing}
                onClick={removeRole}
              >
                Remove role
              </Button>
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            Saved policy revision {snapshot.revision}. Changes stay in this draft
            until previewed and applied.
          </p>
        </section>
      ) : (
        <section
          aria-label="Role grants editor"
          className={cn(
            "rounded-xl border border-border",
            !notFound && "@max-[64rem]:hidden",
          )}
        >
          <EmptyState
            icon={PlusIcon}
            title={notFound ? "Role not found." : "Select a role."}
            description={
              notFound
                ? "This role is not part of the current policy draft."
                : "Choose a custom or built-in role to edit its scoped grants."
            }
            action={
              notFound ? (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => navigate("/admin/roles")}
                >
                  Back to roles
                </Button>
              ) : undefined
            }
          />
        </section>
      )}
    </div>
  );
}

function RoleLink({
  name,
  selected,
  onSelect,
}: {
  name: string;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <li>
      <Link
        to={rolesPath(name)}
        data-policy-role={name}
        onClick={onSelect}
        aria-current={selected ? "page" : undefined}
        className={cn(
          "block rounded-lg px-2.5 py-1.5 text-sm font-medium outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring",
          selected
            ? "bg-muted text-foreground"
            : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
        )}
      >
        {name}
      </Link>
    </li>
  );
}

function CreateRoleDialog({
  existingNames,
  onCancel,
  onCreated,
}: {
  existingNames: Set<string>;
  onCancel: () => void;
  onCreated: (name: string) => void;
}) {
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const normalized = name.trim();
    if (!ROLE_NAME_PATTERN.test(normalized)) {
      setError(
        "Use upper-case letters and underscores only, starting with a letter (up to 64 characters).",
      );
      return;
    }
    if (existingNames.has(normalized)) {
      setError("A role with this name already exists.");
      return;
    }
    onCreated(normalized);
  };

  return (
    <form onSubmit={submit} noValidate>
      <DialogHeader>
        <DialogTitle>Create role</DialogTitle>
        <DialogDescription>
          New custom roles start with no grants. Preview the policy change to
          apply them.
        </DialogDescription>
      </DialogHeader>
      <div className="py-4">
        <Field data-invalid={error !== null}>
          <FieldLabel htmlFor="new-role-name">Role name</FieldLabel>
          <Input
            id="new-role-name"
            value={name}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={error !== null || undefined}
            aria-describedby={
              error === null ? "new-role-hint" : "new-role-error"
            }
            onChange={(event) => {
              setName(event.target.value);
              setError(null);
            }}
          />
          <FieldDescription id="new-role-hint">
            Uppercase letters and underscores, such as IDENTITY_ANALYST.
          </FieldDescription>
          {error === null ? null : (
            <FieldError id="new-role-error">{error}</FieldError>
          )}
        </Field>
      </div>
      <DialogFooter>
        <DialogClose asChild>
          <Button type="button" variant="outline" onClick={onCancel}>
            Cancel
          </Button>
        </DialogClose>
        <Button type="submit">Create role</Button>
      </DialogFooter>
    </form>
  );
}
