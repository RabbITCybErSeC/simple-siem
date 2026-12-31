import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { ApiError } from "../../api/client";
import type { User } from "../../api/types";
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
  FieldError,
  FieldGroup,
  FieldLegend,
  FieldSet,
} from "../../components/ui/field";
import { Input } from "../../components/ui/input";
import { Label } from "../../components/ui/label";
import { useCreateUser } from "./queries";
import type { RoleDefinition } from "./types";

export interface CreateUserDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  roles: RoleDefinition[];
  rolesLoading: boolean;
  rolesFailed: boolean;
  onRetryRoles: () => void;
  canAssignRoles: boolean;
  onCreated: (user: User) => void;
}

interface CreateUserValues {
  email: string;
  displayName: string;
}

interface CreateUserFailure {
  message: string;
  field?: keyof CreateUserValues;
}

const createUserSchema = z.object({
  email: z.email("Enter a valid email address."),
  displayName: z
    .string()
    .trim()
    .min(1, "Enter a display name.")
    .max(200, "Display name must be 200 characters or fewer."),
});

const DIALOG_LAYOUT = {
  content: "flex max-h-[calc(100svh-2rem)] flex-col gap-0 p-0 sm:max-w-md",
  body: "min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-4",
  footer: "mx-0 mb-0 flex-row justify-end gap-2 border-t px-6 py-4",
} as const;

export function CreateUserDialog({
  open,
  onOpenChange,
  roles,
  rolesLoading,
  rolesFailed,
  onRetryRoles,
  canAssignRoles,
  onCreated,
}: CreateUserDialogProps) {
  const queryClient = useQueryClient();
  const createUser = useCreateUser();
  const form = useForm<CreateUserValues>({
    resolver: zodResolver(createUserSchema),
    defaultValues: { email: "", displayName: "" },
    shouldFocusError: true,
  });
  const [selectedRoles, setSelectedRoles] = useState<string[]>([]);
  const [failure, setFailure] = useState<string | null>(null);
  const [opener, setOpener] = useState<HTMLElement | null>(null);
  const createdUser = useRef<User | null>(null);
  const { errors } = form.formState;

  const resetDraft = () => {
    form.reset();
    form.clearErrors();
    setSelectedRoles([]);
    setFailure(null);
  };

  const toggleRole = (roleName: string, checked: boolean) => {
    setSelectedRoles((current) =>
      checked
        ? current.includes(roleName)
          ? current
          : [...current, roleName]
        : current.filter((name) => name !== roleName),
    );
  };

  const submitCreate = async (values: CreateUserValues) => {
    setFailure(null);
    try {
      const created = await createUser.mutateAsync({
        email: values.email,
        displayName: values.displayName,
        ...(canAssignRoles && selectedRoles.length > 0
          ? { roles: selectedRoles }
          : {}),
      });
      createdUser.current = created;
      resetDraft();
      onOpenChange(false);
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) {
        void queryClient.invalidateQueries({ queryKey: ["me"] });
      }
      const problem = describeCreateUserFailure(error);
      if (problem.field === undefined) {
        setFailure(problem.message);
      } else {
        form.setError(problem.field, { message: problem.message });
      }
    }
  };

  const submitHandler = (event: FormEvent<HTMLFormElement>) => {
    void form.handleSubmit(submitCreate)(event);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (createUser.isPending) {
          return;
        }
        if (!next) {
          resetDraft();
        }
        onOpenChange(next);
      }}
    >
      <DialogContent
        className={DIALOG_LAYOUT.content}
        onOpenAutoFocus={() => {
          const active = document.activeElement;
          setOpener(active instanceof HTMLElement ? active : null);
        }}
        onCloseAutoFocus={(event) => {
          // Radix restores focus to a DialogTrigger; this dialog is opened from
          // a separate button, so restore focus to the recorded opener instead.
          event.preventDefault();
          const created = createdUser.current;
          if (created !== null) {
            createdUser.current = null;
            onCreated(created);
          } else {
            opener?.focus();
          }
        }}
      >
        <DialogHeader className="px-6 pt-6">
          <DialogTitle>Create user</DialogTitle>
          <DialogDescription>
            Create an account for a teammate. New accounts start as Invited.
          </DialogDescription>
        </DialogHeader>

        <form
          className="flex min-h-0 flex-1 flex-col"
          onSubmit={submitHandler}
          noValidate
        >
          <div className={DIALOG_LAYOUT.body}>
            <FieldGroup className="gap-4">
              <Field data-invalid={errors.email !== undefined}>
                <Label htmlFor="create-user-email">Email</Label>
                <Input
                  id="create-user-email"
                  type="email"
                  autoComplete="off"
                  aria-invalid={errors.email !== undefined}
                  aria-describedby={
                    errors.email ? "create-user-email-error" : undefined
                  }
                  {...form.register("email")}
                />
                <FieldError
                  id="create-user-email-error"
                  errors={errors.email ? [errors.email] : []}
                />
              </Field>
              <Field data-invalid={errors.displayName !== undefined}>
                <Label htmlFor="create-user-display-name">Display name</Label>
                <Input
                  id="create-user-display-name"
                  autoComplete="off"
                  aria-invalid={errors.displayName !== undefined}
                  aria-describedby={
                    errors.displayName
                      ? "create-user-display-name-error"
                      : undefined
                  }
                  {...form.register("displayName")}
                />
                <FieldError
                  id="create-user-display-name-error"
                  errors={errors.displayName ? [errors.displayName] : []}
                />
              </Field>

              {canAssignRoles ? (
                <FieldSet>
                  <FieldLegend variant="label">Roles</FieldLegend>
                  <FieldDescription>
                    The account receives the combined permissions of every
                    selected role.
                  </FieldDescription>
                  {rolesLoading ? (
                    <p
                      aria-busy="true"
                      className="text-sm text-muted-foreground"
                    >
                      Loading roles…
                    </p>
                  ) : rolesFailed ? (
                    <div
                      role="alert"
                      className="rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-sm text-foreground"
                    >
                      <p>Could not load roles.</p>
                      <Button
                        type="button"
                        variant="outline"
                        className="mt-2"
                        onClick={onRetryRoles}
                      >
                        Retry
                      </Button>
                    </div>
                  ) : (
                    <div className="grid gap-3">
                      {roles.map((role) => (
                        <div
                          key={role.name}
                          className="flex items-start gap-3"
                        >
                          <Checkbox
                            id={`create-user-role-${role.name}`}
                            checked={selectedRoles.includes(role.name)}
                            disabled={createUser.isPending}
                            onCheckedChange={(checked) =>
                              toggleRole(role.name, checked === true)
                            }
                          />
                          <div className="grid gap-0.5">
                            <Label htmlFor={`create-user-role-${role.name}`}>
                              {role.name}
                            </Label>
                            <p className="text-xs text-muted-foreground">
                              {role.description}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </FieldSet>
              ) : (
                <FieldDescription>
                  Your permissions do not include role:assign. The account
                  will be created without roles.
                </FieldDescription>
              )}
            </FieldGroup>

            {failure === null ? null : (
              <div
                role="alert"
                className="mt-4 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-sm text-foreground"
              >
                {failure}
              </div>
            )}
          </div>

          <DialogFooter className={DIALOG_LAYOUT.footer}>
            <DialogClose asChild>
              <Button
                type="button"
                variant="outline"
                disabled={createUser.isPending}
              >
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" disabled={createUser.isPending}>
              Create user
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function describeCreateUserFailure(error: unknown): CreateUserFailure {
  if (error instanceof ApiError) {
    if (error.code === "STATE_CONFLICT") {
      if (error.message.toLowerCase().includes("email")) {
        return {
          message: "A user with this email already exists.",
          field: "email",
        };
      }
      return { message: "The account could not be created. Try again." };
    }
    if (error.code === "VALIDATION_ERROR") {
      const message = error.message.toLowerCase();
      if (message.includes("email")) {
        return { message: "Enter a valid email address.", field: "email" };
      }
      if (message.includes("display name")) {
        return {
          message: "Enter a valid display name.",
          field: "displayName",
        };
      }
      return { message: "Check the email and display name." };
    }
    if (error.status === 403) {
      return { message: "You do not have permission to create this user." };
    }
    if (error.code === "NETWORK_ERROR") {
      return { message: "Cannot reach Simple SIEM. Try again." };
    }
  }
  return { message: "Could not create the user. Try again." };
}
