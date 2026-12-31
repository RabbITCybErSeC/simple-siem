import { zodResolver } from "@hookform/resolvers/zod";
import { MonitorIcon, TriangleAlertIcon } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { ApiError } from "../../api/client";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  Field,
  FieldError,
  FieldGroup,
} from "../../components/ui/field";
import { Input } from "../../components/ui/input";
import { Label } from "../../components/ui/label";
import { Separator } from "../../components/ui/separator";
import { EmptyState } from "../shell/EmptyState";
import { useTimeZone } from "../shell/timeZone";
import { formatExact } from "../cases/timeRange";
import {
  useChangePassword,
  useRevokeSession,
  useSessions,
} from "./queries";

const passwordSchema = z
  .object({
    currentPassword: z.string().min(1, "Enter your current password."),
    newPassword: z
      .string()
      .min(12, "New password must be at least 12 characters.")
      .max(128, "New password must be 128 characters or fewer."),
    confirmPassword: z.string().min(1, "Confirm your new password."),
  })
  .refine((values) => values.newPassword === values.confirmPassword, {
    path: ["confirmPassword"],
    message: "New passwords do not match.",
  });

type PasswordValues = z.infer<typeof passwordSchema>;

export function SecuritySettings() {
  const changePassword = useChangePassword();
  const sessions = useSessions();
  const revokeSession = useRevokeSession();
  const timeZone = useTimeZone();
  const [passwordStatus, setPasswordStatus] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [sessionStatus, setSessionStatus] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);

  const form = useForm<PasswordValues>({
    resolver: zodResolver(passwordSchema),
    defaultValues: {
      currentPassword: "",
      newPassword: "",
      confirmPassword: "",
    },
    shouldFocusError: true,
  });
  const { errors } = form.formState;

  const onSubmit = form.handleSubmit(async (values) => {
    setPasswordError(null);
    setPasswordStatus(null);
    try {
      await changePassword.mutateAsync({
        currentPassword: values.currentPassword,
        newPassword: values.newPassword,
      });
      form.reset();
      setPasswordStatus("Password changed. Other sessions were signed out.");
    } catch (error) {
      if (
        error instanceof ApiError &&
        error.status === 400 &&
        error.message.toLowerCase().includes("current password")
      ) {
        form.setError("currentPassword", {
          type: "server",
          message: "Current password is incorrect.",
        });
        return;
      }
      setPasswordError(passwordErrorMessage(error));
    }
  });

  const handleRevoke = async (sessionId: string) => {
    setSessionStatus(null);
    setSessionError(null);
    try {
      await revokeSession.mutateAsync(sessionId);
      setSessionStatus("Session revoked.");
    } catch {
      setSessionError("Could not revoke the session. Try again.");
    }
  };

  const sessionList = sessions.data?.data ?? [];

  return (
    <div className="flex max-w-2xl flex-col gap-6">
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">Password</h2>
        <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4">
          <FieldGroup className="gap-4">
            <Field data-invalid={errors.currentPassword !== undefined}>
              <Label htmlFor="currentPassword">Current password</Label>
              <Input
                id="currentPassword"
                type="password"
                autoComplete="current-password"
                aria-invalid={errors.currentPassword !== undefined}
                aria-describedby={
                  errors.currentPassword === undefined
                    ? undefined
                    : "currentPassword-error"
                }
                {...form.register("currentPassword")}
              />
              <FieldError
                id="currentPassword-error"
                errors={
                  errors.currentPassword ? [errors.currentPassword] : []
                }
              />
            </Field>
            <Field data-invalid={errors.newPassword !== undefined}>
              <Label htmlFor="newPassword">New password</Label>
              <Input
                id="newPassword"
                type="password"
                autoComplete="new-password"
                aria-invalid={errors.newPassword !== undefined}
                aria-describedby={
                  errors.newPassword === undefined
                    ? undefined
                    : "newPassword-error"
                }
                {...form.register("newPassword")}
              />
              <FieldError
                id="newPassword-error"
                errors={errors.newPassword ? [errors.newPassword] : []}
              />
            </Field>
            <Field data-invalid={errors.confirmPassword !== undefined}>
              <Label htmlFor="confirmPassword">Confirm new password</Label>
              <Input
                id="confirmPassword"
                type="password"
                autoComplete="new-password"
                aria-invalid={errors.confirmPassword !== undefined}
                aria-describedby={
                  errors.confirmPassword === undefined
                    ? undefined
                    : "confirmPassword-error"
                }
                {...form.register("confirmPassword")}
              />
              <FieldError
                id="confirmPassword-error"
                errors={
                  errors.confirmPassword ? [errors.confirmPassword] : []
                }
              />
            </Field>
          </FieldGroup>
          {passwordError === null ? null : (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
            >
              {passwordError}
            </div>
          )}
          {passwordStatus === null ? null : (
            <p role="status" className="text-sm text-muted-foreground">
              {passwordStatus}
            </p>
          )}
          <div>
            <Button type="submit" disabled={changePassword.isPending}>
              Change password
            </Button>
          </div>
        </form>
      </section>

      <Separator />

      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">Active sessions</h2>
        {sessionStatus === null ? null : (
          <p role="status" className="text-sm text-muted-foreground">
            {sessionStatus}
          </p>
        )}
        {sessionError === null ? null : (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            {sessionError}
          </div>
        )}
        {sessions.isPending ? (
          <div
            aria-busy="true"
            className="flex flex-col gap-2"
            aria-label="Loading active sessions"
          >
            {[0, 1].map((index) => (
              <div
                key={index}
                className="flex items-center justify-between gap-4 rounded-xl border px-4 py-3"
              >
                <div className="flex flex-col gap-2">
                  <div className="skeleton h-4 w-40" />
                  <div className="skeleton h-3 w-56" />
                </div>
                <div className="skeleton h-8 w-28" />
              </div>
            ))}
          </div>
        ) : sessions.isError ? (
          <div className="rounded-xl border">
            <EmptyState
              tone="error"
              icon={TriangleAlertIcon}
              title="Could not load sessions."
              description="Check your connection and try again."
              onRetry={() => {
                void sessions.refetch();
              }}
            />
          </div>
        ) : sessionList.length === 0 ? (
          <div className="rounded-xl border">
            <EmptyState
              icon={MonitorIcon}
              title="No active sessions."
              description="Sign in again to start a new session."
            />
          </div>
        ) : (
          <ul aria-label="Active sessions" className="flex flex-col gap-2">
            {sessionList.map((session) => (
              <li
                key={session.id}
                className="flex flex-col gap-2 rounded-xl border px-4 py-3 sm:flex-row sm:items-center sm:gap-4"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="break-words text-sm font-medium">
                      {session.userAgent.trim() || "Unavailable"}
                    </p>
                    {session.current ? (
                      <Badge variant="secondary" className="rounded-md">
                        Current
                      </Badge>
                    ) : null}
                  </div>
                  <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
                    <span className="font-mono text-[13px]">
                      {session.clientIp ?? "Unavailable"}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {session.current
                        ? "Active now"
                        : `Last active ${formatExact(
                            session.lastUsedAt,
                            timeZone,
                            "timestamp",
                          )}`}
                    </span>
                  </p>
                </div>
                {session.current ? null : (
                  <Button
                    type="button"
                    variant="outline"
                    disabled={
                      revokeSession.isPending &&
                      revokeSession.variables === session.id
                    }
                    onClick={() => {
                      void handleRevoke(session.id);
                    }}
                  >
                    Revoke session
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function passwordErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 429) {
      return "Too many attempts. Wait a minute and try again.";
    }
    if (error.status === 400) {
      return error.message || "Could not change your password. Try again.";
    }
  }
  return "Could not change your password. Try again.";
}
