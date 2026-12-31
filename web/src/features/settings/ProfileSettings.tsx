import { zodResolver } from "@hookform/resolvers/zod";
import { TriangleAlertIcon } from "lucide-react";
import { useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { ApiError } from "../../api/client";
import { Button } from "../../components/ui/button";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
} from "../../components/ui/field";
import { Input } from "../../components/ui/input";
import { Label } from "../../components/ui/label";
import { Separator } from "../../components/ui/separator";
import type { MeResponse } from "../../api/types";
import { EmptyState } from "../shell/EmptyState";
import {
  useAvatar,
  useProfile,
  useRemoveAvatar,
  useUpdateProfile,
  useUploadAvatar,
} from "./queries";

const MAX_AVATAR_BYTES = 1024 * 1024;
const AVATAR_TYPES = new Set(["image/png", "image/jpeg", "image/gif"]);

const profileSchema = z.object({
  displayName: z
    .string()
    .trim()
    .min(1, "Enter a display name.")
    .max(200, "Display name must be 200 characters or fewer.")
    .refine(
      (value) => !/[\u0000-\u001f\u007f]/.test(value),
      "Display name cannot contain control characters.",
    ),
});

type ProfileValues = z.infer<typeof profileSchema>;

export function ProfileSettings() {
  const profile = useProfile();
  if (profile.isPending) {
    return (
      <div
        aria-busy="true"
        aria-label="Loading profile"
        className="flex max-w-xl flex-col gap-4"
      >
        <div className="skeleton h-14 w-14 rounded-full" />
        <div className="skeleton h-4 w-48" />
        <div className="skeleton h-8 w-full" />
        <div className="skeleton h-8 w-32" />
      </div>
    );
  }
  if (profile.isError) {
    return (
      <div className="max-w-xl rounded-xl border">
        <EmptyState
          tone="error"
          icon={TriangleAlertIcon}
          title="Could not load your profile."
          description="Check your connection and try again."
          onRetry={() => {
            void profile.refetch();
          }}
        />
      </div>
    );
  }
  return <ProfileEditor user={profile.data} />;
}

function ProfileEditor({ user }: { user: MeResponse }) {
  const updateProfile = useUpdateProfile();
  const uploadAvatar = useUploadAvatar();
  const removeAvatar = useRemoveAvatar();
  const avatarUpdatedAt = user.avatarUpdatedAt;
  const avatarQuery = useAvatar(avatarUpdatedAt);
  const fileInput = useRef<HTMLInputElement>(null);
  const [profileStatus, setProfileStatus] = useState<string | null>(null);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [avatarStatus, setAvatarStatus] = useState<string | null>(null);
  const [avatarError, setAvatarError] = useState<string | null>(null);

  const form = useForm<ProfileValues>({
    resolver: zodResolver(profileSchema),
    defaultValues: { displayName: user.displayName },
    shouldFocusError: true,
  });
  const { errors } = form.formState;
  const initials = initialsFor(user.displayName);
  const avatarBusy = uploadAvatar.isPending || removeAvatar.isPending;

  const onSubmit = form.handleSubmit(async (values) => {
    setProfileError(null);
    setProfileStatus(null);
    try {
      const updated = await updateProfile.mutateAsync({
        displayName: values.displayName,
        version: user.version,
      });
      form.reset({ displayName: updated.displayName });
      setProfileStatus("Profile saved.");
    } catch (error) {
      setProfileError(profileErrorMessage(error));
    }
  });

  const handleFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = "";
    if (file === undefined) {
      return;
    }
    setAvatarError(null);
    setAvatarStatus(null);
    if (file.size === 0) {
      setAvatarError("Choose an image file.");
      return;
    }
    if (file.size > MAX_AVATAR_BYTES) {
      setAvatarError("Photo must be 1 MB or smaller.");
      return;
    }
    if (file.type !== "" && !AVATAR_TYPES.has(file.type)) {
      setAvatarError("Photo must be a PNG, JPEG, or GIF image.");
      return;
    }
    try {
      const encoded = await readFileAsBase64(file);
      await uploadAvatar.mutateAsync(encoded);
      setAvatarStatus("Photo updated.");
    } catch (error) {
      setAvatarError(avatarErrorMessage(error));
    }
  };

  const handleRemove = async () => {
    setAvatarError(null);
    setAvatarStatus(null);
    try {
      await removeAvatar.mutateAsync();
      setAvatarStatus("Photo removed.");
    } catch (error) {
      setAvatarError(avatarErrorMessage(error));
    }
  };

  return (
    <div className="flex max-w-xl flex-col gap-6">
      <section className="flex flex-col gap-3">
        <h2 className="text-lg font-semibold">Profile photo</h2>
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex size-14 shrink-0 items-center justify-center overflow-hidden rounded-full bg-muted text-sm font-medium">
            {avatarQuery.data === undefined ? (
              <span
                role="img"
                aria-label={`Profile photo placeholder: ${initials}`}
              >
                {initials}
              </span>
            ) : (
              <img
                src={avatarQuery.data}
                alt="Profile photo"
                className="size-full object-cover"
              />
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInput}
              type="file"
              accept="image/png,image/jpeg,image/gif"
              className="sr-only"
              tabIndex={-1}
              aria-hidden="true"
              onChange={(event) => {
                void handleFile(event);
              }}
            />
            <Button
              type="button"
              variant="outline"
              disabled={avatarBusy}
              aria-describedby={avatarError === null ? undefined : "avatar-error"}
              onClick={() => fileInput.current?.click()}
            >
              Upload photo
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={avatarUpdatedAt === null || avatarBusy}
              onClick={() => {
                void handleRemove();
              }}
            >
              Remove photo
            </Button>
          </div>
        </div>
        <Field data-invalid={avatarError !== null}>
          <FieldDescription>PNG, JPEG or GIF up to 1 MB.</FieldDescription>
          {avatarQuery.isError ? (
            <p role="status" className="text-xs text-muted-foreground">
              Photo unavailable. You can upload a new one.
            </p>
          ) : null}
          <FieldError id="avatar-error">{avatarError}</FieldError>
        </Field>
        {avatarStatus === null ? null : (
          <p role="status" className="text-sm text-muted-foreground">
            {avatarStatus}
          </p>
        )}
      </section>

      <Separator />

      <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4">
        <h2 className="text-lg font-semibold">Profile details</h2>
        <FieldGroup className="gap-4">
          <Field data-invalid={errors.displayName !== undefined}>
            <Label htmlFor="displayName">Display name</Label>
            <Input
              id="displayName"
              autoComplete="name"
              aria-invalid={errors.displayName !== undefined}
              aria-describedby={
                errors.displayName === undefined ? undefined : "displayName-error"
              }
              {...form.register("displayName")}
            />
            <FieldError
              id="displayName-error"
              errors={errors.displayName ? [errors.displayName] : []}
            />
          </Field>
          <Field>
            <Label htmlFor="email">Email</Label>
            <Input
              id="email"
              type="email"
              value={user.email}
              readOnly
              aria-describedby="email-help"
            />
            <FieldDescription id="email-help">
              Email is read-only and cannot be changed here.
            </FieldDescription>
          </Field>
        </FieldGroup>
        {profileError === null ? null : (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-foreground"
          >
            {profileError}
          </div>
        )}
        {profileStatus === null ? null : (
          <p role="status" className="text-sm text-muted-foreground">
            {profileStatus}
          </p>
        )}
        <div>
          <Button type="submit" disabled={updateProfile.isPending}>
            Save profile
          </Button>
        </div>
      </form>
    </div>
  );
}

function profileErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "VERSION_CONFLICT") {
      return "Your profile changed in another session. Reload and try again.";
    }
    if (error.status === 400) {
      return error.message || "Could not save your profile. Try again.";
    }
  }
  return "Could not save your profile. Try again.";
}

function avatarErrorMessage(error: unknown): string {
  if (error instanceof ApiError && (error.status === 400 || error.status === 413)) {
    return error.message || "Could not update your photo. Try again.";
  }
  return "Could not update your photo. Try again.";
}

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== "string") {
        reject(new Error("read failed"));
        return;
      }
      const comma = reader.result.indexOf(",");
      resolve(comma === -1 ? reader.result : reader.result.slice(comma + 1));
    };
    reader.onerror = () => {
      reject(reader.error ?? new Error("read failed"));
    };
    reader.readAsDataURL(file);
  });
}

function initialsFor(displayName: string): string {
  const words = displayName.trim().split(/\s+/);
  const first = words[0] ?? "";
  const last = words.length > 1 ? words[words.length - 1] : "";
  return `${first.charAt(0)}${last.charAt(0)}`.toUpperCase();
}
