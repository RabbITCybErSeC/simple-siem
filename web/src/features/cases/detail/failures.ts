import { ApiError } from "../../../api/client";
import type { CaseActionFailure } from "./types";

export interface CaseFailureMessages {
  versionConflict: string;
  stateConflict: string;
  forbidden: string;
  validation?: string;
  generic?: string;
}

const CLOSE_VALIDATION_PREFIX = "The server refused this close:";
const CLOSE_VALIDATION_FALLBACK =
  "The server refused this close. Check the fields and try again.";

/**
 * A close or bulk close the server refused with 400 VALIDATION_ERROR; the
 * envelope's message names the field, so show it instead of the generic text.
 * An empty message falls back to the wording the dialogs used before.
 */
export function closeValidationFailure(
  error: unknown,
): CaseActionFailure | null {
  if (
    !(error instanceof ApiError) ||
    error.status !== 400 ||
    error.code !== "VALIDATION_ERROR"
  ) {
    return null;
  }
  const reason = error.message.trim();
  return {
    message:
      reason === ""
        ? CLOSE_VALIDATION_FALLBACK
        : `${CLOSE_VALIDATION_PREFIX} ${reason}`,
    reload: false,
  };
}

/** Shared API error mapping; each action supplies its own wording. */
export function describeCaseFailure(
  error: unknown,
  messages: CaseFailureMessages,
): CaseActionFailure {
  if (error instanceof ApiError) {
    if (error.status === 409 && error.code === "VERSION_CONFLICT") {
      return { message: messages.versionConflict, reload: true };
    }
    if (error.status === 409 && error.code === "STATE_CONFLICT") {
      return { message: messages.stateConflict, reload: false };
    }
    if (error.status === 403) {
      return { message: messages.forbidden, reload: false };
    }
    if (error.status === 400 && messages.validation !== undefined) {
      return { message: messages.validation, reload: false };
    }
    if (error.code === "NETWORK_ERROR") {
      return { message: "Cannot reach Simple SIEM. Try again.", reload: false };
    }
  }
  return {
    message: messages.generic ?? "Something went wrong. Try again.",
    reload: false,
  };
}
