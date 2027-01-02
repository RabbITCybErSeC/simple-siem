import { apiRequest } from "../../api/client";
import type { RecoveryRead, RecoveryVariables } from "./types";

export function recoverResource({
  resource,
  identifier,
  reason,
}: RecoveryVariables): Promise<RecoveryRead> {
  const segment = resource === "CASE" ? "cases" : "alerts";
  return apiRequest<RecoveryRead>(
    "POST",
    `/recovery/${segment}/${encodeURIComponent(identifier)}`,
    { reason },
  );
}
