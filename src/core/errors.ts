export type SyncErrorCode =
  | "authorization"
  | "compatibility"
  | "configuration"
  | "conflict"
  | "crypto"
  | "decompression"
  | "key"
  | "not-found"
  | "provider"
  | "serialization"
  | "state";

const SYNC_ERROR_CODES = new Set<SyncErrorCode>([
  "authorization",
  "compatibility",
  "configuration",
  "conflict",
  "crypto",
  "decompression",
  "key",
  "not-found",
  "provider",
  "serialization",
  "state",
]);

/**
 * A more specific cause that an app can act on. `newer-version` means a newer
 * release wrote the data: the data is fine, and updating the app opens it. Its
 * `code` stays `compatibility`.
 */
export type SyncErrorReason = "newer-version";

export class SyncKitError extends Error {
  readonly code: SyncErrorCode;
  readonly status: number | undefined;
  readonly reason: SyncErrorReason | undefined;

  constructor(
    code: SyncErrorCode,
    message: string,
    options: ErrorOptions & { status?: number; reason?: SyncErrorReason } = {},
  ) {
    super(message, options);
    this.name = "SyncKitError";
    this.code = code;
    this.status = options.status;
    this.reason = options.reason;
  }
}

export function isSyncKitError(value: unknown): value is SyncKitError {
  if (value instanceof SyncKitError) return true;
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as { code?: unknown; message?: unknown; name?: unknown };
  return (
    candidate.name === "SyncKitError" &&
    typeof candidate.message === "string" &&
    typeof candidate.code === "string" &&
    SYNC_ERROR_CODES.has(candidate.code as SyncErrorCode)
  );
}

/** Whether the only problem is that this app is older than the data it was given. */
export function isNewerVersionError(value: unknown): value is SyncKitError {
  return isSyncKitError(value) && value.reason === "newer-version";
}

export function asSyncKitError(
  value: unknown,
  code: SyncErrorCode,
  message: string,
): SyncKitError {
  return isSyncKitError(value)
    ? value
    : new SyncKitError(code, message, { cause: value });
}
