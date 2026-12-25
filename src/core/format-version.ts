// Internal: the one check every versioned format makes first. Not a public subpath.
import { SyncKitError } from "./errors.js";

/**
 * Throws the `newer-version` error when a format declares a version above the
 * newest one this release reads. Anything else about it is left to the caller.
 */
export function rejectNewerVersion(
  version: unknown,
  newest: number,
  what: string,
): void {
  if (!Number.isSafeInteger(version) || (version as number) <= newest) return;
  throw new SyncKitError(
    "compatibility",
    `The ${what} uses format version ${String(version)}, but this app reads up to version ${newest}. Update the app to open it.`,
    { reason: "newer-version" },
  );
}
