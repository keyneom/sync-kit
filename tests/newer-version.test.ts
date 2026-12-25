import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { isNewerVersionError, SyncKitError } from "../src/core/index.js";
import {
  createV1EnvelopeCrypto,
  createWebCryptoBackend,
  parseSyncEnvelopeV1,
  type SyncEnvelopeV1,
} from "../src/crypto/index.js";
import { createSharingControlCodec, parseSharingControlStateV1 } from "../src/sharing/control.js";
import {
  decodeSharingInvitationV1,
  parseSharedBackupEnvelopeV1,
  parseSharingInvitationV1,
  parseSharingPublicKeyResponseV1,
} from "../src/sharing/index.js";
import { parseProtectedSharingIdentityV1 } from "../src/sharing/web-passkey.js";
import { createSnapshotSync } from "../src/snapshot/index.js";
import { easyBcTestProfile } from "./compatibility-profiles.js";

type Format =
  | "sharedBackup"
  | "invitation"
  | "keyResponse"
  | "protectedIdentity"
  | "controlLedger"
  | "snapshot";

const fixture = JSON.parse(
  readFileSync(new URL("../fixtures/newer-versions.json", import.meta.url), "utf8"),
) as { newer: Record<Format, object>; malformed: Record<Format, object> };

const parsers: Record<Format, (value: object) => unknown> = {
  sharedBackup: parseSharedBackupEnvelopeV1,
  invitation: parseSharingInvitationV1,
  keyResponse: parseSharingPublicKeyResponseV1,
  protectedIdentity: parseProtectedSharingIdentityV1,
  controlLedger: parseSharingControlStateV1,
  snapshot: (value) => parseSyncEnvelopeV1(value, easyBcTestProfile),
};

function errorOf(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  throw new Error("Expected an error.");
}

describe("data from a newer version", () => {
  it.each(Object.keys(parsers) as Format[])("is told apart from damaged data: %s", (format) => {
    const newer = errorOf(() => parsers[format](fixture.newer[format]));
    expect(isNewerVersionError(newer)).toBe(true);
    // Existing handling by code keeps working.
    expect(newer).toMatchObject({ code: "compatibility", message: expect.stringContaining("Update the app") as string });

    const malformed = errorOf(() => parsers[format](fixture.malformed[format]));
    expect(malformed).toBeInstanceOf(SyncKitError);
    expect(isNewerVersionError(malformed)).toBe(false);
  });

  it("is recognized inside a link, a v2 snapshot the app has not enabled, and an unknown ledger event", () => {
    const encoded = Buffer.from(JSON.stringify(fixture.newer.invitation)).toString("base64url");
    expect(isNewerVersionError(errorOf(() => decodeSharingInvitationV1(encoded)))).toBe(true);
    expect(
      isNewerVersionError(errorOf(() => parseSyncEnvelopeV1({ schemaVersion: 2 }, easyBcTestProfile))),
    ).toBe(true);
    const event = {
      schemaVersion: 1,
      kind: "sync-kit-sharing-control-event",
      eventId: "future",
      profileId: "profile",
      actorKeyId: "actor",
      sequence: 0,
      createdAt: "2026-12-24T12:00:00.000Z",
      signature: "AA",
      type: "added-in-a-newer-version",
    };
    const ledger = { schemaVersion: 1, kind: "sync-kit-sharing-control", profileId: "profile", events: [event] };
    expect(isNewerVersionError(errorOf(() => createSharingControlCodec().parse(ledger)))).toBe(true);
  });

  it("is left untouched by a private snapshot sync", async () => {
    const stored = { ...fixture.newer.snapshot } as SyncEnvelopeV1;
    const backend = createWebCryptoBackend();
    const codec = {
      serialize: (value: string[]) => value,
      parse: (value: unknown) => value as string[],
      merge: (local: string[], remote: string[]) => [...remote, ...local],
      fingerprint: (value: string[]) => JSON.stringify(value),
      updatedAt: () => "2026-12-24T12:00:00.000Z",
    };
    const envelopeCrypto = createV1EnvelopeCrypto(easyBcTestProfile, codec, backend);
    const writes: unknown[] = [];
    const applied: unknown[] = [];
    const key = await backend.deriveAesGcmKey(new Uint8Array(32), new Uint8Array(32), new Uint8Array());
    const sync = createSnapshotSync({
      appId: "easy-bc",
      codec,
      readLocal: () => Promise.resolve(["local"]),
      applyMerged: (value: string[]) => {
        applied.push(value);
        return Promise.resolve();
      },
      cloudStore: {
        find: () => Promise.resolve({ fileId: "file", envelope: stored }),
        write: (...input: unknown[]) => {
          writes.push(input);
          return Promise.resolve("file");
        },
      },
      authorizationProvider: { authorize: () => Promise.resolve({}), clear: () => undefined },
      keyProvider: {
        create: () => Promise.reject(new Error("Not used.")),
        unlock: () => Promise.resolve(key),
        clear: () => undefined,
      },
      envelopeCrypto,
      envelopeUpdatedAt: (envelope: SyncEnvelopeV1) => envelope.updatedAt,
    });
    const error: unknown = await sync.sync("manual").catch((reason: unknown) => reason);
    expect(isNewerVersionError(error)).toBe(true);
    expect(writes).toEqual([]);
    expect(applied).toEqual([]);
  });
});
