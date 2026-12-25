// Cross-language vector for the control ledger's owner succession and its
// handling of events that have no effect. Every event is signed by the real
// WebCrypto implementation; the TypeScript and Kotlin suites must both derive
// the same members, owner, and rejected events from it.
//
// Run: npm run fixtures:control-succession

import { webcrypto as crypto } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { bytesToBase64Url } from "../dist/crypto/base64url.js";
import { canonicalAad } from "../dist/crypto/canonical.js";
import { createWebCryptoSharingIdentity } from "../dist/sharing/web-crypto.js";

const profileId = "profile-succession";
const [firstOwner, nextOwner, member, lateMember, stranger] = await Promise.all(
  Array.from({ length: 5 }, () => createWebCryptoSharingIdentity()),
);

async function event(actor, sequence, eventId, body) {
  const unsigned = {
    schemaVersion: 1,
    kind: "sync-kit-sharing-control-event",
    eventId,
    profileId,
    actorKeyId: actor.publicKey.keyId,
    sequence,
    createdAt: "2026-12-24T12:00:00.000Z",
    ...body,
  };
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    actor.signingPrivateKey,
    canonicalAad(unsigned),
  );
  return { ...unsigned, signature: bytesToBase64Url(new Uint8Array(signature)) };
}
const upsert = (identity, email) => ({
  type: "member-upsert",
  member: { publicKey: identity.publicKey, email },
});

const altered = await event(firstOwner, 2, "e2-altered", upsert(member, "member@example.test"));
altered.member = { ...altered.member, email: "attacker@example.test" };

const events = [
  await event(firstOwner, 0, "e0-genesis", upsert(firstOwner, "owner@example.test")),
  await event(firstOwner, 1, "e1-member", upsert(member, "member@example.test")),
  altered,
  await event(nextOwner, 3, "e3-a-handover", upsert(nextOwner, "owner@example.test")),
  // Written by the first owner at the same moment as the handover.
  await event(firstOwner, 3, "e3-b-same-moment", upsert(lateMember, "late@example.test")),
  await event(nextOwner, 4, "e4-announce", {
    type: "migration-announced",
    migration: {
      migrationId: "split",
      sourceDatasetIds: ["profile"],
      targets: [{ datasetId: "profile-v2", fileId: "file-v2" }],
      requiredAcks: [{ keyId: member.publicKey.keyId, targetFileIds: ["file-v2"] }],
      mode: "hard-cutover",
    },
  }),
  await event(nextOwner, 5, "e5-a-close", { type: "migration-closed", migrationId: "split", forced: true }),
  await event(member, 5, "e5-b-late-ack", {
    type: "migration-acknowledged",
    migrationId: "split",
    openedFileIds: ["file-v2"],
  }),
  await event(firstOwner, 6, "e6-former-owner", upsert(stranger, "stranger@example.test")),
  await event(stranger, 7, "e7-stranger", upsert(stranger, "stranger@example.test")),
];

const fixture = {
  provenance: "Synthetic control-ledger owner-succession WebCrypto conformance vector",
  owners: [firstOwner.publicKey, nextOwner.publicKey],
  state: { schemaVersion: 1, kind: "sync-kit-sharing-control", profileId, events },
  /** Events that make a reader refuse the ledger unless it skips invalid ones. */
  invalidEventIds: ["e2-altered", "e7-stranger"],
  expected: {
    ownerKeyId: firstOwner.publicKey.keyId,
    currentOwnerKeyId: nextOwner.publicKey.keyId,
    memberKeyIds: [firstOwner, member, nextOwner, lateMember].map((identity) => identity.publicKey.keyId),
    memberEmail: "member@example.test",
    closedMigrationIds: ["split"],
    acknowledgedKeyIds: [],
    harmlessEventIds: ["e5-b-late-ack", "e6-former-owner"],
    rejectedEventIds: ["e2-altered", "e5-b-late-ack", "e6-former-owner", "e7-stranger"],
  },
};

await writeFile(
  new URL("../fixtures/sharing-v1/control-owner-succession.json", import.meta.url),
  `${JSON.stringify(fixture, null, 2)}\n`,
);
