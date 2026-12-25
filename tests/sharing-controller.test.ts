import { describe, expect, it } from "vitest";
import { SyncKitError } from "../src/core/errors.js";
import { readFileSync } from "node:fs";
import {
  createAuthorizedKeyRotationV1,
  createParticipantKeyAdditionV1,
  createParticipantKeyRemovalV1,
  createSharingRecoveryKeyV1,
  generateSharingRecoveryCode,
} from "../src/sharing/participant-keys.js";
import {
  createSharedBackupController,
  MemorySharedBackupRegistry,
  type SharedBackupControllerCodec,
} from "../src/sharing/controller.js";
import type {
  SharedBackupEnvelopeV1,
  SharingAccountBindingV1,
  SharingInvitationV1,
  SharingPublicKeyResponseV1,
  SharingRole,
} from "../src/sharing/index.js";
import {
  sharedBackupParticipant,
  sharedBackupParticipants,
} from "../src/sharing/index.js";
import type {
  SharedBackupStorage,
  SharedBackupTransport,
  SharedDatasetFile,
  SharedDatasetPermission,
  SharedExchangeFile,
  SharedKeyResponseFile,
  VersionedSharedDataset,
} from "../src/sharing/transport.js";
import {
  createSharedBackupEnvelopeV1,
  createSharingInvitationV1,
  createWebCryptoSharingIdentity,
  type WebCryptoSharingIdentity,
} from "../src/sharing/web-crypto.js";
import {
  buildSharingJoinLinkV1,
  buildSharingResponseLinkV1,
  parseSharingJoinLinkV1,
  parseSharingResponseLinkV1,
  type SharingDatasetFileV1,
} from "../src/sharing/link-exchange.js";

/**
 * Minimal consumer store: reads inside the controller's turn, commits the
 * merge, and returns what it stored — the shape real consumers must use.
 */
function localStore<T>(initial: T) {
  const store = {
    value: initial,
    reads: 0,
    applies: 0,
    read(): T {
      store.reads += 1;
      return store.value;
    },
    apply(merged: T): T {
      store.applies += 1;
      store.value = merged;
      return store.value;
    },
  };
  return store;
}

type Payload = {
  items: string[];
};

type RoutedPayload = {
  kind: "application" | "control";
  items?: string[];
  entries?: string[];
};

type CodecCalls = {
  serialize: number;
  parse: number;
  merge: number;
  fingerprint: number;
};

type CodecRoutingFixture = {
  applicationDatasetId: string;
  controlDatasetId: string;
  applicationPayload: RoutedPayload;
  controlPayload: RoutedPayload;
  updatedControlPayload: RoutedPayload;
  branchControlPayload: RoutedPayload;
};

type OwnershipTransferFixture = {
  appId: string;
  datasetIds: string[];
  providerObjectIds: string[];
  previousOwnerRole: "admin" | "writer";
  initialRecipientRoles: Record<string, Exclude<SharingRole, "owner">>;
  expectedRoles: { previousOwner: SharingRole; newOwner: SharingRole };
  expectedStatuses: string[];
};

const codecRoutingFixture = JSON.parse(
  readFileSync(
    new URL(
      "../fixtures/sharing-v1/dataset-codec-routing.json",
      import.meta.url,
    ),
    "utf8",
  ),
) as CodecRoutingFixture;

const ownershipTransferFixture = JSON.parse(
  readFileSync(
    new URL("../fixtures/sharing-v1/ownership-transfer.json", import.meta.url),
    "utf8",
  ),
) as OwnershipTransferFixture;

const codec: SharedBackupControllerCodec<Payload> = {
  serialize: (value) => value,
  parse: (value) => value as Payload,
  merge: (local, remote) => ({
    items: [...new Set([...remote.items, ...local.items])],
  }),
  fingerprint: (value) => JSON.stringify([...value.items].sort()),
};

describe("shared-backup controller", () => {
  it("reads local state inside the serialized turn", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const sharing = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await sharing.createDataset("tasks", { items: ["owner"] });

    const store = localStore<Payload>({ items: ["owner", "first"] });
    let releaseTurnOne!: () => void;
    const held = new Promise<void>((resolve) => {
      releaseTurnOne = resolve;
    });
    let signalApplied!: () => void;
    const applied = new Promise<void>((resolve) => {
      signalApplied = resolve;
    });

    // Turn one holds the queue open after committing, so the edit below lands
    // between the two turns rather than being clobbered by this one.
    const first = sharing.syncDataset("tasks", {
      read: () => store.read(),
      apply: async (merged) => {
        const committed = store.apply(merged);
        signalApplied();
        await held;
        return committed;
      },
    });
    await applied;

    const second = sharing.syncDataset("tasks", store);
    // Issued after the second sync was queued: only a read that runs inside
    // that turn can see it. A value bound at the call site could not.
    store.value = { items: [...store.value.items, "late"] };
    releaseTurnOne();

    await first;
    const synced = await second;
    expect(synced.value.items).toContain("late");
    expect(store.value.items).toContain("late");
  });

  it("accepts an apply that folds in edits newer than the read", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const sharing = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await sharing.createDataset("tasks", { items: ["owner"] });

    // A user edit landing during the network write: `apply` re-merges rather
    // than overwriting, so what it commits is ahead of `merged`. That must be
    // accepted — the guard is subsumption, not equality.
    const synced = await sharing.syncDataset("tasks", {
      read: () => ({ items: ["owner", "from-read"] }),
      apply: (merged) => codec.merge(merged, { items: ["during-write"] }),
    });

    expect(synced.value.items).toContain("from-read");
    expect(synced.value.items).toContain("during-write");
  });

  it("rejects an apply that does not commit the merged value", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const sharing = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await sharing.createDataset("tasks", { items: ["owner"] });

    await expect(
      sharing.syncDataset("tasks", {
        read: () => ({ items: ["owner", "local"] }),
        // Commits nothing — the mistake the fingerprint check exists to catch.
        apply: () => ({ items: ["owner"] }),
      }),
    ).rejects.toMatchObject({ code: "state" });
  });

  it("commits the merge even when the cloud is already current", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const sharing = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await sharing.createDataset("tasks", { items: ["owner", "remote"] });

    // Local is behind the cloud, so the merge changes local but not remote.
    const store = localStore<Payload>({ items: ["owner"] });
    const synced = await sharing.syncDataset("tasks", store);

    expect(synced.outcome).toBe("unchanged");
    expect(store.applies).toBe(1);
    expect([...store.value.items].sort()).toEqual(["owner", "remote"]);
  });

  it("completes a backendless invite, response, acceptance, and read flow", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const recipientRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, ownerRegistry);
    const recipientController = controller(
      recipient,
      transport,
      recipientRegistry,
    );

    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invited = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
      expiresAt: "2026-07-08T12:00:00.000Z",
    });
    const submitted = await recipientController.submitKeyResponse(
      invited.invitationFileId,
    );
    const accepted = await ownerController.acceptKeyResponse({
      invitation: invited.invitation,
      responseFileId: submitted.responseFileId,
      recipientEmailAddress: "recipient@example.com",
    });

    expect(accepted).toMatchObject([
      {
        datasetId: "tasks",
        status: "accepted",
        permissionId: "permission-recipient@example.com",
      },
    ]);
    await expect(recipientController.loadDataset("tasks")).resolves.toMatchObject({
      value: { items: ["owner"] },
      outcome: "loaded",
    });
    await expect(
      recipientController.syncDataset(
        "tasks",
        localStore({ items: ["owner", "recipient"] }),
      ),
    ).resolves.toMatchObject({
      value: { items: ["owner", "recipient"] },
      outcome: "updated",
    });
  });

  it("creates, requires, and verifies account binding during acceptance", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const binding: SharingAccountBindingV1 = {
      schemaVersion: 1,
      kind: "sync-kit-sharing-account-binding",
      challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      googleIdToken: "fixture.jwt.token",
      passkey: {
        credentialId: "Y3JlZGVudGlhbC0x",
        credentialPublicKey: { kty: "EC", crv: "P-256", x: "x", y: "y" },
        authenticatorData: "AQ",
        clientDataJSON: "AQ",
        signature: "AQ",
      },
    };
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
      {
        requireAccountBinding: true,
        verifyAccountBinding: async (received, context) => {
          expect(received).toEqual(binding);
          expect(context).toMatchObject({
            appId: "fixture-app",
            sharingKeyId: recipient.publicKey.keyId,
            credentialId: "Y3JlZGVudGlhbC0x",
          });
          return { subject: "google-subject" };
        },
      },
    );
    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
      { createAccountBinding: async () => binding },
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invited = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const submitted = await recipientController.submitKeyResponse(invited.invitationFileId);

    await ownerController.acceptKeyResponse({
      invitation: invited.invitation,
      responseFileId: submitted.responseFileId,
      recipientEmailAddress: "recipient@example.com",
    });

    const participants = await ownerController.getDatasetParticipants("tasks");
    expect(
      participants.participants.find(
        (participant) => participant.keyId === recipient.publicKey.keyId,
      )?.accepted?.googleSubject,
    ).toBe("google-subject");
  });

  it("rejects every required-binding acceptance path without a verifier", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const binding = fixtureAccountBinding();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
      { requireAccountBinding: true },
    );
    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
      { createAccountBinding: async () => binding },
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });

    const driveInvite = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const driveResponse = await recipientController.submitKeyResponse(
      driveInvite.invitationFileId,
    );
    await expect(
      ownerController.acceptKeyResponse({
        invitation: driveInvite.invitation,
        responseFileId: driveResponse.responseFileId,
        recipientEmailAddress: "recipient@example.com",
      }),
    ).rejects.toMatchObject({ code: "configuration" });

    const linkInvite = await ownerController.inviteParticipantForLink({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const linkResponse = await recipientController.submitKeyResponseFromInvitation(
      linkInvite.invitation,
      linkInvite.files,
    );
    await expect(
      ownerController.acceptKeyResponseFromPayload({
        invitation: linkInvite.invitation,
        response: linkResponse,
        recipientEmailAddress: "recipient@example.com",
      }),
    ).rejects.toMatchObject({ code: "configuration" });

    await expect(ownerController.getDatasetParticipants("tasks")).resolves.toMatchObject({
      participants: [{ keyId: owner.publicKey.keyId, role: "owner" }],
    });
  });

  it("completes a link-carried invite, response, and acceptance flow", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(
      owner,
      transport,
      ownerRegistry,
    );
    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
    );
    const landing = "https://keyneom.github.io/easy-bc/";

    await ownerController.createDataset("tasks", { items: ["owner"] });

    // Owner: per-email-share the file(s) + sign the invitation, embed in a link.
    const invite = await ownerController.inviteParticipantForLink({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    expect(invite.files).toEqual([
      { datasetId: "tasks", fileId: "dataset-tasks", role: "writer" },
    ]);
    await expect(
      transport.listDatasetPermissions("dataset-tasks"),
    ).resolves.toMatchObject([{ role: "reader" }]);
    const joinLink = buildSharingJoinLinkV1({
      landingUrl: landing,
      invitation: invite.invitation,
      files: invite.files,
    });

    // Recipient: parse the link, produce a response link. No Drive exchange read.
    const parsedJoin = parseSharingJoinLinkV1(joinLink);
    if (!parsedJoin) throw new Error("join link did not parse");
    const response = await recipientController.submitKeyResponseFromInvitation(
      parsedJoin.invitation,
      parsedJoin.files,
    );
    const responseLink = buildSharingResponseLinkV1({ landingUrl: landing, response });

    // Owner: parse the response link, accept (keyGrant + per-email share).
    const parsedResponse = parseSharingResponseLinkV1(responseLink);
    if (!parsedResponse) throw new Error("response link did not parse");
    const accepted = await ownerController.acceptKeyResponseFromPayload({
      invitation: invite.invitation,
      response: parsedResponse.response,
      recipientEmailAddress: "recipient@example.com",
    });
    expect(accepted).toMatchObject([{ datasetId: "tasks", status: "accepted" }]);
    await expect(
      transport.listDatasetPermissions("dataset-tasks"),
    ).resolves.toMatchObject([{ role: "writer" }]);

    // Recipient can now read and write the dataset — no exchange files touched.
    await expect(recipientController.loadDataset("tasks")).resolves.toMatchObject({
      value: { items: ["owner"] },
    });
    await expect(
      recipientController.syncDataset(
        "tasks",
        localStore({ items: ["owner", "recipient"] }),
      ),
    ).resolves.toMatchObject({
      value: { items: ["owner", "recipient"] },
      outcome: "updated",
    });
  });

  it.each(["viewer", "writer", "admin"] as const)(
    "keeps a %s link grant read-only until verified acceptance",
    async (role) => {
      const owner = await createWebCryptoSharingIdentity();
      const recipient = await createWebCryptoSharingIdentity();
      const transport = new MemorySharingTransport();
      const ownerController = controller(
        owner,
        transport,
        new MemorySharedBackupRegistry(),
      );
      const recipientController = controller(
        recipient,
        transport,
        new MemorySharedBackupRegistry(),
      );
      await ownerController.createDataset("tasks", { items: ["owner"] });

      const invite = await ownerController.inviteParticipantForLink({
        emailAddress: "recipient@example.com",
        requestedGrants: [{ datasetId: "tasks", role }],
      });
      await expect(
        transport.listDatasetPermissions("dataset-tasks"),
      ).resolves.toMatchObject([{ role: "reader" }]);

      const response = await recipientController.submitKeyResponseFromInvitation(
        invite.invitation,
        invite.files,
      );
      await ownerController.acceptKeyResponseFromPayload({
        invitation: invite.invitation,
        response,
        recipientEmailAddress: "recipient@example.com",
      });

      await expect(
        transport.listDatasetPermissions("dataset-tasks"),
      ).resolves.toMatchObject([
        { role: role === "viewer" ? "reader" : "writer" },
      ]);
    },
  );

  it("rejects unauthenticated or ambiguous link file manifests before registry writes", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invite = await ownerController.inviteParticipantForLink({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const valid = invite.files[0];
    if (!valid) throw new Error("Expected a link dataset file.");
    const invalidManifests: SharingDatasetFileV1[][] = [
      [],
      [valid, { datasetId: "extra", fileId: "dataset-extra", role: "viewer" }],
      [valid, valid],
      [{ ...valid, role: "viewer" }],
      [{ ...valid, fileId: "attacker-selected-file" }],
    ];

    for (const files of invalidManifests) {
      const registry = new MemorySharedBackupRegistry();
      const recipientController = controller(recipient, transport, registry);
      await expect(
        recipientController.submitKeyResponseFromInvitation(
          invite.invitation,
          files,
        ),
      ).rejects.toBeInstanceOf(SyncKitError);
      await expect(registry.get("tasks")).resolves.toBeNull();
      await expect(registry.get("extra")).resolves.toBeNull();
    }
  });

  it("keeps participant roles and Drive permissions aligned", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(
      owner,
      transport,
      ownerRegistry,
    );
    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invite = await ownerController.inviteParticipantForLink({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const response = await recipientController.submitKeyResponseFromInvitation(
      invite.invitation,
      invite.files,
    );
    await ownerController.acceptKeyResponseFromPayload({
      invitation: invite.invitation,
      response,
      recipientEmailAddress: "recipient@example.com",
    });
    const registryRecord = await ownerRegistry.get("tasks");
    if (!registryRecord) throw new Error("Expected owner registry record.");
    await ownerRegistry.set({
      ...registryRecord,
      participantPermissionIds: {},
    });

    await ownerController.setDatasetRole({
      datasetId: "tasks",
      keyId: recipient.publicKey.keyId,
      role: "viewer",
      emailAddress: "recipient@example.com",
    });

    const stored = await transport.readDataset("dataset-tasks");
    expect(
      sharedBackupParticipant(stored.envelope, recipient.publicKey.keyId)?.role,
    ).toBe("viewer");
    expect(await transport.listDatasetPermissions(stored.fileId)).toMatchObject([
      { role: "reader", emailAddress: "recipient@example.com" },
    ]);
  });

  it("makes participant revocation retryable after encryption membership changes", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(
      owner,
      transport,
      ownerRegistry,
    );
    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invite = await ownerController.inviteParticipantForLink({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const response = await recipientController.submitKeyResponseFromInvitation(
      invite.invitation,
      invite.files,
    );
    await ownerController.acceptKeyResponseFromPayload({
      invitation: invite.invitation,
      response,
      recipientEmailAddress: "recipient@example.com",
    });
    const registryRecord = await ownerRegistry.get("tasks");
    if (!registryRecord) throw new Error("Expected owner registry record.");
    await ownerRegistry.set({
      ...registryRecord,
      participantPermissionIds: {},
    });

    await expect(
      ownerController.revokeDatasetKey({
        datasetId: "tasks",
        keyId: recipient.publicKey.keyId,
        emailAddress: "recipient@example.com",
      }),
    ).resolves.toMatchObject({ outcome: "updated" });
    await expect(
      ownerController.revokeDatasetKey({
        datasetId: "tasks",
        keyId: recipient.publicKey.keyId,
      }),
    ).resolves.toMatchObject({ outcome: "unchanged" });

    const stored = await transport.readDataset("dataset-tasks");
    expect(
      sharedBackupParticipant(stored.envelope, recipient.publicKey.keyId),
    ).toBeNull();
    expect(await transport.listDatasetPermissions(stored.fileId)).toEqual([]);
  });

  it("removes Drive access before writing a revocation envelope", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invite = await ownerController.inviteParticipantForLink({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const response = await recipientController.submitKeyResponseFromInvitation(
      invite.invitation,
      invite.files,
    );
    await ownerController.acceptKeyResponseFromPayload({
      invitation: invite.invitation,
      response,
      recipientEmailAddress: "recipient@example.com",
    });

    transport.conflictNextWrite = true;
    await expect(
      ownerController.revokeDatasetKey({
        datasetId: "tasks",
        keyId: recipient.publicKey.keyId,
        emailAddress: "recipient@example.com",
      }),
    ).rejects.toMatchObject({ code: "conflict" });

    const stored = await transport.readDataset("dataset-tasks");
    expect(
      sharedBackupParticipant(stored.envelope, recipient.publicKey.keyId)?.role,
    ).toBe("writer");
    expect(await transport.listDatasetPermissions(stored.fileId)).toEqual([]);
  });

  it("rejects a stale conditional write instead of losing another writer", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const sharing = controller(owner, transport, registry);
    await sharing.createDataset("profile", { items: ["one"] });

    transport.conflictNextWrite = true;
    await expect(
      sharing.syncDataset("profile", localStore({ items: ["one", "two"] })),
    ).rejects.toMatchObject({ code: "conflict" });
  });

  it("preserves an existing owner pin and rejects a conflicting invitation", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const attacker = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const recipientRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, ownerRegistry);
    const recipientController = controller(
      recipient,
      transport,
      recipientRegistry,
    );
    const created = await ownerController.createDataset("tasks", {
      items: ["owner"],
    });
    await recipientRegistry.set({
      datasetId: "tasks",
      fileId: created.fileId,
      trustedOwnerKeyId: owner.publicKey.keyId,
      lastRevisionId: created.revisionId,
      seenRevisionIds: ["older", created.revisionId],
    });
    const invited = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "viewer" }],
    });

    await recipientController.submitKeyResponse(invited.invitationFileId);
    await expect(recipientRegistry.get("tasks")).resolves.toMatchObject({
      trustedOwnerKeyId: owner.publicKey.keyId,
      lastRevisionId: created.revisionId,
      seenRevisionIds: ["older", created.revisionId],
    });

    const malicious = await createSharingInvitationV1(attacker, {
      appId: "fixture-app",
      appFolderId: transport.storage.appFolderId,
      recipientDrivePermissionId: "permission-recipient@example.com",
      requestedGrants: [
        { datasetId: "attacker-new", role: "viewer" },
        { datasetId: "tasks", role: "viewer" },
      ],
      trustedOwnerKeyId: attacker.publicKey.keyId,
    });
    const maliciousFileId = await transport.createInvitation(malicious);
    await expect(
      recipientController.submitKeyResponse(maliciousFileId),
    ).rejects.toMatchObject({ code: "conflict" });
    await expect(recipientRegistry.get("tasks")).resolves.toMatchObject({
      trustedOwnerKeyId: owner.publicKey.keyId,
      lastRevisionId: created.revisionId,
      seenRevisionIds: ["older", created.revisionId],
    });
    await expect(recipientRegistry.get("attacker-new")).resolves.toBeNull();
  });

  it("checks the pinned owner before authorizing an invitation", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const attacker = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, registry);
    await ownerController.createDataset("tasks", { items: ["owner"] });
    const current = await transport.readDataset("dataset-tasks");
    const substituted = await createSharedBackupEnvelopeV1(
      { items: ["substituted"] },
      codec,
      attacker,
      {
        appId: "fixture-app",
        backupId: "tasks",
        participants: [
          { publicKey: attacker.publicKey, role: "owner" },
        ],
      },
    );
    transport.datasets.set("dataset-tasks", {
      ...current,
      envelope: substituted,
      version: '"substituted"',
    });

    await expect(
      controller(attacker, transport, registry).inviteParticipant({
        emailAddress: "recipient@example.com",
        requestedGrants: [{ datasetId: "tasks", role: "viewer" }],
      }),
    ).rejects.toMatchObject({ code: "authorization" });
  });

  it("rotates the local owner identity without changing ownership", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const replacement = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const original = controller(owner, transport, registry);
    await original.createDataset("profile", { items: ["one"] });

    await expect(
      original.rotateLocalKey(replacement, ["profile"]),
    ).resolves.toMatchObject([
      { datasetId: "profile", status: "rotated" },
    ]);
    await expect(
      controller(replacement, transport, registry).loadDataset("profile"),
    ).resolves.toMatchObject({ value: { items: ["one"] } });
  });

  it("transfers a multi-dataset profile after recipient and provider acceptance", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
    );
    for (const datasetId of ownershipTransferFixture.datasetIds) {
      await ownerController.createDataset(datasetId, { items: [datasetId] });
    }
    const invited = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: ownershipTransferFixture.datasetIds.map((datasetId) => {
        const role = ownershipTransferFixture.initialRecipientRoles[datasetId];
        if (!role) throw new Error(`Missing fixture role for ${datasetId}`);
        return { datasetId, role };
      }),
    });
    const response = await recipientController.submitKeyResponse(
      invited.invitationFileId,
    );
    await ownerController.acceptKeyResponse({
      invitation: invited.invitation,
      responseFileId: response.responseFileId,
      recipientEmailAddress: "recipient@example.com",
    });

    const proposal = await ownerController.prepareOwnershipTransfer({
      datasetIds: ownershipTransferFixture.datasetIds,
      toKeyId: recipient.publicKey.keyId,
      recipientEmailAddress: "recipient@example.com",
      previousOwnerRole: ownershipTransferFixture.previousOwnerRole,
    });
    expect(proposal.providerObjects.map(({ fileId }) => fileId)).toEqual(
      ownershipTransferFixture.providerObjectIds,
    );
    expect(transport.requestedOwnership).toEqual(
      new Set([
        "app-folder",
        "exchanges-folder",
        "dataset-profile",
        "dataset-control",
      ]),
    );
    const accepted = await recipientController.acceptOwnershipTransferProposal(
      proposal,
    );
    const finalized = await recipientController.finalizeOwnershipTransfer(
      accepted,
    );
    const failure = finalized.find(({ status }) => status === "failed");
    if (failure) throw failure.error;
    expect(finalized.map(({ datasetId, status }) => `${datasetId}:${status}`)).toEqual(
      ownershipTransferFixture.expectedStatuses,
    );
    expect(transport.acceptedOwnership).toEqual(
      new Set([
        "app-folder",
        "exchanges-folder",
        "dataset-profile",
        "dataset-control",
      ]),
    );
    expect(transport.writerSharingEnabled).toEqual(
      new Set([
        "app-folder",
        "exchanges-folder",
        "dataset-profile",
        "dataset-control",
      ]),
    );
    for (const datasetId of ownershipTransferFixture.datasetIds) {
      const participants = await recipientController.getDatasetParticipants(datasetId);
      expect(
        participants.participants.find(
          (participant) => participant.keyId === recipient.publicKey.keyId,
        )?.role,
      ).toBe(ownershipTransferFixture.expectedRoles.newOwner);
      expect(
        participants.participants.find(
          (participant) => participant.keyId === owner.publicKey.keyId,
        )?.role,
      ).toBe(ownershipTransferFixture.expectedRoles.previousOwner);
    }
    const laterParticipant = await createWebCryptoSharingIdentity();
    await ownerController.addDatasetParticipant({
      datasetId: "profile",
      participant: {
        publicKey: laterParticipant.publicKey,
        role: "viewer",
      },
      emailAddress: "later@example.com",
    });
    await expect(
      recipientController.getDatasetParticipants("profile"),
    ).resolves.toMatchObject({
      participants: expect.arrayContaining([
        expect.objectContaining({
          keyId: laterParticipant.publicKey.keyId,
          role: "viewer",
        }),
      ]),
    });
    await expect(
      recipientController.finalizeOwnershipTransfer(accepted),
    ).resolves.toMatchObject([
      { datasetId: "control", status: "already-transferred" },
      { datasetId: "profile", status: "already-transferred" },
    ]);

    // The new owner reinstalls the app and has no registry record left.
    const reinstalled = controller(recipient, transport, new MemorySharedBackupRegistry());
    await expect(
      reinstalled.adoptDataset("profile", { requireOwned: true }),
    ).resolves.toMatchObject({ outcome: "adopted", value: { items: ["profile"] } });
    const { owners } = await reinstalled.loadDatasetWithOwners("profile");
    expect(owners).toEqual([owner.publicKey, recipient.publicKey]);
  });

  it("merges a divergent signed head only through the consumer fork policy", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const sharing = controller(owner, transport, registry, {
      resolveFork: async () => "merge",
    });
    await sharing.createDataset("profile", { items: ["genesis"] });
    const genesis = await transport.readDataset("dataset-profile");
    await sharing.syncDataset(
      "profile",
      localStore({ items: ["genesis", "local-first"] }),
    );
    const branchEnvelope = await createSharedBackupEnvelopeV1(
      { items: ["genesis", "remote-branch"] },
      codec,
      owner,
      {
        appId: "fixture-app",
        backupId: "profile",
        participants: [
          { publicKey: owner.publicKey, role: "owner" },
        ],
        previous: genesis.envelope,
        revisionId: "remote-branch",
      },
    );
    const current = await transport.readDataset("dataset-profile");
    transport.datasets.set("dataset-profile", {
      ...current,
      envelope: branchEnvelope,
      version: '"fork"',
    });

    await expect(
      sharing.syncDataset(
        "profile",
        localStore({ items: ["genesis", "local-first", "local-second"] }),
      ),
    ).resolves.toMatchObject({
      value: {
        items: [
          "genesis",
          "remote-branch",
          "local-first",
          "local-second",
        ],
      },
      outcome: "updated",
    });
  });

  it("appends a folder join URL to invite email messages when configured", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const sharing = controller(owner, transport, registry);
    await sharing.createDataset("tasks", { items: ["owner"] });

    await sharing.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
      joinLandingUrl: "https://example.com/easy-bc/",
      appDisplayName: "EasyBC",
    });

    expect(transport.lastInviteEmailMessage).toContain(
      "https://example.com/easy-bc/",
    );
    expect(transport.lastInviteEmailMessage).toContain("folder=app-folder");
    expect(transport.lastInviteEmailMessage).not.toContain("exchange=");
  });

  it("does not remove Drive permissions for skipped participants with correct ACLs", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const recipientRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, ownerRegistry);
    const recipientController = controller(
      recipient,
      transport,
      recipientRegistry,
    );

    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invited = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const submitted = await recipientController.submitKeyResponse(
      invited.invitationFileId,
    );
    await ownerController.acceptKeyResponse({
      invitation: invited.invitation,
      responseFileId: submitted.responseFileId,
      recipientEmailAddress: "recipient@example.com",
    });

    const reconciled = await ownerController.reconcileDrivePermissions({
      datasetId: "tasks",
      participantEmails: {},
    });

    expect(reconciled.actions).toContainEqual({
      kind: "unchanged",
      keyId: recipient.publicKey.keyId,
    });
    expect(
      transport.permissions
        .get("dataset-tasks")
        ?.has("permission-recipient@example.com"),
    ).toBe(true);
  });

  it("does not remove Drive permissions for skipped participants with drifted ACLs", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const recipientRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, ownerRegistry);
    const recipientController = controller(
      recipient,
      transport,
      recipientRegistry,
    );

    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invited = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const submitted = await recipientController.submitKeyResponse(
      invited.invitationFileId,
    );
    await ownerController.acceptKeyResponse({
      invitation: invited.invitation,
      responseFileId: submitted.responseFileId,
      recipientEmailAddress: "recipient@example.com",
    });

    const stored = await transport.readDataset("dataset-tasks");
    const filePermissions = transport.permissions.get(stored.fileId);
    expect(filePermissions).toBeDefined();
    if (!filePermissions) {
      throw new Error("Expected dataset permissions to exist.");
    }
    for (const [permissionId, permission] of filePermissions.entries()) {
      if (permission.emailAddress === "recipient@example.com") {
        filePermissions.set(permissionId, {
          ...permission,
          role: "reader",
        });
      }
    }

    const reconciled = await ownerController.reconcileDrivePermissions({
      datasetId: "tasks",
      participantEmails: {},
    });

    expect(reconciled.actions).toContainEqual({
      kind: "skipped",
      keyId: recipient.publicKey.keyId,
      reason: "No email address was provided for reconciliation.",
    });
    expect(reconciled.actions).not.toContainEqual({
      kind: "removed",
      permissionId: "permission-recipient@example.com",
    });
    expect(
      transport.permissions
        .get("dataset-tasks")
        ?.has("permission-recipient@example.com"),
    ).toBe(true);
  });

  it("reconciles drifted Drive permissions for known participants", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const recipientRegistry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, ownerRegistry);
    const recipientController = controller(
      recipient,
      transport,
      recipientRegistry,
    );

    await ownerController.createDataset("tasks", { items: ["owner"] });
    const invited = await ownerController.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const submitted = await recipientController.submitKeyResponse(
      invited.invitationFileId,
    );
    await ownerController.acceptKeyResponse({
      invitation: invited.invitation,
      responseFileId: submitted.responseFileId,
      recipientEmailAddress: "recipient@example.com",
    });

    const stored = await transport.readDataset("dataset-tasks");
    const filePermissions = transport.permissions.get(stored.fileId);
    expect(filePermissions).toBeDefined();
    if (!filePermissions) {
      throw new Error("Expected dataset permissions to exist.");
    }
    for (const [permissionId, permission] of filePermissions.entries()) {
      if (permission.emailAddress === "recipient@example.com") {
        filePermissions.set(permissionId, {
          ...permission,
          role: "reader",
        });
      }
    }

    const reconciled = await ownerController.reconcileDrivePermissions({
      datasetId: "tasks",
      participantEmails: {
        [recipient.publicKey.keyId]: "recipient@example.com",
      },
    });

    expect(reconciled.actions).toContainEqual({
      kind: "updated",
      keyId: recipient.publicKey.keyId,
      permissionId: "permission-recipient@example.com",
      role: "writer",
    });
  });
});

describe("shared-backup controller adoption", () => {
  it("adopts an owned dataset after the registry is lost", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const stranger = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    await controller(owner, transport, new MemorySharedBackupRegistry())
      .createDataset("tasks", { items: ["owner"] });

    const adopted = await controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    ).adoptDataset("tasks", { requireOwned: true });
    expect(adopted.outcome).toBe("adopted");
    expect(adopted.value.items).toEqual(["owner"]);

    await expect(
      controller(stranger, transport, new MemorySharedBackupRegistry())
        .adoptDataset("tasks", { requireOwned: true }),
    ).rejects.toThrow("does not own dataset");
  });

  it("adopts an owned dataset after its owner's key was rotated", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const replacement = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const original = controller(owner, transport, new MemorySharedBackupRegistry());
    await original.createDataset("tasks", { items: ["owner"] });
    await original.rotateLocalKey(replacement, ["tasks"]);

    const registry = new MemorySharedBackupRegistry();
    const reinstalled = controller(replacement, transport, registry);
    await expect(
      reinstalled.adoptDataset("tasks", { requireOwned: true }),
    ).resolves.toMatchObject({ outcome: "adopted", value: { items: ["owner"] } });
    // The same pin as on a device that was there from the start.
    expect((await registry.get("tasks"))?.trustedOwnerKeyId).toBe(owner.publicKey.keyId);
    await expect(reinstalled.loadDataset("tasks")).resolves.toMatchObject({ outcome: "loaded" });
  });

  it("deleteDataset removes the file and the local record", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, registry);
    await ownerController.createDataset("tasks", { items: ["owner"] });

    await ownerController.deleteDataset("tasks");

    expect(await ownerController.listDatasets()).toEqual([]);
    expect(await registry.get("tasks")).toBeNull();
  });

  it("trashDataset moves the file to the provider trash and forgets the record", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const ownerController = controller(owner, transport, registry);
    await ownerController.createDataset("tasks", { items: ["owner"] });

    await ownerController.trashDataset("tasks");

    expect(await ownerController.listDatasets()).toEqual([]);
    expect(await registry.get("tasks")).toBeNull();
    expect(transport.trashed.has("dataset-tasks")).toBe(true);
  });

  it.each([
    ["delete", "viewer"],
    ["delete", "writer"],
    ["delete", "admin"],
    ["trash", "viewer"],
    ["trash", "writer"],
    ["trash", "admin"],
  ] as const)(
    "rejects %sDataset by a cryptographic %s",
    async (operation, role) => {
      const owner = await createWebCryptoSharingIdentity();
      const recipient = await createWebCryptoSharingIdentity();
      const transport = new MemorySharingTransport();
      const ownerController = controller(
        owner,
        transport,
        new MemorySharedBackupRegistry(),
      );
      const recipientRegistry = new MemorySharedBackupRegistry();
      const recipientController = controller(
        recipient,
        transport,
        recipientRegistry,
      );
      await ownerController.createDataset("tasks", { items: ["owner"] });
      const invite = await ownerController.inviteParticipantForLink({
        emailAddress: "recipient@example.com",
        requestedGrants: [{ datasetId: "tasks", role }],
      });
      const response = await recipientController.submitKeyResponseFromInvitation(
        invite.invitation,
        invite.files,
      );
      await ownerController.acceptKeyResponseFromPayload({
        invitation: invite.invitation,
        response,
        recipientEmailAddress: "recipient@example.com",
      });

      await expect(
        operation === "delete"
          ? recipientController.deleteDataset("tasks")
          : recipientController.trashDataset("tasks"),
      ).rejects.toMatchObject({ code: "authorization" });

      await expect(transport.readDataset("dataset-tasks")).resolves.toMatchObject({
        datasetId: "tasks",
      });
      await expect(recipientRegistry.get("tasks")).resolves.not.toBeNull();
    },
  );

  it("addDatasetParticipant grants access to a known public key without an exchange", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });

    await ownerController.addDatasetParticipant({
      datasetId: "tasks",
      participant: { publicKey: recipient.publicKey, role: "writer" },
      emailAddress: "recipient@example.com",
    });

    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
    );
    const adopted = await recipientController.adoptDataset("tasks");
    expect(adopted.value.items).toEqual(["owner"]);
    const stored = await transport.readDataset("dataset-tasks");
    const self = sharedBackupParticipant(
      stored.envelope,
      recipient.publicKey.keyId,
    );
    expect(self?.role).toBe("writer");
    // The dataset file was per-email shared on the transport.
    const permissions = transport.permissions.get("dataset-tasks");
    expect(
      [...(permissions?.values() ?? [])].some(
        (permission) => permission.emailAddress === "recipient@example.com",
      ),
    ).toBe(true);
  });

  it("addDatasetParticipant reuses inherited read access for viewers", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });

    await ownerController.addDatasetParticipant({
      datasetId: "tasks",
      participant: { publicKey: recipient.publicKey, role: "viewer" },
      emailAddress: "recipient@example.com",
    });

    expect(transport.permissions.get("dataset-tasks")).toBeUndefined();
    expect(
      sharedBackupParticipant(
        (await transport.readDataset("dataset-tasks")).envelope,
        recipient.publicKey.keyId,
      )?.role,
    ).toBe("viewer");
  });

  it("addDatasetParticipant does not grant a Drive ACL when the signed write fails", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    transport.conflictNextWrite = true;

    await expect(
      ownerController.addDatasetParticipant({
        datasetId: "tasks",
        participant: { publicKey: recipient.publicKey, role: "writer" },
        emailAddress: "recipient@example.com",
      }),
    ).rejects.toThrow(/Conflict/);

    expect(transport.permissions.get("dataset-tasks")).toBeUndefined();
    expect(
      sharedBackupParticipant(
        (await transport.readDataset("dataset-tasks")).envelope,
        recipient.publicKey.keyId,
      ),
    ).toBeNull();
  });

  it("addDatasetParticipant upserts the role when the key is already granted", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    await ownerController.addDatasetParticipant({
      datasetId: "tasks",
      participant: { publicKey: recipient.publicKey, role: "viewer" },
      emailAddress: "recipient@example.com",
    });

    await ownerController.addDatasetParticipant({
      datasetId: "tasks",
      participant: { publicKey: recipient.publicKey, role: "writer" },
      emailAddress: "recipient@example.com",
    });

    const stored = await transport.readDataset("dataset-tasks");
    const granted = sharedBackupParticipant(
      stored.envelope,
      recipient.publicKey.keyId,
    );
    expect(granted?.role).toBe("writer");
    // Exactly one participant entry for the key — upsert, not duplicate.
    expect(
      sharedBackupParticipants(stored.envelope).filter(
        (participant) => participant.keyId === recipient.publicKey.keyId,
      ),
    ).toHaveLength(1);
  });

  it("addDatasetParticipant rejects a non-administering actor", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const stranger = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(
      owner,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await ownerController.createDataset("tasks", { items: ["owner"] });
    await ownerController.addDatasetParticipant({
      datasetId: "tasks",
      participant: { publicKey: recipient.publicKey, role: "viewer" },
      emailAddress: "recipient@example.com",
    });

    const recipientController = controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
    );
    await recipientController.adoptDataset("tasks");
    await expect(
      recipientController.addDatasetParticipant({
        datasetId: "tasks",
        participant: { publicKey: stranger.publicKey, role: "viewer" },
        emailAddress: "stranger@example.com",
      }),
    ).rejects.toThrow(/owner or admin/);
  });

  it("routes create, adopt, load, sync, roles, revocation, and rotation by dataset ID", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const replacement = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const calls = {
      application: emptyCodecCalls(),
      control: emptyCodecCalls(),
    };
    const applicationCodec = routedCodec("application", calls.application);
    const controlCodec = routedCodec("control", calls.control);
    const ownerController = routedController(
      owner,
      transport,
      ownerRegistry,
      applicationCodec,
      controlCodec,
    );

    await ownerController.createDataset(
      codecRoutingFixture.applicationDatasetId,
      codecRoutingFixture.applicationPayload,
    );
    await ownerController.createDataset(
      codecRoutingFixture.controlDatasetId,
      codecRoutingFixture.controlPayload,
    );

    const recoveryRegistry = new MemorySharedBackupRegistry();
    const recoveryController = routedController(
      owner,
      transport,
      recoveryRegistry,
      applicationCodec,
      controlCodec,
    );
    await recoveryController.adoptDataset(codecRoutingFixture.applicationDatasetId, {
      requireOwned: true,
    });
    await recoveryController.adoptDataset(codecRoutingFixture.controlDatasetId, {
      requireOwned: true,
    });
    await recoveryController.loadDataset(codecRoutingFixture.controlDatasetId);
    await recoveryController.syncDataset(
      codecRoutingFixture.controlDatasetId,
      localStore(codecRoutingFixture.updatedControlPayload),
    );
    await recoveryController.addDatasetParticipant({
      datasetId: codecRoutingFixture.controlDatasetId,
      participant: { publicKey: recipient.publicKey, role: "viewer" },
      emailAddress: "recipient@example.test",
    });
    await recoveryController.setDatasetRole({
      datasetId: codecRoutingFixture.controlDatasetId,
      keyId: recipient.publicKey.keyId,
      role: "writer",
      emailAddress: "recipient@example.test",
    });
    await recoveryController.revokeDatasetKey({
      datasetId: codecRoutingFixture.controlDatasetId,
      keyId: recipient.publicKey.keyId,
      emailAddress: "recipient@example.test",
    });
    await expect(
      recoveryController.rotateLocalKey(replacement, [
        codecRoutingFixture.controlDatasetId,
      ]),
    ).resolves.toMatchObject([
      { datasetId: codecRoutingFixture.controlDatasetId, status: "rotated" },
    ]);

    expect(calls.application.serialize).toBeGreaterThan(0);
    expect(calls.application.parse).toBeGreaterThan(0);
    expect(calls.control.serialize).toBeGreaterThan(0);
    expect(calls.control.parse).toBeGreaterThan(0);
    expect(calls.control.merge).toBeGreaterThan(0);
    expect(calls.control.fingerprint).toBeGreaterThan(0);
  });

  it("leaves the remote file and verified head unchanged when an override codec rejects", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const applicationCodec = routedCodec("application", emptyCodecCalls());
    const controlCodec = routedCodec("control", emptyCodecCalls());
    const sharing = routedController(
      owner,
      transport,
      registry,
      applicationCodec,
      controlCodec,
    );
    await sharing.createDataset(
      codecRoutingFixture.controlDatasetId,
      codecRoutingFixture.controlPayload,
    );
    const beforeRemote = await transport.readDataset(
      `dataset-${codecRoutingFixture.controlDatasetId}`,
    );
    const beforeHead = await registry.get(codecRoutingFixture.controlDatasetId);
    const rejecting = routedController(
      owner,
      transport,
      registry,
      applicationCodec,
      {
        ...controlCodec,
        parse: () => {
          throw new TypeError("Sentinel control codec rejected the payload.");
        },
      },
    );

    await expect(
      rejecting.syncDataset(
        codecRoutingFixture.controlDatasetId,
        localStore(codecRoutingFixture.updatedControlPayload),
      ),
    ).rejects.toMatchObject({ code: "serialization" });
    await expect(
      transport.readDataset(`dataset-${codecRoutingFixture.controlDatasetId}`),
    ).resolves.toEqual(beforeRemote);
    await expect(registry.get(codecRoutingFixture.controlDatasetId)).resolves.toEqual(
      beforeHead,
    );
  });

  it("rereads and merges a divergent control head with the same selected codec", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const applicationCalls = emptyCodecCalls();
    const controlCalls = emptyCodecCalls();
    const applicationCodec = routedCodec("application", applicationCalls);
    const controlCodec = routedCodec("control", controlCalls);
    const sharing = routedController(
      owner,
      transport,
      registry,
      applicationCodec,
      controlCodec,
      async () => "merge",
    );
    await sharing.createDataset(
      codecRoutingFixture.controlDatasetId,
      codecRoutingFixture.controlPayload,
    );
    const genesis = await transport.readDataset(
      `dataset-${codecRoutingFixture.controlDatasetId}`,
    );
    await sharing.syncDataset(
      codecRoutingFixture.controlDatasetId,
      localStore(codecRoutingFixture.updatedControlPayload),
    );
    const branch = await createSharedBackupEnvelopeV1(
      codecRoutingFixture.branchControlPayload,
      controlCodec,
      owner,
      {
        appId: "fixture-app",
        backupId: codecRoutingFixture.controlDatasetId,
        participants: [{ publicKey: owner.publicKey, role: "owner" }],
        previous: genesis.envelope,
        revisionId: "control-remote-branch",
      },
    );
    const current = await transport.readDataset(
      `dataset-${codecRoutingFixture.controlDatasetId}`,
    );
    transport.datasets.set(`dataset-${codecRoutingFixture.controlDatasetId}`, {
      ...current,
      envelope: branch,
      version: '"control-fork"',
    });

    await expect(
      sharing.syncDataset(
        codecRoutingFixture.controlDatasetId,
        localStore(codecRoutingFixture.updatedControlPayload),
      ),
    ).resolves.toMatchObject({
      outcome: "updated",
      value: {
        kind: "control",
        entries: [
          "member:owner",
          "migration:remote-branch",
          "migration:split-profile",
        ],
      },
    });
    expect(applicationCalls).toEqual(emptyCodecCalls());
    expect(controlCalls.parse).toBeGreaterThan(0);
    expect(controlCalls.merge).toBeGreaterThan(0);
    expect(controlCalls.fingerprint).toBeGreaterThan(0);
    expect(controlCalls.serialize).toBeGreaterThan(0);
  });
});

function emptyCodecCalls(): CodecCalls {
  return { serialize: 0, parse: 0, merge: 0, fingerprint: 0 };
}

function routedCodec(
  expectedKind: RoutedPayload["kind"],
  calls: CodecCalls,
): SharedBackupControllerCodec<RoutedPayload> {
  const assertKind = (value: RoutedPayload): RoutedPayload => {
    if (value.kind !== expectedKind) {
      throw new TypeError(
        `${expectedKind} codec received ${value.kind} payload.`,
      );
    }
    return structuredClone(value);
  };
  return {
    serialize: (value) => {
      calls.serialize += 1;
      return assertKind(value);
    },
    parse: (value) => {
      calls.parse += 1;
      return assertKind(value as RoutedPayload);
    },
    merge: (local, remote) => {
      calls.merge += 1;
      assertKind(local);
      assertKind(remote);
      if (expectedKind === "application") {
        return {
          kind: expectedKind,
          items: [...new Set([...(remote.items ?? []), ...(local.items ?? [])])],
        };
      }
      return {
        kind: expectedKind,
        entries: [
          ...new Set([...(remote.entries ?? []), ...(local.entries ?? [])]),
        ],
      };
    },
    fingerprint: (value) => {
      calls.fingerprint += 1;
      return JSON.stringify(assertKind(value));
    },
  };
}

function routedController(
  identity: WebCryptoSharingIdentity,
  transport: SharedBackupTransport,
  registry: MemorySharedBackupRegistry,
  applicationCodec: SharedBackupControllerCodec<RoutedPayload>,
  controlCodec: SharedBackupControllerCodec<RoutedPayload>,
  resolveFork?: () => Promise<"merge" | "reject">,
) {
  return createSharedBackupController({
    appId: "fixture-app",
    codec: applicationCodec,
    codecForDataset: (datasetId) =>
      datasetId === codecRoutingFixture.controlDatasetId
        ? controlCodec
        : undefined,
    identity: async () => identity,
    transport,
    registry,
    now: () => new Date("2026-07-17T00:00:00.000Z"),
    randomUUID: incrementingUuid(),
    ...(resolveFork ? { resolveFork } : {}),
  });
}

describe("shared-backup controller participant keys", () => {
  async function vault() {
    const owner = await createWebCryptoSharingIdentity();
    const viewer = await createWebCryptoSharingIdentity();
    const writer = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const ownerController = controller(owner, transport, new MemorySharedBackupRegistry());
    await ownerController.createDataset("vault", { items: ["owner"] });
    for (const [identity, role, email] of [
      [viewer, "viewer", "viewer@example.com"],
      [writer, "writer", "writer@example.com"],
    ] as const) {
      await ownerController.addDatasetParticipant({
        datasetId: "vault",
        participant: { publicKey: identity.publicKey, role },
        emailAddress: email,
      });
    }
    const viewerController = controller(viewer, transport, new MemorySharedBackupRegistry());
    const writerController = controller(writer, transport, new MemorySharedBackupRegistry());
    await viewerController.adoptDataset("vault");
    await writerController.adoptDataset("vault");
    return { owner, viewer, writer, transport, ownerController, viewerController, writerController };
  }

  async function recoveryFor(principal: WebCryptoSharingIdentity) {
    const code = await generateSharingRecoveryCode();
    const recovery = await createSharingRecoveryKeyV1({ appId: "fixture-app", code });
    const addition = await createParticipantKeyAdditionV1({
      appId: "fixture-app",
      principalKeyId: principal.publicKey.keyId,
      authorizer: principal,
      key: recovery.identity,
      purpose: "recovery",
      sealedPrivateKeys: recovery.sealedPrivateKeys,
    });
    return { code, identity: recovery.identity, addition };
  }

  it("is off until an owner or admin turns it on", async () => {
    const { ownerController, writerController, viewer } = await vault();
    const recovery = await recoveryFor(viewer);
    await expect(
      writerController.addParticipantKeys({ datasetId: "vault", additions: [recovery.addition] }),
    ).rejects.toMatchObject({ code: "state" });
    await expect(
      writerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: true }),
    ).rejects.toMatchObject({ code: "authorization" });
    await ownerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: true });
    await expect(ownerController.getDatasetParticipantKeys("vault")).resolves.toEqual({
      enabled: true,
      keys: [],
    });
  });

  it("recovers a viewer on a fresh device, with a writer carrying each step", async () => {
    const { ownerController, viewerController, writerController, viewer, transport } =
      await vault();
    await ownerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: true });
    const recovery = await recoveryFor(viewer);
    // A viewer cannot write, even to add its own key; a writer carries it.
    await expect(
      viewerController.addParticipantKeys({ datasetId: "vault", additions: [recovery.addition] }),
    ).rejects.toMatchObject({ code: "authorization" });
    await writerController.addParticipantKeys({
      datasetId: "vault",
      additions: [recovery.addition],
    });
    await expect(
      viewerController.participantKeyCoverage({
        keyId: recovery.addition.keyId,
        datasetIds: ["vault"],
      }),
    ).resolves.toEqual([{ datasetId: "vault", policyEnabled: true, protected: true }]);

    // Passkey lost. A fresh device has nothing registered, only the code.
    const replacement = await createWebCryptoSharingIdentity();
    const freshDevice = controller(replacement, transport, new MemorySharedBackupRegistry());
    const opened = await freshDevice.openRecoveryKey({ datasetId: "vault", code: recovery.code });
    const rotation = await createAuthorizedKeyRotationV1({
      appId: "fixture-app",
      fromKeyId: viewer.publicKey.keyId,
      authorizer: opened.identity,
      replacement,
    });
    // A viewer's recovery key cannot write either; the writer carries the rotation.
    await expect(
      freshDevice.rotateWithAdditionalKey({
        datasetId: "vault",
        rotation,
        recovery: { replacement, key: opened.identity },
      }),
    ).rejects.toMatchObject({ code: "authorization" });
    await writerController.rotateWithAdditionalKey({ datasetId: "vault", rotation });

    await freshDevice.adoptDataset("vault");
    await expect(freshDevice.loadDataset("vault")).resolves.toMatchObject({
      value: { items: ["owner"] },
    });
    const participants = await ownerController.getDatasetParticipants("vault");
    expect(participants.participants.some((p) => p.keyId === viewer.publicKey.keyId)).toBe(false);
  });

  it("recovers a writer alone on a fresh device", async () => {
    const { ownerController, writerController, writer, transport } = await vault();
    await ownerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: true });
    const recovery = await recoveryFor(writer);
    await writerController.addParticipantKeys({
      datasetId: "vault",
      additions: [recovery.addition],
    });

    const replacement = await createWebCryptoSharingIdentity();
    const freshDevice = controller(replacement, transport, new MemorySharedBackupRegistry());
    const opened = await freshDevice.openRecoveryKey({ datasetId: "vault", code: recovery.code });
    const rotation = await createAuthorizedKeyRotationV1({
      appId: "fixture-app",
      fromKeyId: writer.publicKey.keyId,
      authorizer: opened.identity,
      replacement,
    });
    await freshDevice.rotateWithAdditionalKey({
      datasetId: "vault",
      rotation,
      recovery: { replacement, key: opened.identity },
    });
    // Registered by the rotation, and writable as the replacement key.
    await expect(
      freshDevice.syncDataset("vault", {
        read: () => ({ items: ["owner", "recovered"] }),
        apply: (merged) => merged,
      }),
    ).resolves.toMatchObject({ outcome: "updated" });
    // The recovery key moved to the new primary and still protects the dataset.
    await expect(ownerController.getDatasetParticipantKeys("vault")).resolves.toMatchObject({
      keys: [{ keyId: recovery.addition.keyId, principalKeyId: replacement.publicKey.keyId }],
    });
  });

  it("removes a participant's own key, and removes every key when turned off", async () => {
    const { ownerController, writerController, viewer, writer } = await vault();
    await ownerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: true });
    const viewerRecovery = await recoveryFor(viewer);
    const writerRecovery = await recoveryFor(writer);
    await writerController.addParticipantKeys({
      datasetId: "vault",
      additions: [viewerRecovery.addition, writerRecovery.addition],
    });
    const removal = await createParticipantKeyRemovalV1({
      appId: "fixture-app",
      authorizer: viewer,
      key: viewerRecovery.addition,
    });
    await writerController.removeParticipantKeys({ datasetId: "vault", removals: [removal] });
    await expect(ownerController.getDatasetParticipantKeys("vault")).resolves.toMatchObject({
      keys: [{ keyId: writerRecovery.addition.keyId }],
    });
    await ownerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: false });
    await expect(ownerController.getDatasetParticipantKeys("vault")).resolves.toEqual({
      enabled: false,
      keys: [],
    });
  });

  describe("replication from the control dataset", () => {
    /** A control dataset where the viewer is a writer, as a profile's control dataset is. */
    async function profile() {
      const setup = await vault();
      const { ownerController, viewerController, writerController, viewer, writer } = setup;
      await ownerController.createDataset("control", { items: ["control"] });
      for (const [identity, email] of [
        [viewer, "viewer@example.com"],
        [writer, "writer@example.com"],
      ] as const) {
        await ownerController.addDatasetParticipant({
          datasetId: "control",
          participant: { publicKey: identity.publicKey, role: "writer" },
          emailAddress: email,
        });
      }
      await viewerController.adoptDataset("control");
      await writerController.adoptDataset("control");
      for (const datasetId of ["control", "vault"]) {
        await ownerController.setParticipantKeysPolicy({ datasetId, enabled: true });
      }
      return setup;
    }

    it("carries a viewer's own key into data it can only view, once", async () => {
      const { viewerController, writerController, ownerController, viewer } = await profile();
      const recovery = await recoveryFor(viewer);
      // The viewer writes the control dataset itself; no one has to carry it there.
      await viewerController.addParticipantKeys({
        datasetId: "control",
        additions: [recovery.addition],
      });
      await expect(
        writerController.replicateParticipantKeys({ sourceDatasetId: "control", datasetIds: ["vault"] }),
      ).resolves.toEqual([
        { datasetId: "vault", status: "updated", applied: { additions: 1, removals: 0, rotations: 0 } },
      ]);
      await expect(ownerController.getDatasetParticipantKeys("vault")).resolves.toMatchObject({
        keys: [{ keyId: recovery.addition.keyId }],
      });
      await expect(
        writerController.replicateParticipantKeys({ sourceDatasetId: "control", datasetIds: ["vault"] }),
      ).resolves.toMatchObject([{ datasetId: "vault", status: "unchanged" }]);
    });

    it("carries a viewer's recovery and later removal into data it can only view", async () => {
      const { viewerController, writerController, ownerController, viewer, transport } =
        await profile();
      const recovery = await recoveryFor(viewer);
      await viewerController.addParticipantKeys({ datasetId: "control", additions: [recovery.addition] });
      await writerController.replicateParticipantKeys({ sourceDatasetId: "control", datasetIds: ["vault"] });

      // Passkey lost. On a fresh device the viewer recovers the control dataset
      // alone, because it is a writer there.
      const replacement = await createWebCryptoSharingIdentity();
      const freshDevice = controller(replacement, transport, new MemorySharedBackupRegistry());
      const opened = await freshDevice.openRecoveryKey({ datasetId: "control", code: recovery.code });
      await freshDevice.rotateWithAdditionalKey({
        datasetId: "control",
        rotation: await createAuthorizedKeyRotationV1({
          appId: "fixture-app",
          fromKeyId: viewer.publicKey.keyId,
          authorizer: opened.identity,
          replacement,
        }),
        recovery: { replacement, key: opened.identity },
      });
      await expect(
        writerController.replicateParticipantKeys({ sourceDatasetId: "control", datasetIds: ["vault"] }),
      ).resolves.toMatchObject([{ status: "updated", applied: { rotations: 1 } }]);
      await freshDevice.adoptDataset("vault");
      await expect(freshDevice.loadDataset("vault")).resolves.toMatchObject({
        value: { items: ["owner"] },
      });

      // The replacement key later retires the recovery key the same way.
      await freshDevice.removeParticipantKeys({
        datasetId: "control",
        removals: [
          await createParticipantKeyRemovalV1({
            appId: "fixture-app",
            authorizer: replacement,
            key: recovery.addition,
          }),
        ],
      });
      await expect(
        writerController.replicateParticipantKeys({ sourceDatasetId: "control", datasetIds: ["vault"] }),
      ).resolves.toMatchObject([{ status: "updated", applied: { removals: 1 } }]);
      await expect(ownerController.getDatasetParticipantKeys("vault")).resolves.toMatchObject({
        keys: [],
      });
    });

    it("leaves a dataset whose owner has not enabled participant keys", async () => {
      const { viewerController, writerController, ownerController, viewer } = await profile();
      await ownerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: false });
      const recovery = await recoveryFor(viewer);
      await viewerController.addParticipantKeys({ datasetId: "control", additions: [recovery.addition] });
      await expect(
        writerController.replicateParticipantKeys({ sourceDatasetId: "control", datasetIds: ["vault"] }),
      ).resolves.toMatchObject([{ datasetId: "vault", status: "policy-disabled" }]);
    });
  });

  it("drops a participant's keys when the participant is revoked", async () => {
    const { ownerController, writerController, viewer } = await vault();
    await ownerController.setParticipantKeysPolicy({ datasetId: "vault", enabled: true });
    const recovery = await recoveryFor(viewer);
    await writerController.addParticipantKeys({
      datasetId: "vault",
      additions: [recovery.addition],
    });
    await ownerController.revokeDatasetKey({
      datasetId: "vault",
      keyId: viewer.publicKey.keyId,
      emailAddress: "viewer@example.com",
    });
    await expect(ownerController.getDatasetParticipantKeys("vault")).resolves.toEqual({
      enabled: true,
      keys: [],
    });
  });
});

describe("shared-backup controller access protections", () => {
  /**
   * What a participant holding an older copy can build with the public API: the
   * current revision's lineage over the older copy's access history. Every
   * signature and hash in it is valid.
   */
  async function rewindAccess(
    author: WebCryptoSharingIdentity,
    older: SharedBackupEnvelopeV1,
    current: SharedBackupEnvelopeV1,
  ): Promise<SharedBackupEnvelopeV1> {
    const base = { appId: "fixture-app", backupId: "tasks" };
    const participants = sharedBackupParticipants(older).map(
      ({ role, accepted, ...publicKey }) => ({
        publicKey,
        role,
        ...(accepted ? { accepted } : {}),
      }),
    );
    const parent = await createSharedBackupEnvelopeV1(
      { items: ["owner"] },
      codec,
      author,
      { ...base, participants, previous: older, revisionId: current.revisionId },
    );
    return createSharedBackupEnvelopeV1({ items: ["owner"] }, codec, author, {
      ...base,
      participants,
      previous: parent,
    });
  }

  async function demotedAdmin() {
    const owner = await createWebCryptoSharingIdentity();
    const member = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const registry = new MemorySharedBackupRegistry();
    const sharing = controller(owner, transport, registry, {
      resolveFork: async () => "merge",
    });
    await sharing.createDataset("tasks", { items: ["owner"] });
    await sharing.addDatasetParticipant({
      datasetId: "tasks",
      participant: { publicKey: member.publicKey, role: "admin" },
      emailAddress: "member@example.com",
    });
    const read = async () => (await transport.readDataset("dataset-tasks")).envelope;
    const asAdmin = await read();
    await sharing.setDatasetRole({
      datasetId: "tasks",
      keyId: member.publicKey.keyId,
      role: "writer",
      emailAddress: "member@example.com",
    });
    const replaceFile = async (envelope: SharedBackupEnvelopeV1) => {
      await transport.writeDataset(await transport.readDataset("dataset-tasks"), envelope);
    };
    return { owner, member, transport, registry, sharing, asAdmin, read, replaceFile };
  }

  it("refuses an older access history on a newer revision, even when forks merge", async () => {
    const { member, registry, sharing, asAdmin, read, replaceFile } = await demotedAdmin();
    const pinned = await registry.get("tasks");
    const forged = await rewindAccess(member, asAdmin, await read());
    expect(sharedBackupParticipant(forged, member.publicKey.keyId)?.role).toBe("admin");
    await replaceFile(forged);

    const store = localStore<Payload>({ items: ["owner", "private edit"] });
    await expect(sharing.syncDataset("tasks", store)).rejects.toMatchObject({
      code: "conflict",
      message: expect.stringContaining("access history") as string,
    });
    await expect(sharing.loadDataset("tasks")).rejects.toMatchObject({ code: "conflict" });
    await expect(sharing.adoptDataset("tasks")).rejects.toMatchObject({ code: "conflict" });
    // Nothing was written, merged, or remembered.
    expect(store.reads).toBe(0);
    expect((await read()).revisionId).toBe(forged.revisionId);
    expect(await registry.get("tasks")).toEqual(pinned);
  });

  it("lets a person accept a rewritten access history deliberately", async () => {
    const { member, sharing, asAdmin, read, replaceFile } = await demotedAdmin();
    await replaceFile(await rewindAccess(member, asAdmin, await read()));

    await sharing.adoptDataset("tasks", { acceptRewrittenAccessHistory: true });
    await sharing.setDatasetRole({
      datasetId: "tasks",
      keyId: member.publicKey.keyId,
      role: "viewer",
      emailAddress: "member@example.com",
    });
    await expect(sharing.loadDataset("tasks")).resolves.toMatchObject({ outcome: "loaded" });
  });

  it("opens records saved before the pin existed, then pins them", async () => {
    const { registry, sharing } = await demotedAdmin();
    const record = await registry.get("tasks");
    if (!record) throw new Error("The dataset has no registry record.");
    const { accessHistoryPin, ...saved } = record;
    await registry.set(saved);

    await expect(
      sharing.syncDataset("tasks", localStore<Payload>({ items: ["owner", "more"] })),
    ).resolves.toMatchObject({ outcome: "updated" });
    expect((await registry.get("tasks"))?.accessHistoryPin).toEqual(accessHistoryPin);
  });

  it("grants nothing from an invitation its issuer had no right to make", async () => {
    const { owner, member, transport, sharing, read } = await demotedAdmin();
    const friend = await createWebCryptoSharingIdentity();
    const requestedGrants = [{ datasetId: "tasks", role: "admin" as const }];
    const invitation = await createSharingInvitationV1(
      member,
      {
        appId: "fixture-app",
        appFolderId: "app-folder",
        recipientDrivePermissionId: "permission-friend",
        requestedGrants,
        trustedOwnerKeyId: owner.publicKey.keyId,
      },
    );
    const submitted = await controller(
      friend,
      transport,
      new MemorySharedBackupRegistry(),
    ).submitKeyResponse(await transport.createInvitation(invitation));
    const before = await read();

    const response = transport.responses.get(submitted.responseFileId);
    if (!response) throw new Error("The response was not stored.");
    const attempts = [
      await sharing.acceptKeyResponse({
        invitation: await transport.readInvitation(`invitation-${invitation.exchangeId}`),
        responseFileId: submitted.responseFileId,
        recipientEmailAddress: "friend@example.com",
      }),
      await sharing.acceptKeyResponseFromPayload({
        invitation,
        response,
        recipientEmailAddress: "friend@example.com",
      }),
    ];
    for (const results of attempts) {
      expect(results).toMatchObject([
        { datasetId: "tasks", status: "failed", error: { code: "authorization" } },
      ]);
    }
    expect((await read()).revisionId).toBe(before.revisionId);
    expect(
      await transport.listDatasetPermissions("dataset-tasks"),
    ).not.toContainEqual(expect.objectContaining({ emailAddress: "friend@example.com" }));
  });

  it("keeps a bound key response until its grants have landed", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new MemorySharingTransport();
    const sharing = controller(owner, transport, new MemorySharedBackupRegistry(), {
      requireAccountBinding: true,
      verifyAccountBinding: async () => ({ subject: "google-subject" }),
    });
    await sharing.createDataset("tasks", { items: ["owner"] });
    const invited = await sharing.inviteParticipant({
      emailAddress: "recipient@example.com",
      requestedGrants: [{ datasetId: "tasks", role: "writer" }],
    });
    const { responseFileId } = await controller(
      recipient,
      transport,
      new MemorySharedBackupRegistry(),
      { createAccountBinding: async () => fixtureAccountBinding() },
    ).submitKeyResponse(invited.invitationFileId);
    const accept = () =>
      sharing.acceptKeyResponse({
        invitation: invited.invitation,
        responseFileId,
        recipientEmailAddress: "recipient@example.com",
      });

    transport.conflictNextWrite = true;
    await expect(accept()).resolves.toMatchObject([{ status: "failed" }]);
    expect(transport.responses.has(responseFileId)).toBe(true);
    await expect(accept()).resolves.toMatchObject([{ status: "accepted" }]);
    expect(transport.responses.has(responseFileId)).toBe(false);
  });
});

function controller(
  identity: WebCryptoSharingIdentity,
  transport: SharedBackupTransport,
  registry: MemorySharedBackupRegistry,
  overrides: Partial<
    Parameters<typeof createSharedBackupController<Payload>>[0]
  > = {},
) {
  return createSharedBackupController({
    appId: "fixture-app",
    codec,
    identity: async () => identity,
    transport,
    registry,
    now: () => new Date("2026-07-01T12:00:00.000Z"),
    randomUUID: incrementingUuid(),
    ...overrides,
  });
}

function incrementingUuid(): () => string {
  return () => `generated-${++uuidCount}`;
}

let uuidCount = 0;

function fixtureAccountBinding(): SharingAccountBindingV1 {
  return {
    schemaVersion: 1,
    kind: "sync-kit-sharing-account-binding",
    challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    googleIdToken: "fixture.jwt.token",
    passkey: {
      credentialId: "Y3JlZGVudGlhbC0x",
      credentialPublicKey: { kty: "EC", crv: "P-256", x: "x", y: "y" },
      authenticatorData: "AQ",
      clientDataJSON: "AQ",
      signature: "AQ",
    },
  };
}

class MemorySharingTransport implements SharedBackupTransport {
  readonly storage: SharedBackupStorage = {
    appFolderId: "app-folder",
    exchangesFolderId: "exchanges-folder",
  };
  readonly datasets = new Map<string, VersionedSharedDataset>();
  readonly invitations = new Map<string, SharingInvitationV1>();
  readonly responses = new Map<string, SharingPublicKeyResponseV1>();
  readonly permissions = new Map<
    string,
    Map<
      string,
      {
        role: "reader" | "writer";
        emailAddress?: string;
        inherited: boolean;
      }
    >
  >();
  conflictNextWrite = false;
  readonly requestedOwnership = new Set<string>();
  readonly acceptedOwnership = new Set<string>();
  readonly writerSharingEnabled = new Set<string>();
  lastInviteEmailMessage: string | undefined;
  private counter = 0;

  async ensureStorage(): Promise<SharedBackupStorage> {
    return this.storage;
  }

  async listDatasets(): Promise<SharedDatasetFile[]> {
    return [...this.datasets.values()].map(
      ({ datasetId, fileId, name, canEdit }) => ({
        datasetId,
        fileId,
        name,
        ...(canEdit === undefined ? {} : { canEdit }),
      }),
    );
  }

  async readDataset(fileId: string): Promise<VersionedSharedDataset> {
    const stored = this.datasets.get(fileId);
    if (!stored) throw new Error(`Missing ${fileId}`);
    return structuredClone(stored);
  }

  async createDataset(
    datasetId: string,
    envelope: SharedBackupEnvelopeV1,
  ): Promise<VersionedSharedDataset> {
    const fileId = `dataset-${datasetId}`;
    const stored = {
      datasetId,
      fileId,
      name: `${datasetId}.sync-kit.json`,
      canEdit: true,
      envelope: structuredClone(envelope),
      version: `"${++this.counter}"`,
    };
    this.datasets.set(fileId, stored);
    return structuredClone(stored);
  }

  async deleteDataset(fileId: string): Promise<void> {
    this.datasets.delete(fileId);
  }

  readonly trashed = new Set<string>();
  async trashDataset(fileId: string): Promise<void> {
    this.datasets.delete(fileId);
    this.trashed.add(fileId);
  }

  async writeDataset(
    current: VersionedSharedDataset,
    envelope: SharedBackupEnvelopeV1,
  ): Promise<VersionedSharedDataset> {
    const actual = this.datasets.get(current.fileId);
    if (
      this.conflictNextWrite ||
      actual?.version !== current.version
    ) {
      this.conflictNextWrite = false;
      throw Object.assign(new Error("Conflict"), { code: "conflict" });
    }
    const updated = {
      ...actual,
      envelope: structuredClone(envelope),
      version: `"${++this.counter}"`,
    };
    this.datasets.set(current.fileId, updated);
    return structuredClone(updated);
  }

  async grantExchangeAccess(
    emailAddress: string,
    options: {
      sendNotificationEmail?: boolean;
      emailMessage?: string;
    } = {},
  ): Promise<{ drivePermissionId: string; appFolderId: string }> {
    this.lastInviteEmailMessage = options.emailMessage;
    return {
      drivePermissionId: `permission-${emailAddress}`,
      appFolderId: this.storage.appFolderId,
    };
  }

  async createInvitation(invitation: SharingInvitationV1): Promise<string> {
    const fileId = `invitation-${invitation.exchangeId}`;
    this.invitations.set(fileId, structuredClone(invitation));
    return fileId;
  }

  async createKeyResponse(
    response: SharingPublicKeyResponseV1,
  ): Promise<string> {
    const fileId = `response-${response.exchangeId}`;
    this.responses.set(fileId, structuredClone(response));
    return fileId;
  }

  async listExchanges(
    options: {
      exchangeId?: string;
      kind?: SharedExchangeFile["kind"];
    } = {},
  ): Promise<SharedExchangeFile[]> {
    return [
      ...[...this.invitations.entries()].map(([fileId, invitation]) => ({
        fileId,
        exchangeId: invitation.exchangeId,
        kind: "invitation" as const,
      })),
      ...[...this.responses.entries()].map(([fileId, response]) => ({
        fileId,
        exchangeId: response.exchangeId,
        kind: "key-response" as const,
        keyId: response.keyId,
      })),
    ].filter((file) => {
      if (options.exchangeId && file.exchangeId !== options.exchangeId) {
        return false;
      }
      if (options.kind && file.kind !== options.kind) return false;
      return true;
    });
  }

  async readInvitation(fileId: string): Promise<SharingInvitationV1> {
    const invitation = this.invitations.get(fileId);
    if (!invitation) throw new Error(`Missing ${fileId}`);
    return structuredClone(invitation);
  }

  async readKeyResponse(
    fileId: string,
    expectedDrivePermissionId: string,
  ): Promise<SharedKeyResponseFile> {
    const response = this.responses.get(fileId);
    if (!response) throw new Error(`Missing ${fileId}`);
    return {
      fileId,
      response: structuredClone(response),
      ownerPermissionId: expectedDrivePermissionId,
    };
  }

  async deleteExchange(fileId: string): Promise<void> {
    this.invitations.delete(fileId);
    this.responses.delete(fileId);
  }

  async setDatasetPermission(
    fileId: string,
    emailAddress: string,
    role: Exclude<SharingRole, "owner">,
    options: {
      existingDirectPermissionId?: string;
      hasInheritedReadAccess?: boolean;
    } = {},
  ): Promise<SharedDatasetPermission> {
    if (
      !options.existingDirectPermissionId &&
      role === "viewer" &&
      options.hasInheritedReadAccess
    ) {
      return { role: "reader" };
    }
    const permissionId =
      options.existingDirectPermissionId ??
      `permission-${emailAddress}`;
    const driveRole = role === "viewer" ? "reader" : "writer";
    const filePermissions =
      this.permissions.get(fileId) ?? new Map<string, {
        role: "reader" | "writer";
        emailAddress?: string;
        inherited: boolean;
      }>();
    filePermissions.set(permissionId, {
      role: driveRole,
      emailAddress,
      inherited: false,
    });
    this.permissions.set(fileId, filePermissions);
    return {
      permissionId,
      role: driveRole,
    };
  }

  async listDatasetPermissions(fileId: string) {
    const filePermissions = this.permissions.get(fileId);
    if (!filePermissions) return [];
    return [...filePermissions.entries()].map(([permissionId, permission]) => ({
      permissionId,
      role: permission.role,
      ...(permission.emailAddress
        ? { emailAddress: permission.emailAddress }
        : {}),
      inherited: permission.inherited,
    }));
  }

  async requestOwnershipTransfer(
    fileId: string,
    _permissionId: string,
  ): Promise<void> {
    this.requestedOwnership.add(fileId);
  }

  async acceptOwnershipTransfer(
    fileId: string,
    _permissionId: string,
  ): Promise<void> {
    if (!this.requestedOwnership.has(fileId)) {
      throw new Error(`Ownership was not requested for ${fileId}`);
    }
    this.acceptedOwnership.add(fileId);
  }

  async ownershipTransferState(
    fileId: string,
    _permissionId: string,
  ): Promise<"pending" | "owner" | "other"> {
    if (this.acceptedOwnership.has(fileId)) return "owner";
    if (this.requestedOwnership.has(fileId)) return "pending";
    return "other";
  }

  async setWritersCanShare(fileId: string, enabled: boolean): Promise<void> {
    if (enabled) this.writerSharingEnabled.add(fileId);
    else this.writerSharingEnabled.delete(fileId);
  }

  async listDatasetHeads() {
    return [...this.datasets.values()].map(
      ({ datasetId, fileId, version }) => ({
        datasetId,
        fileId,
        version,
        etag: version,
      }),
    );
  }

  async removeDatasetPermission(
    fileId: string,
    permissionId: string,
  ): Promise<void> {
    this.permissions.get(fileId)?.delete(permissionId);
  }
}
