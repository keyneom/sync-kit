import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { SyncKitError } from "../src/core/errors.js";
import {
  createSharingControlCodec,
  createSharingControlDataset,
  verifySharingControlStateV1,
  type SharingControlDatasetOptions,
  type SharingControlEventV1,
  type SharingControlStateV1,
} from "../src/sharing/control.js";
import {
  createSharedBackupController,
  MemorySharedBackupRegistry,
  type SharedBackupControllerCodec,
} from "../src/sharing/controller.js";
import type {
  SharedBackupEnvelopeV1,
  SharingInvitationV1,
  SharingPublicKeyV1,
} from "../src/sharing/index.js";
import type {
  SharedBackupStorage,
  SharedBackupTransport,
  SharedDatasetDrivePermission,
  SharedDatasetFile,
  SharedDatasetPermission,
  SharedExchangeFile,
  SharedKeyResponseFile,
  VersionedSharedDataset,
} from "../src/sharing/transport.js";
import {
  createWebCryptoSharingIdentity,
  type WebCryptoSharingIdentity,
} from "../src/sharing/web-crypto.js";

type Payload = { items: string[] };

const CONTROL_DATASET_ID = "profile-control";
const payloadCodec: SharedBackupControllerCodec<Payload> = {
  serialize: (value) => value,
  parse: (value) => {
    const candidate = value as Partial<Payload>;
    if (!Array.isArray(candidate.items) || !candidate.items.every((item) => typeof item === "string")) {
      throw new TypeError("Invalid payload.");
    }
    return { items: candidate.items };
  },
  merge: (local, remote) => ({ items: [...new Set([...remote.items, ...local.items])] }),
  fingerprint: (value) => JSON.stringify(value.items),
};

describe("sharing control dataset", () => {
  it("matches the fixed Kotlin merge and UTF-16 ordering vector", () => {
    const fixture = JSON.parse(readFileSync(
      new URL("../fixtures/sharing-v1/control-merge.json", import.meta.url),
      "utf8",
    )) as { local: SharingControlStateV1; remote: SharingControlStateV1; expectedEventIds: string[] };
    expect(createSharingControlCodec().merge(fixture.local, fixture.remote).events.map((event) => event.eventId))
      .toEqual(fixture.expectedEventIds);
  });

  it("normalizes set-like migration arrays before signing", async () => {
    const fixture = JSON.parse(readFileSync(
      new URL("../fixtures/sharing-v1/control-signing-normalization.json", import.meta.url),
      "utf8",
    )) as {
      sourceDatasetIds: string[];
      targetFileIds: string[];
      expectedSourceDatasetIds: string[];
      expectedTargetFileIds: string[];
    };
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new ControlTransport();
    const registry = new MemorySharedBackupRegistry();
    const codec = createSharingControlCodec();
    const control = controlDataset(owner, transport, registry, codec, "normalization");
    await control.create();
    await control.addMember({ publicKey: recipient.publicKey });

    await control.announceMigration({
      migrationId: "normalize-before-signing",
      sourceDatasetIds: fixture.sourceDatasetIds,
      targets: fixture.targetFileIds.map((fileId, index) => ({
        datasetId: `target-${index}`,
        fileId,
      })),
      requiredAcks: [{
        keyId: recipient.publicKey.keyId,
        targetFileIds: fixture.targetFileIds,
      }],
      mode: "hard-cutover",
    });

    const migration = (await control.read()).migrations.get("normalize-before-signing");
    expect(migration?.sourceDatasetIds).toEqual(fixture.expectedSourceDatasetIds);
    expect(migration?.requiredAcks[0]?.targetFileIds).toEqual(fixture.expectedTargetFileIds);
  });

  it("enrolls the control file in a mixed-codec invitation and closes only after a verified Picker acknowledgement", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new ControlTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const recipientRegistry = new MemorySharedBackupRegistry();
    const controlCodec = createSharingControlCodec();
    const ownerData = payloadController(owner, transport, ownerRegistry, controlCodec);
    const recipientData = payloadController(recipient, transport, recipientRegistry, controlCodec);
    const ownerControl = controlDataset(owner, transport, ownerRegistry, controlCodec, "owner");
    const recipientControl = controlDataset(recipient, transport, recipientRegistry, controlCodec, "recipient");

    const data = await ownerData.createDataset("primary", { items: ["owner"] });
    await ownerControl.create({ email: "owner@example.test", googleSubject: "owner-sub" });

    const invitation = await ownerData.inviteParticipantForLink({
      emailAddress: "recipient@example.test",
      requestedGrants: [
        { datasetId: "primary", role: "viewer" },
        { datasetId: CONTROL_DATASET_ID, role: "writer" },
      ],
    });
    const response = await recipientData.submitKeyResponseFromInvitation(
      invitation.invitation,
      invitation.files,
    );
    await expect(
      ownerData.acceptKeyResponseFromPayload({
        invitation: invitation.invitation,
        response,
        recipientEmailAddress: "recipient@example.test",
      }),
    ).resolves.toMatchObject([
      { datasetId: "primary", status: "accepted" },
      { datasetId: CONTROL_DATASET_ID, status: "accepted" },
    ]);

    await ownerControl.synchronizeMembers({
      [recipient.publicKey.keyId]: {
        email: "recipient@example.test",
        googleSubject: "recipient-sub",
      },
    });
    const synchronized = await recipientControl.read();
    expect(synchronized.members.get(recipient.publicKey.keyId)?.drivePermissionId)
      .toBe(invitation.invitation.recipientDrivePermissionId);
    await ownerControl.announceMigration({
      migrationId: "split-primary",
      sourceDatasetIds: ["primary"],
      targets: [{ datasetId: "primary", fileId: data.fileId, revisionId: data.revisionId }],
      requiredAcks: [{ keyId: recipient.publicKey.keyId, targetFileIds: [data.fileId] }],
      mode: "hard-cutover",
    });

    await expect(
      recipientControl.acknowledgeMigration({
        migrationId: "split-primary",
        openedFileIds: [],
      }),
    ).rejects.toMatchObject({ code: "state" });
    await expect(
      recipientControl.acknowledgeMigration({
        migrationId: "split-primary",
        openedFileIds: [data.fileId, "unexpected-file"],
      }),
    ).rejects.toMatchObject({ code: "state" });
    await expect(ownerControl.closeMigration({ migrationId: "split-primary" })).rejects.toMatchObject({ code: "state" });

    await recipientData.loadDataset("primary");
    await recipientControl.acknowledgeMigration({
      migrationId: "split-primary",
      openedFileIds: [data.fileId],
    });
    await ownerControl.closeMigration({ migrationId: "split-primary" });
    await expect(ownerControl.migrationStatus("split-primary")).resolves.toMatchObject({
      pendingKeyIds: [],
      closed: true,
    });
  });

  it("adds an existing participant directly to a mixed-codec control dataset", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const recipient = await createWebCryptoSharingIdentity();
    const transport = new ControlTransport();
    const ownerRegistry = new MemorySharedBackupRegistry();
    const controlCodec = createSharingControlCodec();
    const ownerData = payloadController(owner, transport, ownerRegistry, controlCodec);
    const ownerControl = controlDataset(owner, transport, ownerRegistry, controlCodec, "owner-direct");
    await ownerControl.create({ email: "owner@example.test" });

    await ownerData.addDatasetParticipant({
      datasetId: CONTROL_DATASET_ID,
      participant: { publicKey: recipient.publicKey, role: "writer" },
      emailAddress: "recipient@example.test",
    });

    await expect(ownerControl.read()).resolves.toMatchObject({
      ownerKeyId: owner.publicKey.keyId,
    });
    await expect(ownerData.getDatasetParticipants(CONTROL_DATASET_ID)).resolves.toMatchObject({
      participants: expect.arrayContaining([
        expect.objectContaining({ keyId: recipient.publicKey.keyId, role: "writer" }),
      ]),
    });
  });

  it("rejects a state whose signed control event has been tampered with", async () => {
    const owner = await createWebCryptoSharingIdentity();
    const transport = new ControlTransport();
    const registry = new MemorySharedBackupRegistry();
    const codec = createSharingControlCodec();
    const control = controlDataset(owner, transport, registry, codec, "owner");
    await control.create({ email: "owner@example.test" });
    const state = (await control.read()).state;
    const tampered = structuredClone(state);
    const event = tampered.events[0];
    if (event?.type !== "member-upsert") throw new Error("Expected owner event.");
    event.member.email = "attacker@example.test";

    await expect(
      verifySharingControlStateV1(tampered, crypto, {
        trustedOwnerKeyId: owner.publicKey.keyId,
      }),
    ).rejects.toMatchObject({ code: "crypto" });
  });

  describe("owner succession and invalid events", () => {
    const fixture = JSON.parse(readFileSync(
      new URL("../fixtures/sharing-v1/control-owner-succession.json", import.meta.url),
      "utf8",
    )) as {
      owners: SharingPublicKeyV1[];
      state: SharingControlStateV1;
      invalidEventIds: string[];
      expected: {
        ownerKeyId: string;
        currentOwnerKeyId: string;
        memberKeyIds: string[];
        memberEmail: string;
        closedMigrationIds: string[];
        acknowledgedKeyIds: string[];
        harmlessEventIds: string[];
        rejectedEventIds: string[];
      };
    };
    const withoutInvalid: SharingControlStateV1 = {
      ...fixture.state,
      events: fixture.state.events.filter((event) => !fixture.invalidEventIds.includes(event.eventId)),
    };

    it("matches the fixed Kotlin owner-succession vector", async () => {
      const { expected, owners, state } = fixture;
      const skipped = await verifySharingControlStateV1(state, crypto, { owners, invalidEvents: "skip" });
      expect(skipped.ownerKeyId).toBe(expected.ownerKeyId);
      expect(skipped.currentOwnerKeyId).toBe(expected.currentOwnerKeyId);
      expect([...skipped.members.keys()]).toEqual(expected.memberKeyIds);
      expect(skipped.members.get(expected.memberKeyIds[1] ?? "")?.email).toBe(expected.memberEmail);
      expect([...skipped.closedMigrations]).toEqual(expected.closedMigrationIds);
      expect([...(skipped.acknowledgements.get("split")?.keys() ?? [])]).toEqual(expected.acknowledgedKeyIds);
      expect(rejectedIds(skipped)).toEqual(expected.rejectedEventIds);

      await expect(verifySharingControlStateV1(state, crypto, { owners })).rejects.toMatchObject({ code: "crypto" });
      const strict = await verifySharingControlStateV1(withoutInvalid, crypto, { owners });
      expect([...strict.members.keys()]).toEqual(expected.memberKeyIds);
      expect(rejectedIds(strict)).toEqual(expected.harmlessEventIds);
    });

    it("accepts a later owner only when the dataset's own history names it", async () => {
      await expect(verifySharingControlStateV1(withoutInvalid)).rejects.toMatchObject({ code: "authorization" });
      await expect(
        verifySharingControlStateV1(withoutInvalid, crypto, { owners: [...fixture.owners].reverse() }),
      ).rejects.toMatchObject({ code: "authorization" });
    });

    it("skips events that sort before the owner's first one, but never a missing first one", async () => {
      const genesis = fixture.state.events[0];
      if (genesis?.type !== "member-upsert") throw new Error("Expected owner event.");
      const forged: SharingControlEventV1 = { ...genesis, eventId: "a-forged" };
      const options = { owners: fixture.owners, invalidEvents: "skip" as const };
      const verified = await verifySharingControlStateV1(
        { ...fixture.state, events: [forged, genesis] },
        crypto,
        options,
      );
      expect(rejectedIds(verified)).toEqual(["a-forged"]);
      await expect(
        verifySharingControlStateV1({ ...fixture.state, events: [forged] }, crypto, options),
      ).rejects.toMatchObject({ code: "crypto" });
    });

    it("lets an owner manage the ledger after rotating their key, once allowed", async () => {
      const setup = await enrolledLedger();
      const replacement = await createWebCryptoSharingIdentity();
      await setup.ownerData.rotateLocalKey(replacement, [CONTROL_DATASET_ID]);
      const added = await createWebCryptoSharingIdentity();
      const member = { publicKey: added.publicKey, email: "added@example.test" };

      // 0.5.0 readers would refuse the whole ledger, so this is opt-in.
      const careful = setup.ledger(replacement, setup.ownerRegistry, "careful");
      await expect(careful.read()).resolves.toMatchObject({
        ownerKeyId: setup.owner.publicKey.keyId,
        currentOwnerKeyId: replacement.publicKey.keyId,
      });
      await expect(careful.addMember(member)).rejects.toThrow("allowOwnerSuccession");

      // A reinstalled app has no registry record and pins the dataset again.
      const registry = new MemorySharedBackupRegistry();
      await payloadController(replacement, setup.transport, registry, setup.codec)
        .adoptDataset(CONTROL_DATASET_ID, { requireOwned: true });
      const rotated = setup.ledger(replacement, registry, "rotated", { allowOwnerSuccession: true });
      await rotated.synchronizeMembers();
      await rotated.addMember(member);

      const seen = await setup.ledger(setup.recipient, setup.recipientRegistry, "reader").read();
      expect([...seen.members.keys()]).toEqual(expect.arrayContaining([
        replacement.publicKey.keyId,
        setup.recipient.publicKey.keyId,
        added.publicKey.keyId,
      ]));
      expect(seen.rejectedEvents).toEqual([]);
      await expect(
        setup.ledger(setup.recipient, setup.recipientRegistry, "writer", { allowOwnerSuccession: true })
          .addMember(member),
      ).rejects.toMatchObject({ code: "authorization" });
    });

    it("keeps working around an invalid event when asked to skip", async () => {
      const setup = await enrolledLedger();
      const stranger = await createWebCryptoSharingIdentity();
      const strict = setup.ledger(setup.owner, setup.ownerRegistry, "strict");
      const { state } = await strict.read();
      const template = state.events[0];
      if (template?.type !== "member-upsert") throw new Error("Expected owner event.");
      const bogus: SharingControlEventV1 = {
        ...template,
        eventId: "bogus",
        // Would leave no room for another event if it counted.
        sequence: Number.MAX_SAFE_INTEGER,
        member: { publicKey: { ...stranger.publicKey, signingPublicKey: "AA" } },
      };
      await setup.controller(setup.recipient, setup.recipientRegistry, "bogus").syncDataset(CONTROL_DATASET_ID, {
        read: () => ({ ...state, events: [...state.events, bogus] }),
        apply: (merged) => merged,
      });

      await expect(strict.read()).rejects.toMatchObject({ code: "crypto" });
      const tolerant = setup.ledger(setup.owner, setup.ownerRegistry, "tolerant", { invalidEvents: "skip" });
      expect(rejectedIds(await tolerant.read())).toEqual(["bogus"]);
      await tolerant.addMember({ publicKey: stranger.publicKey });
      const after = await tolerant.read();
      expect(after.members.has(stranger.publicKey.keyId)).toBe(true);
      expect(rejectedIds(after)).toEqual(["bogus"]);
    });
  });
});

function rejectedIds(verified: { rejectedEvents: { event: SharingControlEventV1 }[] }): string[] {
  return verified.rejectedEvents.map(({ event }) => event.eventId);
}

/** A control dataset with an owner and one enrolled writer. */
async function enrolledLedger() {
  const owner = await createWebCryptoSharingIdentity();
  const recipient = await createWebCryptoSharingIdentity();
  const transport = new ControlTransport();
  const ownerRegistry = new MemorySharedBackupRegistry();
  const recipientRegistry = new MemorySharedBackupRegistry();
  const codec = createSharingControlCodec();
  const controller = (
    identity: WebCryptoSharingIdentity,
    registry: MemorySharedBackupRegistry,
    prefix: string,
  ) => createSharedBackupController({
    appId: "fixture-app",
    codec,
    identity: async () => identity,
    transport,
    registry,
    randomUUID: idFactory(`${prefix}-controller`),
  });
  const ledger = (
    identity: WebCryptoSharingIdentity,
    registry: MemorySharedBackupRegistry,
    prefix: string,
    options: Pick<SharingControlDatasetOptions, "invalidEvents" | "allowOwnerSuccession"> = {},
  ) => createSharingControlDataset({
    controller: controller(identity, registry, prefix),
    datasetId: CONTROL_DATASET_ID,
    profileId: "profile-1",
    identity: async () => identity,
    randomUUID: idFactory(`${prefix}-event`),
    ...options,
  });
  const ownerData = payloadController(owner, transport, ownerRegistry, codec);
  const first = ledger(owner, ownerRegistry, "first");
  await first.create({ email: "owner@example.test" });
  await ownerData.addDatasetParticipant({
    datasetId: CONTROL_DATASET_ID,
    participant: { publicKey: recipient.publicKey, role: "writer" },
    emailAddress: "recipient@example.test",
  });
  await first.synchronizeMembers();
  await payloadController(recipient, transport, recipientRegistry, codec).adoptDataset(CONTROL_DATASET_ID);
  return { owner, recipient, transport, ownerRegistry, recipientRegistry, codec, controller, ledger, ownerData };
}

function payloadController(
  identity: WebCryptoSharingIdentity,
  transport: ControlTransport,
  registry: MemorySharedBackupRegistry,
  controlCodec: SharedBackupControllerCodec<SharingControlStateV1>,
) {
  return createSharedBackupController({
    appId: "fixture-app",
    codec: payloadCodec,
    codecForDataset: (datasetId) => datasetId === CONTROL_DATASET_ID ? controlCodec : undefined,
    identity: async () => identity,
    transport,
    registry,
    now: () => new Date("2026-07-09T12:00:00.000Z"),
    randomUUID: idFactory("payload"),
  });
}

function controlDataset(
  identity: WebCryptoSharingIdentity,
  transport: ControlTransport,
  registry: MemorySharedBackupRegistry,
  codec: SharedBackupControllerCodec<SharingControlStateV1>,
  prefix: string,
) {
  const controller = createSharedBackupController({
    appId: "fixture-app",
    codec,
    identity: async () => identity,
    transport,
    registry,
    now: () => new Date("2026-07-09T12:00:00.000Z"),
    randomUUID: idFactory(`${prefix}-controller`),
  });
  return createSharingControlDataset({
    controller,
    datasetId: CONTROL_DATASET_ID,
    profileId: "profile-1",
    identity: async () => identity,
    now: () => new Date("2026-07-09T12:00:00.000Z"),
    randomUUID: idFactory(`${prefix}-event`),
  });
}

function idFactory(prefix: string): () => string {
  let counter = 0;
  return () => `${prefix}-${++counter}`;
}

class ControlTransport implements SharedBackupTransport {
  readonly storage: SharedBackupStorage = { appFolderId: "folder", exchangesFolderId: "exchanges" };
  readonly datasets = new Map<string, VersionedSharedDataset>();
  private revision = 0;

  ensureStorage(): Promise<SharedBackupStorage> { return Promise.resolve(this.storage); }
  listDatasets(): Promise<SharedDatasetFile[]> {
    return Promise.resolve([...this.datasets.values()].map(({ datasetId, fileId, name, canEdit }) => ({
      datasetId,
      fileId,
      name,
      ...(canEdit === undefined ? {} : { canEdit }),
    })));
  }
  async readDataset(fileId: string): Promise<VersionedSharedDataset> {
    const value = this.datasets.get(fileId);
    if (!value) throw new SyncKitError("not-found", `Missing ${fileId}.`);
    return structuredClone(value);
  }
  async createDataset(datasetId: string, envelope: SharedBackupEnvelopeV1): Promise<VersionedSharedDataset> {
    const value: VersionedSharedDataset = {
      datasetId,
      fileId: `file-${datasetId}`,
      name: `${datasetId}.json`,
      canEdit: true,
      envelope: structuredClone(envelope),
      version: `v${++this.revision}`,
    };
    this.datasets.set(value.fileId, value);
    return structuredClone(value);
  }
  async writeDataset(current: VersionedSharedDataset, envelope: SharedBackupEnvelopeV1): Promise<VersionedSharedDataset> {
    const actual = this.datasets.get(current.fileId);
    if (actual?.version !== current.version) throw new SyncKitError("conflict", "Stale dataset write.");
    const updated = { ...actual, envelope: structuredClone(envelope), version: `v${++this.revision}` };
    this.datasets.set(current.fileId, updated);
    return structuredClone(updated);
  }
  deleteDataset(fileId: string): Promise<void> { this.datasets.delete(fileId); return Promise.resolve(); }
  grantExchangeAccess(): Promise<{ drivePermissionId: string; appFolderId: string }> { throw new Error("Not used by link flow."); }
  createInvitation(): Promise<string> { throw new Error("Not used by link flow."); }
  createKeyResponse(): Promise<string> { throw new Error("Not used by link flow."); }
  listExchanges(): Promise<SharedExchangeFile[]> { return Promise.resolve([]); }
  readInvitation(): Promise<SharingInvitationV1> { throw new Error("Not used by link flow."); }
  readKeyResponse(): Promise<SharedKeyResponseFile> { throw new Error("Not used by link flow."); }
  deleteExchange(): Promise<void> { return Promise.resolve(); }
  setDatasetPermission(_fileId: string, emailAddress: string, role: "admin" | "writer" | "viewer"): Promise<SharedDatasetPermission> {
    return Promise.resolve({ permissionId: `permission-${emailAddress}`, role: role === "viewer" ? "reader" : "writer" });
  }
  removeDatasetPermission(): Promise<void> { return Promise.resolve(); }
  listDatasetPermissions(): Promise<SharedDatasetDrivePermission[]> { return Promise.resolve([]); }
  listDatasetHeads(): Promise<[]> { return Promise.resolve([]); }
}
