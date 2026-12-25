# Consumer responsibilities

This document explains what `@keyneom/sync-kit` owns versus what each adopting
application must build. Use it when planning sharing integration, multi-profile
UX, or folder naming — especially if you expect the package to absorb setup
wizards, profile switchers, or Drive presentation logic.

The protocol rationale lives in [shared-backups.md](shared-backups.md). The
implementation handoff and settled defaults are in
[sharing-implementation-handoff.md](sharing-implementation-handoff.md).

## Two different "profile" concepts

Do not conflate these:

| Concept | Owned by | Purpose |
| --- | --- | --- |
| **Compatibility profile** | App defines values; sync-kit defines the type | v1 crypto context: `appId`, filename, AAD, HKDF info, passkey labels |
| **Sync/sharing profile** | App entirely | User-facing backup context: which folder, which role, which Google account, display label |

sync-kit validates and orchestrates the protocol using `appId` and Drive file
IDs. It does not know whether the user calls a context "Personal", "West
Clinic", or "Sarah's EasyBC".

## Responsibility matrix

### sync-kit owns

- Encrypted envelope formats, sharing protocol types, and validation.
- Headless orchestration: `SharedBackupController`, transport contracts,
  invitation/key-response flows, role changes, revocation, fork detection.
- Google Drive transport: managed app/exchange folders, conditional writes,
  provenance checks, per-dataset permissions.
- Browser adapters: OAuth token reuse, Picker, Open-with state parsing,
  passkey-encrypted sharing identities (optional IndexedDB ciphertext store).
- Standardized errors and operation serialization, including telling a file from
  a newer version apart from a damaged one.
- Invoking the consumer's `read` inside the serialized turn, and verifying that
  the consumer's `apply` actually committed the merged value.
- Optional override hooks: `folderName`, `selectedAppFolderId`, `parentFolderId`
  on Google Drive transports.

### Each application owns

- Compatibility profile values for its product.
- Data schema, merge policy, tombstones, and stable fingerprints.
- **Sync/sharing profile index** — local persistence of which backup contexts
  exist and how to reconnect to each one.
- **Folder naming policy** — human-readable Drive titles, including
  user-chosen labels and owner disambiguation.
- Setup and onboarding UI: OAuth consent, passkey creation, folder Picker,
  invitation review, join deeplinks, "Copy join link".
- Profile switcher, status presentation, privacy copy, and rename flows.
- OAuth client configuration and deployment URLs.
- Lifecycle policy: foreground sync, debounce, background grace, lock timing.
- **Atomicity of the apply step** — committing the merged value under whatever
  lock or transaction guards local state. See "The apply window" below.
- Local persistence technology (IndexedDB, SQLite, etc.) for app state and,
  unless using a future optional sync-kit adapter, the dataset registry.
- Choosing whether email, display name, or other metadata appears in Drive
  folder names (with documented privacy tradeoffs).

### Shared control datasets and topology changes

`sync-kit` supplies an encrypted control-dataset codec and signed migration
events. A control dataset is a normal shared dataset whose participants can all
write coordination records even when they cannot write a particular data
dataset. It carries accepted public keys, optional email/account provenance,
Picker/decrypt acknowledgements, and hard-cutover migration state.

The application must:

1. Reserve and persist a stable control dataset ID for each coordination
   cohort.
2. Include that dataset as a `writer` grant in every new participant's initial
   invitation, alongside all data datasets they should select.
3. Require Picker selection of every signed expected file and compare the
   returned IDs before treating setup as complete.
4. After accepting a response, mirror accepted member contact/provenance into
   the control directory with `control.synchronizeMembers(...)`.
5. Define split/merge transforms, per-file codecs, and exact per-participant
   target access. Announce target file IDs only after the target files exist.
6. Keep the old topology read-only during a privacy-narrowing migration; close
   it only after `migrationStatus()` has no required acknowledgements pending.

Do not put consumer data, untrusted selected files, or executable content in
the control dataset. The detailed flow is in
[sharing-control-datasets.md](sharing-control-datasets.md).

## The apply window

`syncDataset` merges local state with the decrypted remote value and publishes
the result. The merged value is computed *before* the network write completes,
and applying it locally is a read-modify-write against live local state — not a
value assignment. Between the moment the merge is computed and the moment it
lands in the local store, the user can keep editing. If the apply overwrites
whatever is there, those edits are lost.

sync-kit cannot close that window itself. What "atomic" means is specific to
each consumer's store: Room's `withTransaction` on Android, a React state
update plus IndexedDB on web, Core Data elsewhere. Any generic solution would
end up calling back into the consumer to do exactly this. So the controller
owns the read side and verifies the write side, and the consumer owns the lock.

### The contract

`syncDataset(datasetId, mutator)` takes hooks rather than a value:

```ts
await controller.syncDataset("tasks", {
  // Runs inside the controller's serialized turn, immediately before the
  // merge — so the merge input is never stale.
  read: () => store.tasks,
  // Runs after the network write, under the consumer's own lock. Local state
  // may have changed since `read`, so re-merge rather than overwrite, and
  // return what was actually stored.
  apply: (merged) =>
    db.withTransaction(async () => {
      store.tasks = codec.merge(merged, store.tasks);
      return store.tasks;
    }),
});
```

Assigning `merged` directly — `store.tasks = merged` — is the mistake this API
exists to prevent. It destroys every edit made during the round trip.

**Merge `merged` first.** The argument order in `codec.merge(merged, store.tasks)`
is normative, not stylistic. The controller's guard computes
`codec.merge(merged, committed)`, so an `apply` that merges in the same order
resolves tie-broken fields the same way the guard will. Reversing it —
`codec.merge(store.tasks, merged)` — is safe only for codecs whose `merge`
resolves ties toward its *second* argument:

| codec resolves ties toward | `apply` merges `merged` first | `apply` merges local first |
| --- | --- | --- |
| its first argument | passes | **spurious `state` error** |
| its second argument | passes | passes |

The reversed form is unpleasant to diagnose: it surfaces only when a field is
edited locally at the same timestamp the merge assigned it, and it throws after
the cloud write has already succeeded, so the dataset is published but the call
fails. Merging `merged` first avoids it for every codec, whatever its tie
policy.

Kotlin mirrors this with `SharedDatasetMutator<T>` (and the
`sharedDatasetMutator(read, apply)` helper for lambda construction).

Two properties matter:

**`read` runs inside the turn.** The controller serializes dataset operations,
so a value captured at the call site can be arbitrarily stale by the time the
sync runs — two syncs queued back to back would both merge snapshots taken
before the first one's result existed. Because `read` is invoked inside the
turn, the merge always sees the newest local state.

**`apply` must return what it committed, and must not drop the merge.** The
controller checks *subsumption*, not equality: merging `merged` into the
returned value must add nothing, or it raises a `state` error
(`SyncKitErrorCode.STATE` on Android).

Equality would be the wrong check. `apply` runs after the network write, so
local state can legitimately have moved past `merged` by the time it runs —
folding those newer edits in is exactly what `apply` is for, and it passes.
The cloud is momentarily behind local in that case; the next sync's fingerprint
comparison publishes the difference.

A no-op apply cannot typecheck, and one that returns stale local state without
the merge fails loudly instead of diverging from the cloud. The guard does not
stop a consumer with no local mirror from returning `merged` unchanged —
sync-kit's own control ledger does exactly that, because its state is derived
entirely from the signed remote events.

### What this does not cover

The check runs through the codec's own `merge` and `fingerprint`, so it is only
as strict as they are: two values with the same stable fingerprint may still
differ in fields the codec treats as non-semantic. It is a guard against
dropped merges, not a proof of correct application.

Tie-broken fields are the blind spot rather than the strength: the guard can
only compare what the codec's own `merge` produces, so it cannot distinguish a
deliberate tie resolution from a dropped one. Merging `merged` first keeps
`apply` and the guard in agreement on those fields; no other aspect of tie
policy is checked.

The snapshot controller (`createSnapshotSync`) already had this shape via its
`readLocal` / `applyMerged` options, and `readLocal` has always been invoked
inside its exclusive turn. The one hazard there is ordering on the consumer's
side: `sync("change")` coalesces onto an already-queued change sync, so **commit
the edit to the store `readLocal` reads before calling `sync`**, never after.
An edit committed after the call may miss the turn it was meant to trigger.

## Why certain work stays in applications

**Product shape varies.** EasyBC may distinguish clinic vs personal contexts;
Family Chores may expose one household backup; Keynote may use manifests and
blobs. A single profile model or switcher UX in sync-kit would fit one consumer
and constrain others.

**Names are presentation; IDs are authoritative.** Drive folder names help
humans browse Google Drive. Protocol correctness depends on `appFolderId`,
`sync-kit-app-id` app properties, dataset IDs, and signed envelopes — not on
whether two folders are both called `Sync Kit - easy-bc`. Presentation choices
(personalization, localization, privacy) belong with the product.

**Privacy tradeoffs are application decisions.** Appending an owner email to a
folder name helps recipients distinguish shares, but anyone with folder access
sees that metadata in Drive. Some apps will prefer display-name-only labels,
others will require email disambiguation. sync-kit should not pick that policy.

**UI and routing are explicitly out of scope.** The sharing handoff requires
headless APIs and typed state; consumers own all UI. Join URLs like
`https://example.com/my-app/?sync=join&…` depend on deployment origin and app
router conventions — not on a shared npm package.

**Registry persistence is application storage.** sync-kit defines
`SharedBackupRegistry` and ships `MemorySharedBackupRegistry` for tests. The
dataset registry records trust roots and revision heads for the protocol. Where
and how that survives reloads (and how it relates to profile switcher metadata)
is consumer persistence — parallel to how snapshot merge state stays in the app.

**Store the whole registry record.** Save and return every field, including ones
your app does not use. A registry that copies fields one by one silently drops
new ones: without `accessHistoryPin`, syncing still works but an older access
history can restore someone who was removed. Keep the record as one JSON value,
or add a test that a full record survives a save and load.
`IndexedDbSharedBackupRegistry` already stores the whole record.

## When a file needs a newer app

A file, link, or ledger written by a newer version is refused, never rewritten.
The error keeps its `compatibility` code and also carries the reason
`newer-version`, so an app can say "update the app" instead of "this file is
damaged":

```ts
import { isNewerVersionError } from "@keyneom/sync-kit/core";

try {
  await controller.syncDataset(datasetId, mutator);
} catch (error) {
  if (isNewerVersionError(error)) showUpdatePrompt();
  else throw error;
}
```

On Android use `error.isNewerVersionError`. The check covers shared backups,
private snapshots, invitations, key responses, ownership transfers, protected
identities, and the control ledger. The application owns the wording and the
update flow. Do not offer to reset or replace the file here: it is intact.

Releases up to 0.5.0 have no such reason. Ship this handling, and wait for
people to update, before writing any new format.

## Multi-profile model (recommended pattern)

One **sync/sharing profile** maps to exactly one app-folder context:

```ts
type AppSyncProfile = {
  profileId: string;
  displayName: string; // user-chosen; in-app switcher label
  appFolderId: string; // authoritative; persist after first connect
  folderName: string; // Drive title used at folder creation
  role: "owner" | "recipient";
  ownerEmail?: string; // label metadata only; not a protocol identity key
  googleAccountHint?: string; // which Google account opens this profile
};
```

Each profile binds:

- one `GoogleDriveSharedBackupTransport` (with `folderName` and/or
  `selectedAppFolderId`);
- one `SharedBackupRegistry` instance (or namespaced partition);
- one sharing identity scope for that app folder;
- one set of controller options for datasets in that folder.

Never key profiles by folder name alone. Always persist `appFolderId` after the
first successful `ensureStorage()` or Picker selection, then prefer
`selectedAppFolderId` on subsequent sessions.

### Scenarios that need multiple profiles

| Scenario | Typical profiles |
| --- | --- |
| Owner with private and shared backups | `Personal` (owner), `Clinic` (owner, shared with staff) |
| Recipient with shares from several people | One profile per shared app folder, each with a distinct `appFolderId` |
| Same human, multiple Google accounts | One profile per account × folder context |
| Legacy private v1 + new shared normal-Drive backup | Separate profiles until migration completes |

The default folder name `Sync Kit - <appId>` is adequate only for **single
owner, single context** integrations. As soon as users can share personal
datasets or maintain more than one backup context, require explicit profile
labels.

## Folder naming guidance

### Recommended format

For owner-created folders, compose a Drive title from app branding plus a
user-chosen profile label:

```text
<AppDisplayName> — <ProfileLabel>
```

Examples:

```text
EasyBC — Personal
EasyBC — West Clinic
Family Chores — Home
```

When recipients may see several similar folders (especially from different
owners), add owner disambiguation:

```text
EasyBC — Personal (alice@example.com)
```

Collect `ProfileLabel` during setup. Pass the computed string as `folderName`
when constructing `GoogleDriveSharedBackupTransport` or calling
`ensureGoogleDriveSyncKitFolder`. Persist `{ appFolderId, folderName,
profileLabel, … }` in the app profile index so the switcher can show
**"Sarah's EasyBC (sarah@…)"** even when Drive shows a different title.

### In-app display name vs Drive folder name

These are related but not identical:

| Field | Purpose |
| --- | --- |
| `folderName` | Drive title at creation; visible to everyone with folder access |
| `displayName` | In-app switcher label; recipient may use a local alias |
| `appFolderId` | Protocol and transport identity; survives renames if persisted |

Recipients cannot always rename shared folders in Drive. Let them override
`displayName` locally without changing the owner's `folderName`.

### Sanitization

Google Drive restricts folder name length and characters. Sanitize in the
application (or a future sync-kit helper) before the first `createFolder`.
Do not put sensitive schema content or decrypted data in folder names — only
presentation metadata the product accepts exposing in Drive.

### Renames and rediscovery

Folder lookup during `ensureGoogleDriveSyncKitFolder` matches **both**
`sync-kit-app-id` app properties and the **exact** `folderName`. After first
creation:

1. Persist `appFolderId`.
2. Pass `selectedAppFolderId` on the transport for subsequent operations.

If the user renames the folder in Drive without updating app state, a transport
configured with only `folderName` may fail to find the folder and create a
duplicate. Treat post-create identity as **folder ID**, not folder title.

## Background notifications

See [background-notifications.md](background-notifications.md) for the full model.

| Tier | sync-kit | Application |
| --- | --- | --- |
| **A — Drive detect** | `SharingChangeDetector`, checkpoints, events; opt-in token cache (web) | SW / WorkManager, notification copy, deep links |
| **B — Local remind** | Checkpoint timestamp fields only | Schedule rules, local reminder index, alarms |
| **Full sync** | Headless accept/sync APIs | OAuth, passkey unlock, merge UI |

sync-kit does not register service workers, schedule local product reminders,
or perform accept/decrypt/sign in background workers.

**Web:** Tier A is best-effort for ~one hour after last OAuth (Google access
token lifetime). **Android:** Tier A can run continuously when the app supplies
refresh-token authorization to `SharingSyncWorker`.

## Join deeplinks and invitations

Google's share notification opens Drive, not your application. Apps typically
add a join URL for SMS, clinic portals, or email copy buttons:

```text
https://<your-origin>/<app-path>/?sync=join&folder=<appFolderId>
```

Optional `exchange=<exchangeId>` disambiguates when several pending invitations
exist in the same app folder's `exchanges/` child. The folder ID is the primary
join anchor; invitations live under that folder hierarchy.

| Piece | Owner |
| --- | --- |
| Landing origin and path | Application deployment |
| Query routing (`?sync=join`) | Application router |
| OAuth and Picker UI | Application |
| `listExchanges` → `submitKeyResponse` sequence | sync-kit controller (headless) |
| Stable join **parameter** names (future optional helper) | sync-kit |

Typical recipient join sequence:

1. Parse join params from the URL (app).
2. Run OAuth for the intended Google account (app + sync-kit auth provider).
3. Construct transport with `selectedAppFolderId` from the URL (app).
4. Unlock or create sharing identity (sync-kit web-passkey + app store).
5. Open multi-select Picker and select every signed invitation file, including
   the control file; compare returned IDs to the expected list (app + Picker).
6. `listExchanges({ exchangeId? })` → `submitKeyResponse(invitationFileId)`
   (sync-kit controller), then return the response to the owner.
7. After owner acceptance, open/decrypt each selected file and persist the new
   `AppSyncProfile` entry (app).

For invites, `inviteParticipant` already accepts `emailMessage`. The application
builds the join URL; sync-kit may later offer a message formatter, not a
deployment-specific URL builder.

## "We want sync-kit to do X"

| Expectation | Where it belongs |
| --- | --- |
| Profile switcher UI | Application |
| User-chosen backup / profile names | Application (`folderName` + profile index) |
| Deeplink landing URL and router | Application |
| Join URL query param contract | `@keyneom/sync-kit/sharing` — `parseSharingJoinParams`, `buildSharingJoinSearchParams`, `appendSharingJoinParams` |
| Resolve join invitation file | `@keyneom/sync-kit/sharing` — `findSharingJoinInvitation`, `resolveSharingJoinInvitation` |
| Dataset registry persistence across reloads | `@keyneom/sync-kit/sharing/controller` — `IndexedDbSharedBackupRegistry` (optional; one registry per app profile) |
| Invite email wording + appended join link | App provides `joinLandingUrl`; sync-kit appends `folder=` before the Drive notification, or use `formatSharingInviteEmailMessage` with a fully built URL |
| List sync-kit app folders visible to the signed-in user | `@keyneom/sync-kit/stores/google-drive` — `listAccessibleSyncKitAppFolders()` |
| Drive folder title composition + sanitization | `@keyneom/sync-kit/stores/google-drive` — `buildSyncKitFolderName`, `sanitizeDriveFolderName` |
| ACL drift after Drive-side permission changes | `@keyneom/sync-kit/sharing/controller` — `reconcileDrivePermissions()` |
| Drive change detection for notifications | `@keyneom/sync-kit/sharing` — `SharingChangeDetector`, `SharingSyncCheckpoint` |
| Foreground sharing poll hook | `@keyneom/sync-kit/sharing/lifecycle` — `bindSharingPoll` |
| Opt-in OAuth cache for SW polling (web) | `@keyneom/sync-kit/auth/google-web/cache` — `IndexedDbAuthorizationCache` |
| Background WorkManager poll (Android) | `@keyneom/sync-kit-android` — `SharingSyncWorker` |
| Local date / stale-sync reminders | Application (Tier B) |
| Merge conflicts and tombstones | Application codec |
| Control-ledger signatures, roster events, Picker acknowledgement checks | `@keyneom/sync-kit/sharing/control` |
| Dataset split/merge transform, target ACL policy, labels, and retirement UX | Application |
| Passkey / OAuth prompts | Application triggers; sync-kit providers perform ceremonies |

## One sharing identity across a user's devices

A sharing identity is the keypair other participants encrypt to. It must be the
*same* identity on every device a user signs in from, or a browser holding the
data cannot act on a keyring the phone created, and vice versa.

sync-kit ships that pattern; consumers do not need to build it:

| Piece | Export |
| --- | --- |
| Passkey-protected identity | `PasskeyProtectedSharingIdentityProvider` (`/sharing/web-passkey`) |
| Account-wide storage | `DriveAppDataProtectedSharingIdentityStore` (`/sharing/appdata-identity-store`) |
| Adopting an existing local identity | `MigratingProtectedSharingIdentityStore` (`/sharing/migrating-identity-store`) |
| Re-wrapping under a replacement passkey | `rewrapProtectedSharingIdentityV1` (`/sharing/web-passkey`); Android: `ProtectedSharingIdentityCrypto.rewrapWithReplacementCredential` |

Each has its own subpath export; none of the three is re-exported from
`/sharing`:

```ts
import { PasskeyProtectedSharingIdentityProvider } from "@keyneom/sync-kit/sharing/web-passkey";
import { DriveAppDataProtectedSharingIdentityStore } from "@keyneom/sync-kit/sharing/appdata-identity-store";
import { MigratingProtectedSharingIdentityStore } from "@keyneom/sync-kit/sharing/migrating-identity-store";
```

The ciphertext lives in Drive `appDataFolder`, so it follows the Google account
rather than the device, and the passkey protects it.

Replacing the passkey keeps the identity: re-wrapping changes which passkey
protects the record, never the keypair inside it, so its `keyId` and every
dataset and keyring encrypted to it are unaffected. Unlock the old record,
register the replacement passkey, re-wrap, then persist the result atomically —
the original stays valid until that save succeeds. The same path upgrades a
record created before `credentialPublicKey` was captured, which account binding
requires.

**Do not wrap the sharing identity in an application-owned secret** — a
recovery code, a device key, anything the product mints. It strands the
identity on whatever holds that secret: a browser with the passkey and the full
dataset still cannot touch a keyring, because the identity it can reach is not
the identity the keyring was encrypted to. The symptom appears at sharing time,
long after the wrong choice was made.

## Anti-patterns

**Using folder name as the primary key.** Two owners can both create
`EasyBC — Personal`. Always persist and route by `appFolderId`.

**Relying on the default `Sync Kit - <appId>` name in multi-share products.**
Recipients with several shares see indistinguishable folders in Drive.

**Expecting `MemorySharedBackupRegistry` to survive reload.** Wire a persistent
`SharedBackupRegistry` implementation in the app or adopt a future optional
sync-kit store.

**Omitting `selectedAppFolderId` after first connect.** Re-finding by name alone
breaks after Drive renames and is ambiguous when multiple app-root folders
share the same `appId` property with different titles.

**Putting PII in protocol public fields.** Envelope and invitation public
metadata are visible to Drive participants. Emails in folder names or app UI
are a product choice; do not embed them in signed protocol fields unless the
spec explicitly allows it.

**Assigning the `syncDataset` result straight into local state.** The merged
value is computed before the write completes; assigning it outside the lock that
guards local edits silently drops anything the user changed in between. Commit
inside `apply`, under that lock, and return what was stored. An `apply` that
ignores its argument (or a `readLocal` that returns a frozen field) satisfies
the types while defeating the entire mechanism.

**Assuming sync-kit will run a full "join router".** The package stays headless.
Applications own page load, error surfaces, and when to open Picker vs join from
URL params.

## Minimal integration checklist

When adding shared backups to an application:

- [ ] Define compatibility profile values (`appId`, AAD, etc.) in the app.
- [ ] Introduce an `AppSyncProfile` index in app persistence.
- [ ] Collect a user profile label at setup; compute sanitized `folderName`.
- [ ] Persist `appFolderId` after first folder creation or Picker selection.
- [ ] Bind transport, registry, identity, and controller per profile — no
      cross-profile mixing.
- [ ] Save and restore the whole registry record, including `accessHistoryPin`.
- [ ] Ask people to update the app when `isNewerVersionError(error)` is true.
- [ ] Implement profile switcher UI from the index, not from raw Drive listing.
- [ ] Document privacy copy if folder names include email or other identifiers.
- [ ] Implement `read`/`apply` for every synced dataset, committing the merge
      under the store's own lock and returning what was committed.
- [ ] Implement join URL routing and post-OAuth join sequence for recipients.
- [ ] Offer "Copy join link" when inviting (app-built URL + optional
      `emailMessage` on `inviteParticipant`).

## Related exports today

```ts
import { GoogleDriveSharedBackupTransport } from "@keyneom/sync-kit/stores/google-drive/sharing";
import {
  buildSyncKitFolderName,
  ensureGoogleDriveSyncKitFolder,
  defaultSyncKitAppFolderName,
  listAccessibleSyncKitAppFolders,
} from "@keyneom/sync-kit/stores/google-drive";
import {
  SharedBackupController,
  MemorySharedBackupRegistry,
  IndexedDbSharedBackupRegistry,
} from "@keyneom/sync-kit/sharing/controller";
import {
  appendSharingJoinParams,
  buildSharingJoinSearchParams,
  findSharingJoinInvitation,
  formatSharingInviteEmailMessage,
  parseSharingJoinParams,
  resolveSharingJoinInvitation,
} from "@keyneom/sync-kit/sharing";
import { GoogleDriveFolderPicker, parseGoogleDriveOpenState } from "@keyneom/sync-kit/stores/google-drive/picker";
import {
  SharingChangeDetector,
  type SharingSyncCheckpoint,
} from "@keyneom/sync-kit/sharing";
import { bindSharingPoll } from "@keyneom/sync-kit/sharing/lifecycle";
import { IndexedDbAuthorizationCache } from "@keyneom/sync-kit/auth/google-web/cache";
```

- `folderName` — override the default `Sync Kit - <appId>` title. Prefer
  `buildSyncKitFolderName({ appDisplayName, profileLabel, ownerLabel })` for
  multi-profile apps.
- `selectedAppFolderId` — reconnect to an existing app folder (required for
  recipients; recommended for owners after first creation).
- `defaultSyncKitAppFolderName(appId)` — fallback only for single-context apps.
- `inviteParticipant({ joinLandingUrl, appDisplayName })` — appends the app
  folder ID to the landing URL and formats the Drive notification. Use `joinUrl`
  only when the URL is already complete (including `folder=`).
- `reconcileDrivePermissions({ datasetId, participantEmails })` — repairs Drive
  ACL drift for tracked participants when the signed-in user is owner/admin.
