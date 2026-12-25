# sync-kit 0.6.0

Security fixes for shared backups and recovery codes, a control ledger that
survives an owner's key change, and an error that tells an app when a file needs
a newer version. All of it is on web and Android.

**No stored format changed.** 0.5.0 and 0.6.0 can share the same files. The one
exception is opt-in: see `allowOwnerSuccession` below.

## Do this when you upgrade

1. **Save the whole registry record.** `SharedDatasetRegistryRecord` has a new
   optional field, `accessHistoryPin`. A registry that copies fields one by one
   drops it, and the first fix below then does nothing. No error tells you.
   `IndexedDbSharedBackupRegistry` already stores the whole record.
2. **Ask people to update the app** when `isNewerVersionError(error)` is true
   (Android: `error.isNewerVersionError`).
3. **Replace a leaked recovery code once more** if it leaked and was replaced
   under 0.5.0. That replacement kept the old content key.

## Security fixes

- **Removed people could be restored.** A participant with an old copy of a file
  could write a new revision over its older access history, bringing back someone
  who had been removed or demoted. Each device now remembers the newest access
  entry it has verified and refuses a history without it.
- **Old recovery codes and passkeys could open new data.** Replacing or removing
  one on a private snapshot kept the content key, so the old one plus an old copy
  of the file could open later versions. Every such change now starts a new key.
- **Any participant's invitation could be accepted.** Accepting a key response
  now requires that the invitation's signer is an owner or admin of each dataset
  at that moment.
- **A removed participant key could return.** Re-encoding its old signature got
  past the check. Signatures are now compared by value.

## Other fixes

- An owner can reconnect to a dataset with `adoptDataset` after rotating their
  key or receiving ownership. Before, a reinstalled app was refused.
- A key response with an account binding stays in Drive until every grant in it
  has landed, so a partly failed accept can be retried.
- An acknowledgement that arrives after its migration closed no longer makes the
  control ledger unreadable.

## Control ledger

- The ledger follows the dataset's verified owner through a key rotation or an
  ownership transfer. Reading needs no change. **Publishing with the new key needs
  `allowOwnerSuccession`**, because 0.5.0 and earlier refuse the whole ledger once
  it holds one such event. Turn it on only when every participant runs 0.6.0.
- `invalidEvents: "skip"` leaves an invalid event out and lists it in
  `rejectedEvents`. The default still refuses the ledger.

See `docs/sharing-control-datasets.md`.

## New behavior to handle

- `loadDataset`, `syncDataset`, and other calls can now fail with `conflict` when
  a file's access history drops a change this device already verified. This runs
  before `resolveFork`, so a "merge" policy does not hide it. Show who has access
  now, and call `adoptDataset` with `acceptRewrittenAccessHistory` only after a
  person agrees.
- Accepting an invitation whose signer was demoted, removed, or rotated their key
  fails with `authorization`. Send a new invitation.
- Errors about a newer version keep the code `compatibility`; only their message
  and `reason` are new.

## Type changes that can break a build

Web:

- `VerifiedSharingControlStateV1` gains `currentOwnerKeyId` and `rejectedEvents`.
  Code that builds one by hand, such as a test double, needs both.
- `SharingControlDataset` calls the controller's new `loadDatasetWithOwners`. A
  hand-written controller passed to it needs that method.

Android: new constructor parameters come last and have defaults, so source code
compiles unchanged. Rebuild against 0.6.0; do not swap the library under an
already compiled app.

## Verified across platforms

Web and Android read the same new fixtures:
`fixtures/sharing-v1/control-owner-succession.json` and
`fixtures/newer-versions.json`. The existing parity checks pass unchanged. This
release adds no cryptographic algorithm. It has not been run on a physical
Android device or against live Google Drive.
