# M2.4 backup, status refresh, and signed requests

The 24-word phrase is still the primary recovery method. Passkey recovery is an additional way to open a backup the user saved. It does not replace the phrase.

## Backup file

Save backup to Files writes a version 2 bundle through the system file exporter. The user picks the folder, including a folder in iCloud Drive. The app does not write to CloudKit on its own.

The file holds the credential records and the export time. It does not hold a Secure Enclave private key. Those keys cannot be exported. A restored credential is marked `needs re-issue` and `present` fails until a new credential is issued to a new holder key.

The file is sealed with the backup key from the recovery phrase (the 64-byte BIP-39 seed). HKDF-SHA256 info for this file is `last1-wallet-backup-v2`. The version 1 on-device bundle still uses `last1-wallet-backup-v1`. AES-GCM additional data is the format name `last1-wallet-backup`, the version `2` as a big-endian integer, and the wallet id. Opening the file for a different wallet id fails authentication. A changed ciphertext fails the same way.

Restore runs only when this device has no wallet. An open wallet is left as it is, including its holder keys. The recovery screen does not offer restore, because that device already has a wallet. Setup on a device with no wallet is where Restore a backup is shown. A version 1 bundle is refused. A restored credential has `needsReissue` set and an empty holder key id. `present` checks that flag and the holder key id. It does not check the status string. The status string still says `needs re-issue` so the credential list can show it.

The version 1 `backup-bundle.json` in the app export folder is unchanged. It is the on-device copy. It is not the file the user saves in Files.

## Passkey recovery

When the user adds passkey recovery, PRF output wraps the 64-byte backup seed. HKDF info is `last1-wallet-backup-key-wrap-v1`. That is not the M2.3 store-key wrap (`last1-wallet-record-key-wrap-v1`), and it is not the version 2 file key (`last1-wallet-backup-v2`). The wrap is stored in the backup Keychain and copied into the next file saved in Files.

On a device with no wallet, Restore with passkey asserts that passkey, checks the returned credential id, unwraps the seed, and opens the bundle. The button is disabled while that prompt is in progress. The wrap is saved only after that unwrap succeeds. If that save fails, the wallet is still restored and the screen says passkey recovery was not set up. A stripped wrap or a wrap for another seed is refused and does not create a wallet. The phrase still opens the same file. A backup saved before passkey recovery was added has no wrap, so only the phrase opens it. Phrase restore does not keep a wrap it could not unwrap.

A synced passkey plus the backup file unwraps the same seed as the phrase. Together they are as strong as the phrase. Anyone who has both can restore the backup. The phrase stays the primary method.

## Backup nudge

The credential list says when no file has been saved, when a stored credential was added after the last save, or when the last save is 30 days old or older. `BackupHealth.staleAfterSeconds` is that threshold.

## Status refresh

`BGAppRefreshTask` identifier `app.last1.wallet.status-refresh` is listed in `BGTaskSchedulerPermittedIdentifiers`, and `UIBackgroundModes` includes `fetch`. The app registers the task at launch and asks for the next run about six hours later.

The refresh fetches signed status lists for pinned issuers, batch copies, and held credentials. Each request is only the status-list URL, on an ephemeral `URLSession`. Credential contents are not sent. Before it writes, it loads the on-disk cache and merges it. Each list keeps the copy with the newer `fetchedAt`, so an older cached copy does not replace a fresher list. If the credential store can be opened, it loads those records and refreshes batch lists. If the store cannot be opened, it skips batch work and still keeps every cached list. A failed or offline fetch keeps the cached list. The screen says how old it is, in seconds, minutes, or hours. The last check time is stored with the cache. A launch that does not run the window task does not replace the cache with an empty one.

## Signed verifier requests

A compact JWT with `typ` `oauth-authz-req+jwt` is an OpenID4VP signed request. The wallet verifies ES256 against a key pinned for that exact `client_id` in `Trust/verifiers.json`. `alg` `none` and `HS256` are refused. The `kid` must match a pinned key. The presentation audience is that `client_id`, and the nonce is the signed nonce. Those are the values Last1 ID puts on the key-binding JWT and checks on verify. The request object's own `aud` is accepted only when it is absent or `https://self-issued.me/v2`, as one string or as an array whose only value is that string. Any other request audience is refused. The presentation still uses `client_id`.

The request must include `iat` and `exp`. `nbf` is honored when present. Clock skew is 60 seconds. `exp` minus `iat` cannot be more than 10 minutes. When `iss` is present it must equal `client_id`. `response_uri`, `redirect_uri`, and `response_mode` are refused. This wallet shows a QR and does not post the presentation to those endpoints.

An `x5c` chain is refused even when the same `client_id` has a pinned key. A `did:` client id is matched as that exact string. This wallet does not resolve DIDs and does not talk to last1.id to fetch a key. A placeholder entry in `Trust/verifiers.json` is skipped by `VerifierTrust.load` and is not trusted. Pin `kid`, `x`, and `y` and set `placeholder` to false before a signed request from that verifier can succeed.

An unsigned `L1R1` request still works when its `aud` is not a pinned `client_id`. The present screen says "Unverified verifier" and "claims to be" that id. It does not show the unverified id as the verifier's name. The warning is "Unverified verifier. This request is not signed, so the verifier ID is not authenticated." The wallet's own verifier mode issues those unsigned codes, so refusing every unsigned request would stop that mode. An unsigned request whose `aud` equals a pinned `client_id` is refused, so a signed verifier cannot be downgraded. A signed request that fails verification is refused, including one typed with an `L1R1.` prefix, and cannot be presented.
