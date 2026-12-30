# M2.4 backup, status refresh, and signed requests

The 24-word phrase is still the primary recovery method. Any two recovery pieces also open a backup: see `docs/RECOVERY_PIECES.md`. Face ID unlock on this iPhone is optional and does not open a backup file on a new phone. See `docs/M2_3_FACE_ID.md`.

## Backup file

Save backup to Files writes a version 2 bundle through the system file exporter. The user picks the folder, including a folder in iCloud Drive. Automatic backup (below) saves the same kind of file on its own.

The file holds the credential records, the export time, and any passwords the person saved for other sites (`logins`: site, username, password, created and updated times). Logins are inside the sealed plaintext, never in the outer JSON, and the field is left out when there are none. An older app that opens a file with `logins` ignores them. Restore puts them back in the password vault and the QuickType bar. It also lists the Last1 ID accounts the wallet was signed in to (`accounts`: identity id, and email and name when known), with the same rules: inside the sealed plaintext, left out when empty, ignored by older apps. Account passkeys stay on the old iPhone, so a restore shows each account on the Me tab with a Sign in button until it is signed in again. It also holds the filled AutoFill profiles (`autofillProfiles`) and the account deletion requests the person sent (`deletionRequests`), with the same rules. Restore keeps any filled profile already on the device. Passkeys for other sites are in it too (`passkeys`: site, user name, user handle, credential id, algorithm, private key), with the same rules, so a restore brings them back. The Last1 ID passkeys are not. It does not hold a Secure Enclave private key. Those keys cannot be exported. A restored credential is marked `needs re-issue` and `present` fails until a new credential is issued to a new holder key.

The file is sealed with the backup key from the recovery phrase (the 64-byte BIP-39 seed). HKDF-SHA256 info for this file is `last1-wallet-backup-v2`. The version 1 on-device bundle still uses `last1-wallet-backup-v1`. AES-GCM additional data is the format name `last1-wallet-backup`, the version `2` as a big-endian integer, and the wallet id. Opening the file for a different wallet id fails authentication. A changed ciphertext fails the same way.

Restore runs only when this device has no wallet. An open wallet is left as it is, including its holder keys. The recovery screen does not offer restore, because that device already has a wallet. Setup on a device with no wallet is where Restore a backup is shown. A version 1 bundle is refused. A restored credential has `needsReissue` set and an empty holder key id. `present` checks that flag and the holder key id. It does not check the status string. The status string still says `needs re-issue` so the credential list can show it.

The version 1 `backup-bundle.json` in the app export folder is unchanged. It is the on-device copy. It is not the file the user saves in Files.

## Automatic backup

`AutomaticBackup.swift` saves the same version 2 file to the app's iCloud Drive container (`iCloud.app.last1.wallet`, shown in Files as Last1 Wallet). It is on by default and is turned off under Me > Automatic backup. The file is sealed before it leaves the app, so iCloud only holds ciphertext. The 24-word phrase opens it, or any two recovery pieces (`docs/RECOVERY_PIECES.md`).

- **When.** After the wallet opens, when it leaves the screen, and in the existing background refresh. It writes once a calendar day, and again the same day when something in the backup changed. iOS decides when background refresh runs, so an iPhone that never opens the wallet may go longer than a day.
- **Locked iPhone.** Passwords can't be read then. The backup is skipped, never written without them. `PasswordVault.allWithPasswords` throws when it can't read the list or a password.
- **Copies.** One file per day, wallet and iPhone. The newest 14 are kept. Each file is read back before older ones are removed. Two iPhones with the same wallet write separate files.
- **What is in it.** The screen lists how many passwords, two-factor codes, passkeys, credentials, AutoFill profiles and Last1 IDs the last backup holds. Only the counts are kept on the iPhone.
- **Passwords that can't be read.** If the login list can't be read, nothing is written. If single passwords or passkeys are gone from the keychain (iOS deletes them when the passcode is turned off), the rest are saved to a file with `-partial-` in its name, the screen lists the sites, and no older copy is deleted until the passwords are entered again or the logins deleted.
- **Upload.** The status line says when iCloud has not uploaded the last file. After three days without an upload or a new backup, the reminder on the ID tab returns.
- **Restore.** The welcome screen looks for these files and offers the newest, with older ones in a menu. The person types the 24 words or adds two recovery pieces.
- **Erase and delete.** Erase this wallet leaves iCloud files alone. Turn off and delete iCloud backups removes this wallet's files from every iPhone.

A signed build needs the iCloud capability (iCloud Documents) on App ID `app.last1.wallet` with container `iCloud.app.last1.wallet`.

## An iPhone set up from another iPhone

iOS copies the in-app bundle to the new iPhone but not the store or any key. The wallet used to stop at "could not be opened" with no way on. When only that bundle is present, the screen now offers Set up this iPhone. It renames the bundle, deletes nothing, and goes to the welcome screen to restore a backup.

## Recovery

The phrase opens the file. A backup saved with an older passkey wrap still opens with the phrase. New files do not include a passkey wrap. Restore does not replace a wallet already on the device. Face ID unlock is device-only and is not a way to open this file on a new phone.

## Backup nudge

The reminder stays away while automatic backup keeps up. Otherwise the credential list says when no file has been saved, when a stored credential was added after the last save, when passwords or AutoFill profiles changed after it, when the saved file is from a version that left AutoFill profiles out, or when the last save is 30 days old or older. `BackupHealth.staleAfterSeconds` is that threshold.

## Status refresh

`BGAppRefreshTask` identifier `app.last1.wallet.status-refresh` is listed in `BGTaskSchedulerPermittedIdentifiers`, and `UIBackgroundModes` includes `fetch`. The app registers the task at launch and asks for the next run about six hours later.

The refresh fetches signed status lists for pinned issuers, batch copies, and held credentials. Each request is only the status-list URL, on an ephemeral `URLSession`. Credential contents are not sent. Before it writes, it loads the on-disk cache and merges it. Each list keeps the copy with the newer `fetchedAt`, so an older cached copy does not replace a fresher list. If the credential store can be opened, it loads those records and refreshes batch lists. If the store cannot be opened, it skips batch work and still keeps every cached list. A failed or offline fetch keeps the cached list. The screen says how old it is, in seconds, minutes, or hours. The last check time is stored with the cache. A launch that does not run the window task does not replace the cache with an empty one.

## Signed verifier requests

A compact JWT with `typ` `oauth-authz-req+jwt` is an OpenID4VP signed request. The wallet verifies ML-DSA-65 against a key pinned for that exact `client_id` in `Trust/verifiers.json`. `alg` `none` and HMAC algs are refused. The `kid` must match a pinned key. The presentation audience is that `client_id`, and the nonce is the signed nonce. Those are the values Last1 ID puts on the key-binding JWT and checks on verify. The request object's own `aud` is accepted only when it is absent or `https://self-issued.me/v2`, as one string or as an array whose only value is that string. Any other request audience is refused. The presentation still uses `client_id`.

The request must include `iat` and `exp`. `nbf` is honored when present. Clock skew is 60 seconds. `exp` minus `iat` cannot be more than 10 minutes. When `iss` is present it must equal `client_id`. `response_uri`, `redirect_uri`, and `response_mode` are refused. This wallet shows a QR and does not post the presentation to those endpoints.

An `x5c` chain is refused even when the same `client_id` has a pinned key. A `did:` client id is matched as that exact string. This wallet does not resolve DIDs and does not talk to last1.id to fetch a key. A placeholder entry in `Trust/verifiers.json` is skipped by `VerifierTrust.load` and is not trusted. Pin `kid` and `pub` and set `placeholder` to false before a signed request from that verifier can succeed.

An unsigned `L1R1` request still works when its `aud` is not a pinned `client_id`. The present screen says "Unverified verifier" and "claims to be" that id. It does not show the unverified id as the verifier's name. The warning is "Unverified verifier. This request is not signed, so the verifier ID is not authenticated." The wallet's own verifier mode issues those unsigned codes, so refusing every unsigned request would stop that mode. An unsigned request whose `aud` equals a pinned `client_id` is refused, so a signed verifier cannot be downgraded. A signed request that fails verification is refused, including one typed with an `L1R1.` prefix, and cannot be presented.
