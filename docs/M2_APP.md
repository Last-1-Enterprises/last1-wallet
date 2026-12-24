# M2.1 wallet app

The iOS app is `ios/Last1Wallet`. It links the local `Last1WalletCore` package. iOS 26 and later.

This milestone is the app shell: a recovery phrase is required before the wallet exists, the holder key is created with `SecureEnclaveKeyStore`, and credentials live in `EncryptedCredentialStore`. Background status refresh fetches status-list URLs only. There is no analytics SDK. See `docs/M2_4_BACKUP.md`.

## Build

Unsigned device build, from the repository root:

```bash
xcodebuild build \
  -project ios/Last1Wallet/Last1Wallet.xcodeproj \
  -scheme Last1Wallet \
  -destination 'generic/platform=iOS' \
  -configuration Debug \
  CODE_SIGNING_ALLOWED=NO
```

Repeat with `-configuration Release`. Release omits the debug test-credential button.

Simulator UI tests:

```bash
bash ios/ci-ui-test.sh
```

CI runs those checks in the `ios-app` job. The existing TypeScript and Swift package jobs are unchanged.

## What the app does

Setup cannot finish until a recovery method is confirmed. The 24-word flow calls `generateRecoveryPhrase()`, shows the words, then asks for three of them. Back from the confirmation shows the same words. Back from the words discards them, and starting again makes a new phrase. Copy puts the words on the clipboard on one line without numbers, for this device only, and clears them after 5 minutes. Restore accepts the words with or without numbers. The phrase and confirmation screens are privacy-sensitive. They are covered while the screen is recorded, and again whenever the scene is not active, so the app switcher snapshot does not show the words. The phrase is not logged, not written to the backup file, and not kept after setup.

The phrase is turned into the BIP-39 seed with `bip39BackupSeed`. That 64-byte seed is the HKDF input for the backup bundle key. It is stored in the Keychain under `last1.wallet.backup` / `bip39-seed` with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and synchronizable set to false. The phrase itself is not stored. Setup seals an empty backup with `BackupKey.bip39Seed`, checks that `decryptBackup` opens it, and only then creates the holder key. If a later setup step fails, only the holder key, backup key, and backup file created by that attempt are removed.

The holder key comes from `SecureEnclaveKeyStore.generateSigningKey(requireUserPresence:)`. A device build uses the Secure Enclave. The simulator uses the package's software fallback. Credential rows are sealed with `EncryptedCredentialStore` in `Application Support/Last1Wallet/store`. That directory, including `credentials.sqlite`, is excluded from backup. `backup-bundle.json` is written to `Application Support/Last1Wallet/export`, which is not excluded. Adding or replacing credentials reseals that bundle with the Keychain seed, so a backup taken after setup still contains credentials added later. Export backup opens the system share sheet for that file.

If `setup.json` cannot be read, the credential store cannot be opened, or `backup-bundle.json` is already in the export folder, the app shows a recovery screen. That screen does not start setup again and does not call `save([])`. Setup refuses to replace a database, a backup bundle, or a backup seed that is already present. A failed setup deletes only the bundle, seed, and holder key that this attempt created. Keychain items left behind by a deleted app, including a Face ID wrap or an old passkey wrap, are removed only when there is no database, no `setup.json`, and no backup bundle. Restore from a file the user picks is described in `docs/M2_4_BACKUP.md`.

Face ID unlock is optional and does not complete setup. The 24-word phrase stays mandatory. On a device, `SecureEnclave.MLKEM768` wraps the existing store key for this setup id. That wrap can restore a missing store key on the same iPhone from the recovery screen. It does not replace the phrase, and it does not survive a lost device. See `docs/M2_3_FACE_ID.md` and `docs/M2_4_BACKUP.md`. The simulator uses software ML-KEM-768.

The credential list and detail show the claims inside the disclosures, the stored status, and `holder_binding`. A status of `not_checked` or `unchecked` is shown as "not checked".

Debug builds have Add test credential. It uses `issueSoftwareCredential` and `example.test` only. The test issuer needs a software holder key, so the button creates a credential in the simulator and refuses on a Secure Enclave device. Release builds do not compile that path.

Present and verify are described in `docs/M2_2_QR.md`. The holder picks disclosures, signs a fresh key-binding JWT, and shows a short-lived QR. Verifier mode scans it offline and does not store the claims.

A batch presentation takes its audience and nonce only from a verifier request. That request is the `L1R1` QR or the typed code, decoded with `VerifierRequestCode.decode`. The wallet does not accept an audience typed in on its own. A new audience can be added once per minute for a batch. The same audience reuses the copy it already has, so changing the audience on each present cannot use up the batch.

A signed verifier request sets the presentation audience to the authenticated `client_id`. The request object's own `aud` is accepted only when it is absent or `https://self-issued.me/v2`. An unsigned `L1R1` request whose audience is not a pinned verifier shows "claims to be" that id and can still be used, because this wallet's own verifier mode issues those codes. An unsigned request for a pinned `client_id` is refused. See `docs/M2_4_BACKUP.md`.

A single credential presentation and a key-binding signature use a fresh authentication context with no reuse window, so each one prompts. Batch issuance is the only path that reuses one context, for 60 seconds, while it signs the proof JWTs.

A missing status list, or a list older than its stored max age, leaves the copy presentable. The status is `not_checked`. A cached token that fails verification skips that copy for this presentation and does not delete its key or give the verifier a different copy. The next check tries the token again. A copy that was assigned to an audience stays assigned to that audience after a revoke or an error, and it is not given to a different audience.

Opening the wallet deletes holder keys that no stored credential and no remaining batch copy references. The setup holder key is kept. Status refresh does not delete those keys. Opening the wallet and refreshing status remove expired copies, revoked copies, and copies that were assigned and then replaced.

## Signing

The production bundle id is `app.last1.wallet`. `ios/Last1Wallet/Config/Signing.xcconfig` sets:

- `WALLET_BUNDLE_IDENTIFIER = app.last1.wallet`
- `WALLET_UI_TEST_BUNDLE_IDENTIFIER = app.last1.wallet.placeholder.uitests`
- `WALLET_UNIT_TEST_BUNDLE_IDENTIFIER = app.last1.wallet.placeholder.tests`
- `WALLET_DEVELOPMENT_TEAM = TEAMIDPLACEHOLDER`

The UI-test and unit-test ids stay different from the app id. Both are valid bundle ids.

`WALLET_DEVELOPMENT_TEAM` is not applied to the build. An unsigned build must not try to sign with that placeholder. Do not commit a real team ID. For a signed build, create `ios/Last1Wallet/Config/Signing.local.xcconfig` (gitignored) and set `DEVELOPMENT_TEAM` there. You can also pass that setting to `xcodebuild`. A device also needs a passcode, because the holder key, the record key, and the backup seed use `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`.

The app target's `ASSETCATALOG_COMPILER_APPICON_NAME` is `AppIcon`. `Last1Wallet/Assets.xcassets` holds that set as one 1024x1024 opaque iOS image, and `CFBundleIconName` is `AppIcon`. The artwork is the Last1 ID mark on that mark's dark background, with padding so the iOS corner mask does not clip it. `CFBundleDisplayName` and `CFBundleName` are `Last1 Wallet`. The home screen name is Last1 Wallet. Last1 ID stays the name of the identity service at last1.id.

The apple-app-site-association appID is `A5TF9D2CT7.app.last1.wallet`. That file is served from `wallet.last1.id`. The team ID stays out of xcconfig. The entitlements include `applinks:wallet.last1.id`. They also include `webcredentials:wallet.last1.id`, which the https OAuth callback needs. See `docs/M2_3_FACE_ID.md`.

The distribution certificate and the App Store provisioning profile are not in this tree.

## Deferred

- A test credential bound to a Secure Enclave key. The test issuer only accepts a software holder key.
- A signed build (`DEVELOPMENT_TEAM` in the gitignored local xcconfig).
