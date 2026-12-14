# M2.3 Face ID unlock

The 24-word recovery phrase is still required to create the wallet. Face ID is an optional quick unlock for the credential-store key on this iPhone. It does not replace the phrase. It does not survive a lost device, because the wrapping key never leaves the Secure Enclave on this phone. It is not an SD-JWT holder key. Holder keys stay in `SecureEnclaveKeyStore`.

Passkey recovery of a backup file is not offered. The phrase and a backup file saved in Files are the recovery methods. See `docs/M2_4_BACKUP.md`.

The wrapping key is `SecureEnclave.MLKEM768`, not ML-DSA. ML-KEM is a key-encapsulation mechanism, so it can wrap the 32-byte record key. ML-DSA-65 is a signature scheme and is not used here. Encapsulate produces a shared secret. HKDF-SHA256 (`last1-wallet-device-unlock-v1`) turns that secret into an AES-256 wrapping key. AES-GCM seals the record key. Additional data is the prefix `record-key-v1`, then the algorithm `mlkem768`, then this wallet's setup id.

The Secure Enclave private key never leaves the enclave. The keychain item holds the enclave `dataRepresentation` under `record-key-mlkem-key`, with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and synchronizable set to false. Access control is `.privateKeyUsage` and `.biometryCurrentSet`, or `.userPresence` if current-set biometry cannot be created. The wrap JSON is a separate item, `record-key-mlkem-wrap`. A new setup deletes any wrap that is already there.

The iOS simulator has no Secure Enclave, so unit tests use software `MLKEM768` and label the backend as a fallback. macOS package tests use that same software path. An iOS device build never takes that branch.

If the record key is missing and a Face ID wrap for this wallet exists, the recovery screen offers Face ID unlock and then opens the wallet. Remove deletes the wrap and the enclave key from this wallet. It does not delete credentials or the backup file.

This wallet does not register a platform passkey. Associated domains keep `applinks:wallet.last1.id` for OAuth. They also include `webcredentials:wallet.last1.id`, only because the https OAuth callback needs it. The ML-DSA-65 AutoFill provider is for other sites. If iOS still asks that provider for `wallet.last1.id`, the sheet says to use Face ID on this iPhone instead of "This site is not lattice-only".

## Device build

1. Put the Apple Team ID in `ios/Last1Wallet/Config/Signing.local.xcconfig` as `DEVELOPMENT_TEAM`. That file is gitignored. Do not commit the team ID. `WALLET_DEVELOPMENT_TEAM` stays `TEAMIDPLACEHOLDER` and is not applied to the build. Do not put the team ID in `Signing.xcconfig`.
2. The production bundle id is `app.last1.wallet` (`WALLET_BUNDLE_IDENTIFIER` in `Signing.xcconfig`). The test targets stay on `app.last1.wallet.placeholder.uitests` and `app.last1.wallet.placeholder.tests`, which are unique and valid.
3. `wallet.last1.id` serves the apple-app-site-association file at `https://wallet.last1.id/.well-known/apple-app-site-association` for OAuth applinks. The appID is `A5TF9D2CT7.app.last1.wallet`. That value is already public in the AASA. Do not put the team ID in xcconfig.
4. On an iOS 26 device with a passcode and Face ID, install a signed build. Create the wallet with the 24-word phrase. Tap Unlock with Face ID on this iPhone, confirm Face ID, and confirm the notice says unlock is on. Remove it and add it again. Remove does not delete credentials or the backup. Delete the store key on that device, relaunch, and use Unlock with Face ID on this iPhone. Confirm the wallet opens, the holder key label stays Secure Enclave, and a wrap from a different wallet does not restore.

The entitlements are `applinks:$(WALLET_PASSKEY_RP_ID)` and `webcredentials:$(WALLET_PASSKEY_RP_ID)`. Both resolve to `wallet.last1.id`. webcredentials is there for the https OAuth callback, not for a platform passkey.

## Migration

A launch deletes the old platform-passkey PRF wraps (`record-key-passkey-wrap` and `backup-key-passkey-wrap`). Credentials, the backup file, the store key, and the 24-word seed stay. A leftover passkey in a password manager is not deleted. After that cleanup, Face ID unlock is off until the person turns it on. If the store key was already missing and only a passkey wrap remained, the recovery screen asks for the 24-word phrase.
