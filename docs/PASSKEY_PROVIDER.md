# Last1 Wallet passkey provider

Last1 Wallet can save and use passkeys for any site, in place of a password manager or a hardware security key. The Credential Provider Extension shows up under iOS Settings > General > AutoFill & Passwords.

| Site | Key made | Where the private key is |
| --- | --- | --- |
| Last1 ID (`last1.id` and its subdomains) | ML-DSA-65 (COSE -49, RFC 9964) only | Secure Enclave, this iPhone only, never backed up |
| Any other site that accepts -49 | ML-DSA-65 | Keychain, and the encrypted backup |
| Any other site | ES256 (COSE -7) | Keychain, and the encrypted backup |

It does not create EdDSA or RSA credentials. Site passkeys set the backup eligible and backed up flags and always send a signature counter of 0, because the same key can be on two iPhones after a restore. Face ID or the passcode is asked for on every use.

This is separate from the wallet's own Face ID unlock on this iPhone (`docs/M2_3_FACE_ID.md`). The wallet does not register a platform passkey for `wallet.last1.id`. The provider is what last1.id and other relying parties see when the iPhone asks which passkey manager to use. If iOS still asks this provider for `wallet.last1.id`, the sheet tells the person to use Face ID on this iPhone.

Last1 ID uses lattice-only WebAuthn (`supportedAlgorithmIDs: [-49, -50]`, attestation `fmt` `none`). If a last1.id page's `pubKeyCredParams` has no -49, registration is refused instead of falling back.

## Use it from a computer

The browser shows a QR code (`FIDO:/...`) under "Use your phone or tablet". Scan it with the iPhone's Camera, then choose Last1 Wallet. Bluetooth must be on for both. iOS runs that exchange and calls the extension like any other request. The wallet's own Scan button hands the code to iOS, and says to use the Camera if iOS won't take it.

Test on a real iPhone, for a site that uses the passkey as a second factor: add it from a computer, sign out, and sign in again with it.

## Enable it on an iPhone

Test Debug builds on device. Team `A5TF9D2CT7`.

1. Put `DEVELOPMENT_TEAM = A5TF9D2CT7` in gitignored `ios/Last1Wallet/Config/Signing.local.xcconfig`. Do not commit that file.
2. In the Apple Developer portal, for team `A5TF9D2CT7`:
   - App ID `app.last1.wallet`: AutoFill Credential Provider, App Groups, Keychain Sharing, Associated Domains (OAuth applinks), iCloud Documents with container `iCloud.app.last1.wallet` (automatic backup).
   - App ID `app.last1.wallet.passkey`: AutoFill Credential Provider, App Groups, Keychain Sharing. iOS 26.
   - App Group `group.app.last1.wallet` on both IDs.
   - Keychain access group `$(AppIdentifierPrefix)app.last1.wallet` (the team prefix plus `app.last1.wallet`) on both IDs.
   - Development profiles that include this iPhone for both IDs.
3. Install the signed Debug build. The iPhone needs a passcode. Face ID is used when a passkey is created or asserted.
4. Settings > Passwords > Password Options (or AutoFill). Turn on AutoFill Passwords and Passkeys. Enable **Last1 Wallet**.
5. Open Last1 Wallet > Security > Passkeys. That list is empty until a site creates one.

## Test against last1.id

Use a last1.id build that advertises lattice-only passkeys. A production last1.id that still advertises ES256 will be refused by this provider.

1. In Safari (or the last1.id app sign-in sheet), start passkey registration for an account on `last1.id`.
2. Choose Last1 Wallet when iOS asks which provider to use.
3. Confirm Face ID or the passcode. The sheet should say ML-DSA-65 (COSE -49).
4. Sign in again with that passkey. Last1 Wallet should assert. last1.id verifies `authenticatorData || SHA-256(clientDataJSON)` with the AKP COSE key (`kty` 7, `alg` -49, `pub` 1952 bytes).
5. In Last1 Wallet > Security > Passkeys, the `last1.id` row should appear. Rename it. Delete it with the confirmation dialog, then confirm last1.id can no longer use that credential.

If a last1.id page only sends ES256 (`-7`) or RS256 (`-257`), the extension refuses. Do not fall back there.

## What the build contains

- App extension `Last1PasskeyProvider` (`app.last1.wallet.passkey`), deployment target iOS 26.
- Shared app group `group.app.last1.wallet` and keychain access group `$(AppIdentifierPrefix)app.last1.wallet`.
- For Last1 ID, Secure Enclave `CryptoKit.SecureEnclave.MLDSA65` on device. The simulator has no enclave, so unit tests use software `MLDSA65` and skip if the simulator is older than iOS 26.
- Attestation `fmt` `none`. User verification is Face ID or the device passcode on every create and assert.
- Last1 ID passkeys are device-bound and not in the backup. Passkeys for other sites are in it.

## Entitlements

| Capability | App `app.last1.wallet` | Extension `app.last1.wallet.passkey` |
| --- | --- | --- |
| AutoFill Credential Provider | yes | yes |
| App Group `group.app.last1.wallet` | yes | yes |
| Keychain Sharing `$(AppIdentifierPrefix)app.last1.wallet` | yes (keep the existing `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)` group too) | yes, that shared group only |
| Associated Domains `applinks:wallet.last1.id` | yes, for OAuth | no |

Unsigned CI builds do not need a profile. A device Debug build does.

## Last1 Wallet as the Last1 ID passkey

After the wallet signs in to Last1 ID (Get my Last1 ID credential), it links one ML-DSA-65 passkey to that account while the access token is fresh:

1. `GET /api/wallet-approval/passkey-config` with the bearer returns `rp_id` and `identity_id`.
2. Face ID, then a Secure Enclave ML-DSA-65 key is made and saved as a normal passkey record for `rp_id` (user handle = the identity UUID's 16 bytes, the same user id last1.id uses for WebAuthn).
3. The key signs `last1id-wallet-passkey-link-v1\nissuer=…\nidentity=…\ncredential_id=…` and `POST /api/wallet-approval/passkeys` stores it. The bearer is not kept.

That one key then signs in two ways:

- **WebAuthn** through this provider, where iOS passes ML-DSA (-49) through.
- **Approval**: last1.id's "Sign in with Last1 Wallet" shows a QR (`last1id://wallet-approval?...`) or, on a phone, a link (`https://wallet.last1.id/approve?...`, same query). The wallet checks the issuer, purpose, algorithm and expiry, shows a confirm sheet, asks for Face ID, signs the binding and posts it to `/api/wallet-approval/sessions/:id/complete`. No token is needed: last1.id finds the account from the linked key. This works whatever iOS allows for third-party passkey providers.

## Out of scope here

- Hosted `POST /oauth/token/verify`. The wallet verifies ML-DSA-65 on device.
- Live syncing between two iPhones. A restore copies site passkeys once.
- Importing passkeys from another password manager.
- ML-DSA-44 and ML-DSA-87 (`-48`, `-50`) key generation.
