# M2.3 passkey PRF

The 24-word recovery phrase is still required to create the wallet. A passkey is an optional quick unlock for the credential-store key on this device. It does not replace the phrase. It does not survive a lost device, because the wrap lives in the same device-only Keychain as the store key. It is not an SD-JWT holder key. Holder keys stay in `SecureEnclaveKeyStore`.

Passkey recovery of a backup file is M2.4. It wraps the backup seed, not this store key. See `docs/M2_4_BACKUP.md`.

The relying party is `wallet.last1.id`. Last1 ID account sign-in stays on `last1.id`. The wallet uses a different rpID so a wallet passkey does not show up in last1.id web sign-in sheets. This wallet does not register the passkey with Last1 ID. This repo does not change last1.id.

PRF output is HKDF-SHA256 into a 32-byte wrapping key (`last1-wallet-record-key-wrap-v1`). The salt stored with the wrap is reused as the WebAuthn PRF input and as the HKDF salt. That key seals the 32-byte `record-key` with AES-GCM. The additional authenticated data is the prefix `record-key-v1`, then a big-endian length and the credential id, then a big-endian length and this wallet's setup id. A wrap from a previous wallet cannot restore that wallet's key. The wrap is stored in the store Keychain account `record-key-passkey-wrap`, not in the holder-key service. A new setup deletes any wrap that is already there. A setup file from before setup ids existed is given a new id and rewritten. A wrap that has no wallet id is deleted during that rewrite. If the record key is missing and a wrap for this wallet exists, the recovery screen offers quick unlock and then opens the wallet.

Remove deletes that wrap from this wallet. It does not delete the passkey from the password manager.

If registration says PRF is supported but returns no output, the app asserts with the same salt before it gives up. It says PRF is unavailable only when support is false. The simulator takes that path and does not present a system sheet.

## What Ryan does

1. Put the Apple Team ID in `ios/Last1Wallet/Config/Signing.local.xcconfig` as `DEVELOPMENT_TEAM`. That file is gitignored. Do not commit the team ID. `WALLET_DEVELOPMENT_TEAM` stays `TEAMIDPLACEHOLDER` and is not applied to the build. Do not put the team ID in `Signing.xcconfig`.
2. The production bundle id is `app.last1.wallet` (`WALLET_BUNDLE_IDENTIFIER` in `Signing.xcconfig`). The test targets stay on `app.last1.wallet.placeholder.uitests` and `app.last1.wallet.placeholder.tests`, which are unique and valid.
3. `wallet.last1.id` must serve the apple-app-site-association file at `https://wallet.last1.id/.well-known/apple-app-site-association` as `application/json`, with no redirect, before a signed build can register. The appID is `A5TF9D2CT7.app.last1.wallet`. That value is already public in the AASA. Do not put the team ID in xcconfig. Do not put this file on `last1.id`.
4. On an iOS 18 device with a passcode, install a signed build. Create the wallet with the 24-word phrase. Tap Add passkey quick unlock, complete the system sheet, and confirm the notice says quick unlock is on. Remove it and add it again. Remove does not delete the passkey from the password manager. Delete the store key on that device, relaunch, and use Quick unlock with passkey. Confirm the wallet opens, the holder key label stays Secure Enclave, and a different wallet's wrap does not restore. A roaming key, or a device that returns no PRF support, should show the fallback and leave the phrase as the recovery method.

The entitlements are `webcredentials:$(WALLET_PASSKEY_RP_ID)` and `applinks:$(WALLET_PASSKEY_RP_ID)`. Both resolve to `wallet.last1.id`. There is one of each. They do not contain the Team ID.

## apple-app-site-association

`wallet.last1.id` serves this file. The served file uses the same appID for applinks.

```json
{
  "webcredentials": {
    "apps": ["A5TF9D2CT7.app.last1.wallet"]
  }
}
```
