# Secure Enclave manual check (acceptance test 6)

The iOS simulator has no Secure Enclave. CI runs the simulator fallback: a CryptoKit `MLDSA65` software key in the Keychain, a 3309-byte signature, and a check that those seed bytes are not in the GRDB file. A device build never takes that branch. Simulator credentials must set `holder_binding` to `software`.

Run this on a passcode-protected iPhone before trusting a device build. It is a manual procedure. It is not an XCUITest, because user presence needs a person.

1. Install a Debug build of a host that links `Last1WalletCore` on the device. Confirm the build is not the simulator (`targetEnvironment(simulator)` is false). `SecureEnclaveKeyStore.backend` is `secureEnclave`.
2. Call `generateSigningKey(requireUserPresence: true)`. Creating the key does not prompt. `.userPresence` is enforced when the private key is used, not when it is created. A failed creation does not leave a software key.
3. In the Keychain, the item service is `last1.wallet.holder` (or the service passed to the store). Accessibility is `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. The item is not synchronizable.
4. Copy the stored bytes. `MLDSA65.PrivateKey(seedRepresentation:)` must throw. Those bytes are the Secure Enclave `dataRepresentation`, a key reference, not the 32-byte seed.
5. Call `sign(keyId:data:)`. The device prompts for Face ID, Touch ID, or the passcode, because `.userPresence` applies on use. Cancelling the prompt must fail the call. The signature is 3309 bytes. `MLDSA65.PublicKey(rawRepresentation:)` of the public key from step 2 verifies it. `simulatorFallbackKeyBytes` throws `export_forbidden`.
6. Confirm the credential database (`credentials.sqlite`) does not contain the keychain bytes or the AES-GCM record key. The database file protection is Complete, and the file is excluded from backup.

The access control used for the enclave key is `.privateKeyUsage` and `.userPresence` with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`.
