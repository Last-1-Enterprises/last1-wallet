import Foundation
import LocalAuthentication
import Security

enum PasskeyProviderCeremony {
    static func register(
        store: PasskeyStore,
        rpID: String,
        userName: String,
        userHandle: Data,
        clientDataHash: Data,
        supportedAlgorithms: [Int],
        excludedCredentialIDs: [Data] = [],
        authenticationContext: LAContext?
    ) throws -> (record: PasskeyRecord, attestationObject: Data, credentialID: Data) {
        _ = clientDataHash
        try PasskeyAlgorithm.refuseWalletRelyingParty(rpID)
        let algorithm = try PasskeyAlgorithm.choose(rpID: rpID, supportedAlgorithms: supportedAlgorithms)
        if !excludedCredentialIDs.isEmpty,
           try !store.records(relyingPartyID: rpID, allowedCredentialIDs: excludedCredentialIDs).isEmpty {
            throw PasskeyError(code: "excluded", message: "Last1 Wallet already has a passkey for this account on \(rpID).")
        }
        // The Last1 ID passkey never leaves this iPhone. Passkeys for other
        // sites are in the encrypted backup, so losing the iPhone does not
        // lock the person out of them.
        let generated = PasskeyAlgorithm.isLast1(rpID)
            ? try PasskeyKeyStore.generate(authenticationContext: authenticationContext)
            : try PasskeyKeyStore.generateForSite(algorithm: algorithm)
        let credentialID = randomCredentialID()
        let displayName = userName.trimmingCharacters(in: .whitespacesAndNewlines)
        let record = PasskeyRecord(
            credentialID: credentialID,
            relyingPartyID: rpID,
            userName: userName,
            userHandle: userHandle,
            displayName: displayName.isEmpty ? rpID : displayName,
            coseAlgorithm: algorithm,
            signCount: 0,
            createdAt: Date(),
            backend: generated.backend,
            publicKey: generated.publicKey
        )
        try store.insert(record, keyBlob: generated.blob)
        let authData = try WebAuthnPasskey.registrationAuthenticatorData(
            rpID: rpID,
            credentialID: credentialID,
            publicKey: generated.publicKey,
            algorithm: algorithm,
            signCount: 0,
            userPresent: true,
            userVerified: true,
            backedUp: record.isBackedUp
        )
        let attestation = WebAuthnPasskey.attestationObject(authenticatorData: authData)
        return (record, attestation, credentialID)
    }

    static func assert(
        store: PasskeyStore,
        record: PasskeyRecord,
        clientDataHash: Data,
        authenticationContext: LAContext?
    ) throws -> (authenticatorData: Data, signature: Data) {
        try PasskeyAlgorithm.refuseWalletRelyingParty(record.relyingPartyID)
        try PasskeyAlgorithm.requireUsable(rpID: record.relyingPartyID, coseAlgorithm: record.coseAlgorithm)
        // A backed-up key can be on two iPhones, whose counters would disagree
        // and look like a cloned key. Zero means "no counter" in WebAuthn.
        let signCount = record.isBackedUp ? 0 : try store.incrementSignCount(credentialID: record.credentialID)
        let authData = try WebAuthnPasskey.assertionAuthenticatorData(
            rpID: record.relyingPartyID,
            signCount: signCount,
            userPresent: true,
            userVerified: true,
            backedUp: record.isBackedUp
        )
        let blob = try store.keyBlob(credentialID: record.credentialID)
        let message = WebAuthnPasskey.signedBytes(authenticatorData: authData, clientDataHash: clientDataHash)
        let signature = try PasskeyKeyStore.sign(
            blob: blob,
            backend: record.backend,
            algorithm: record.coseAlgorithm,
            message: message,
            authenticationContext: authenticationContext
        )
        return (authData, signature)
    }

    static func randomCredentialID() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if status == errSecSuccess {
            return Data(bytes)
        }
        return Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
    }
}
