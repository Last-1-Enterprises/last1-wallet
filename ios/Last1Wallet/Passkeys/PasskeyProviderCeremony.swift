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
        authenticationContext: LAContext?
    ) throws -> (record: PasskeyRecord, attestationObject: Data, credentialID: Data) {
        _ = clientDataHash
        try PasskeyAlgorithm.refuseWalletRelyingParty(rpID)
        try PasskeyAlgorithm.requireMLDSA65(supportedAlgorithms: supportedAlgorithms)
        let generated = try PasskeyKeyStore.generate(authenticationContext: authenticationContext)
        let credentialID = randomCredentialID()
        let displayName = userName.trimmingCharacters(in: .whitespacesAndNewlines)
        let record = PasskeyRecord(
            credentialID: credentialID,
            relyingPartyID: rpID,
            userName: userName,
            userHandle: userHandle,
            displayName: displayName.isEmpty ? rpID : displayName,
            coseAlgorithm: PasskeyAlgorithm.mlDSA65,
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
            signCount: 0,
            userPresent: true,
            userVerified: true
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
        try PasskeyAlgorithm.refuseClassicalAssertion(coseAlgorithm: record.coseAlgorithm)
        let signCount = try store.incrementSignCount(credentialID: record.credentialID)
        let authData = try WebAuthnPasskey.assertionAuthenticatorData(
            rpID: record.relyingPartyID,
            signCount: signCount,
            userPresent: true,
            userVerified: true
        )
        let blob = try store.keyBlob(credentialID: record.credentialID)
        let message = WebAuthnPasskey.signedBytes(authenticatorData: authData, clientDataHash: clientDataHash)
        let signature = try PasskeyKeyStore.sign(
            blob: blob,
            backend: record.backend,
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
