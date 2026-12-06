@preconcurrency import AuthenticationServices
import Foundation

enum PasskeyIdentitySync {
    static func identity(from record: PasskeyRecord) -> ASPasskeyCredentialIdentity {
        return ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: record.relyingPartyID,
            userName: record.userName,
            credentialID: record.credentialID,
            userHandle: record.userHandle,
            recordIdentifier: record.id
        )
    }

    static func save(_ record: PasskeyRecord) {
        replace(adding: [record], removing: [])
    }

    static func remove(_ record: PasskeyRecord) {
        replace(adding: [], removing: [record])
    }

    static func replaceAll(_ records: [PasskeyRecord]) {
        let identities = records.map(identity(from:))
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task {
                try? await ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities)
            }
        }
    }

    private static func replace(adding: [PasskeyRecord], removing: [PasskeyRecord]) {
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task {
                if !removing.isEmpty {
                    try? await ASCredentialIdentityStore.shared.removeCredentialIdentities(removing.map(identity(from:)))
                }
                if !adding.isEmpty {
                    try? await ASCredentialIdentityStore.shared.saveCredentialIdentities(adding.map(identity(from:)))
                }
            }
        }
    }
}
