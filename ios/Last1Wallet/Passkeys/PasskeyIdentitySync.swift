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

    /// Everything iOS can suggest above the keyboard. Throws when a saved list
    /// can't be read, so an unread list never clears the suggestions.
    static func allIdentities(_ environment: PasskeyEnvironment) throws -> [any ASCredentialIdentity] {
        let passkeys = try PasskeyStore(environment: environment).list()
        let logins = try PasswordVault(environment: environment).readableList()
        return passkeys.map { identity(from: $0) as any ASCredentialIdentity }
            + LoginIdentitySync.identities(from: logins)
    }

    /// iOS takes no suggestions while Last1 Wallet is off in AutoFill & Passwords.
    /// This sends what was saved before the person turned it on.
    static func refreshAll(_ environment: PasskeyEnvironment = .live) {
        ASCredentialIdentityStore.shared.getState { state in
            guard state.isEnabled else { return }
            Task {
                guard let identities = try? allIdentities(environment) else { return }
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
