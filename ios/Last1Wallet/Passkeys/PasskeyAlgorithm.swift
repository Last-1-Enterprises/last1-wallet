import Foundation

/// Which passkeys Last1 Wallet makes.
///
/// Last1 ID gets ML-DSA-65 (COSE -49) and nothing else. Any other site gets
/// ML-DSA-65 when it accepts it, and ES256 (COSE -7) when it does not.
enum PasskeyAlgorithm {
    static let mlDSA65 = -49
    static let es256 = -7
    static let rs256 = -257

    static let publicKeyByteCount = 1952
    static let signatureByteCount = 3309
    static let seedByteCount = 32

    static let walletRelyingPartyID = "wallet.last1.id"
    static let walletRelyingPartyMessage =
        "Last1 Wallet does not create a passkey for itself. Unlock with Face ID on this iPhone from Settings, Security. The 24-word phrase is still how you recover."

    static func refuseWalletRelyingParty(_ rpID: String) throws {
        guard rpID != walletRelyingPartyID else {
            throw PasskeyError(code: "wallet_rp", message: walletRelyingPartyMessage)
        }
    }

    /// Last1 ID's own sites never fall back to a classical key.
    static func isLast1(_ rpID: String) -> Bool {
        let host = rpID.lowercased()
        return host == "last1.id" || host.hasSuffix(".last1.id")
    }

    /// The kind of key to make for a site, from the kinds it accepts.
    static func choose(rpID: String, supportedAlgorithms: [Int]) throws -> Int {
        // WebAuthn: a site that lists nothing accepts ES256 and RS256.
        let supported = Set(supportedAlgorithms.isEmpty ? [es256, rs256] : supportedAlgorithms)
        if supported.contains(mlDSA65) { return mlDSA65 }
        if isLast1(rpID) {
            throw PasskeyError(
                code: "alg_unsupported",
                message: "Last1 ID passkeys are post-quantum (ML-DSA-65) only, and this page did not ask for one."
            )
        }
        if supported.contains(es256) { return es256 }
        throw PasskeyError(
            code: "alg_unsupported",
            message: "This site asked for a kind of passkey Last1 Wallet can't make. It makes ML-DSA-65 and ES256 passkeys."
        )
    }

    static func requireUsable(rpID: String, coseAlgorithm: Int) throws {
        guard coseAlgorithm == mlDSA65 || (coseAlgorithm == es256 && !isLast1(rpID)) else {
            throw PasskeyError(code: "alg_unsupported", message: "Last1 Wallet can't use this kind of passkey for \(rpID).")
        }
    }

    static func label(_ coseAlgorithm: Int) -> String {
        switch coseAlgorithm {
        case mlDSA65: "Post-quantum (ML-DSA-65)"
        case es256: "Standard (ES256)"
        default: "Unknown"
        }
    }
}
