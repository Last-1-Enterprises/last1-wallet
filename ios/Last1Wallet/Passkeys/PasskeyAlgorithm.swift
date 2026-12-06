import Foundation

/// Lattice-only passkey policy. Last1 Wallet mints ML-DSA-65 (COSE -49) only.
enum PasskeyAlgorithm {
    static let mlDSA44 = -48
    static let mlDSA65 = -49
    static let mlDSA87 = -50
    static let es256 = -7
    static let eddsa = -8
    static let rs256 = -257

    static let publicKeyByteCount = 1952
    static let signatureByteCount = 3309
    static let seedByteCount = 32

    static let lattice: Set<Int> = [mlDSA44, mlDSA65, mlDSA87]
    static let classical: Set<Int> = [es256, eddsa, -35, -36, rs256]

    static let walletRelyingPartyID = "wallet.last1.id"
    static let walletRelyingPartyMessage =
        "Last1 Wallet does not create a passkey for itself. Unlock with Face ID on this iPhone from Settings, Security. The 24-word phrase is still how you recover."

    static func refuseWalletRelyingParty(_ rpID: String) throws {
        guard rpID != walletRelyingPartyID else {
            throw PasskeyError(code: "wallet_rp", message: walletRelyingPartyMessage)
        }
    }

    static func requireMLDSA65(supportedAlgorithms: [Int]) throws {
        let supported = Set(supportedAlgorithms)
        if supported.contains(mlDSA65) {
            return
        }
        if !supported.isDisjoint(with: lattice) {
            throw PasskeyError(
                code: "alg_mismatch",
                message: "Last1 Wallet creates ML-DSA-65 passkeys (COSE -49) only. This site asked for a different lattice algorithm."
            )
        }
        throw PasskeyError(
            code: "alg_unsupported",
            message: "This site does not support post-quantum passkeys (COSE -49). Last1 Wallet does not create ES256, EdDSA, or RSA credentials."
        )
    }

    static func refuseClassicalAssertion(coseAlgorithm: Int) throws {
        guard coseAlgorithm == mlDSA65 else {
            throw PasskeyError(
                code: "alg_unsupported",
                message: "This Last1 passkey is not ML-DSA-65. Last1 Wallet will not assert ES256, EdDSA, or RSA credentials."
            )
        }
    }
}
