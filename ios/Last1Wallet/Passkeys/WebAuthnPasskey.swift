import CryptoKit
import Foundation

enum WebAuthnFlags {
    static let userPresent: UInt8 = 0x01
    static let userVerified: UInt8 = 0x04
    static let backupEligible: UInt8 = 0x08
    static let backedUp: UInt8 = 0x10
    static let attestedCredentialData: UInt8 = 0x40
}

enum WebAuthnPasskey {
    /// Stable AAGUID for every Last1 Wallet passkey. SHA-256 of a fixed label, first 16 bytes.
    static var aaguid: Data {
        let hash = SHA256.hash(data: Data(PasskeySharing.aaguidLabel.utf8))
        return Data(hash.prefix(16))
    }

    static func rpIDHash(_ rpID: String) -> Data {
        Data(SHA256.hash(data: Data(rpID.utf8)))
    }

    /// COSE_Key. ML-DSA-65 is an RFC 9964 AKP key: `{1: 7, 3: -49, -1: pub}`.
    /// ES256 is an RFC 9053 EC2 key on P-256: `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`.
    static func encodeCOSEKey(publicKey: Data, algorithm: Int = PasskeyAlgorithm.mlDSA65) throws -> Data {
        if algorithm == PasskeyAlgorithm.es256 {
            guard publicKey.count == 64 else {
                throw PasskeyError(code: "cose", message: "ES256 public keys are 64 bytes.")
            }
            return CBORCodec.encode(.map([
                .int(1): .int(2),
                .int(3): .int(algorithm),
                .int(-1): .int(1),
                .int(-2): .bytes(Data(publicKey.prefix(32))),
                .int(-3): .bytes(Data(publicKey.suffix(32))),
            ]))
        }
        guard publicKey.count == PasskeyAlgorithm.publicKeyByteCount else {
            throw PasskeyError(
                code: "cose",
                message: "ML-DSA-65 public keys are \(PasskeyAlgorithm.publicKeyByteCount) bytes."
            )
        }
        guard algorithm == PasskeyAlgorithm.mlDSA65 else {
            throw PasskeyError(code: "alg_unsupported", message: "Last1 Wallet encodes ML-DSA-65 (COSE -49) and ES256 (COSE -7) keys only.")
        }
        let map: [CBOR: CBOR] = [
            .int(1): .int(7),
            .int(3): .int(algorithm),
            .int(-1): .bytes(publicKey),
        ]
        return CBORCodec.encode(.map(map))
    }

    static func decodeCOSEKey(_ data: Data) throws -> (algorithm: Int, publicKey: Data) {
        let value = try CBORCodec.decode(data)
        guard case .map(let map) = value else {
            throw PasskeyError(code: "cose", message: "COSE key is not a map.")
        }
        guard case .unsigned(let kty)? = map[.int(1)] ?? map[.unsigned(1)], kty == 7 else {
            throw PasskeyError(code: "cose", message: "COSE key type must be AKP (7).")
        }
        let algorithm = try intValue(map[.int(3)] ?? map[.unsigned(3)], name: "alg")
        guard case .bytes(let publicKey)? = map[.int(-1)] ?? map[.negative(-1)] else {
            throw PasskeyError(code: "cose", message: "COSE AKP key is missing pub.")
        }
        guard algorithm == PasskeyAlgorithm.mlDSA65 else {
            throw PasskeyError(code: "alg_unsupported", message: "Last1 Wallet reads ML-DSA-65 (COSE -49) only.")
        }
        guard publicKey.count == PasskeyAlgorithm.publicKeyByteCount else {
            throw PasskeyError(code: "cose", message: "ML-DSA-65 public keys are \(PasskeyAlgorithm.publicKeyByteCount) bytes.")
        }
        return (algorithm, publicKey)
    }

    static func authenticatorData(
        rpID: String,
        flags: UInt8,
        signCount: UInt32,
        attested: AttestedCredentialData? = nil
    ) throws -> Data {
        var data = rpIDHash(rpID)
        data.append(flags)
        var count = signCount.bigEndian
        data.append(Data(bytes: &count, count: 4))
        if let attested {
            guard flags & WebAuthnFlags.attestedCredentialData != 0 else {
                throw PasskeyError(code: "authdata", message: "Attested credential data requires the AT flag.")
            }
            data.append(attested.bytes)
        } else if flags & WebAuthnFlags.attestedCredentialData != 0 {
            throw PasskeyError(code: "authdata", message: "AT flag was set without credential data.")
        }
        return data
    }

    static func registrationAuthenticatorData(
        rpID: String,
        credentialID: Data,
        publicKey: Data,
        algorithm: Int = PasskeyAlgorithm.mlDSA65,
        signCount: UInt32 = 0,
        userPresent: Bool = true,
        userVerified: Bool = true,
        backedUp: Bool = false
    ) throws -> Data {
        var flags: UInt8 = WebAuthnFlags.attestedCredentialData
        if userPresent { flags |= WebAuthnFlags.userPresent }
        if userVerified { flags |= WebAuthnFlags.userVerified }
        if backedUp { flags |= WebAuthnFlags.backupEligible | WebAuthnFlags.backedUp }
        let attested = try AttestedCredentialData(
            aaguid: aaguid,
            credentialID: credentialID,
            coseKey: encodeCOSEKey(publicKey: publicKey, algorithm: algorithm)
        )
        return try authenticatorData(rpID: rpID, flags: flags, signCount: signCount, attested: attested)
    }

    static func assertionAuthenticatorData(
        rpID: String,
        signCount: UInt32,
        userPresent: Bool = true,
        userVerified: Bool = true,
        backedUp: Bool = false
    ) throws -> Data {
        var flags: UInt8 = 0
        if userPresent { flags |= WebAuthnFlags.userPresent }
        if userVerified { flags |= WebAuthnFlags.userVerified }
        if backedUp { flags |= WebAuthnFlags.backupEligible | WebAuthnFlags.backedUp }
        return try authenticatorData(rpID: rpID, flags: flags, signCount: signCount)
    }

    /// `fmt: "none"` attestation object. Last1 ID verifies this map.
    static func attestationObject(authenticatorData: Data) -> Data {
        let map: [CBOR: CBOR] = [
            .text("fmt"): .text("none"),
            .text("attStmt"): .map([:]),
            .text("authData"): .bytes(authenticatorData),
        ]
        return CBORCodec.encode(.map(map))
    }

    static func decodeAttestationObject(_ data: Data) throws -> (fmt: String, authenticatorData: Data) {
        let value = try CBORCodec.decode(data)
        guard case .map(let map) = value else {
            throw PasskeyError(code: "attestation", message: "Attestation object is not a map.")
        }
        guard case .text(let fmt)? = map[.text("fmt")] else {
            throw PasskeyError(code: "attestation", message: "Attestation object is missing fmt.")
        }
        guard fmt == "none" else {
            throw PasskeyError(code: "attestation", message: "Last1 Wallet only produces fmt none.")
        }
        guard case .bytes(let authData)? = map[.text("authData")] else {
            throw PasskeyError(code: "attestation", message: "Attestation object is missing authData.")
        }
        return (fmt, authData)
    }

    static func signedBytes(authenticatorData: Data, clientDataHash: Data) -> Data {
        authenticatorData + clientDataHash
    }

    static func parseAuthenticatorData(_ data: Data) throws -> ParsedAuthenticatorData {
        guard data.count >= 37 else {
            throw PasskeyError(code: "authdata", message: "authenticatorData is too short.")
        }
        let rpIDHash = data.prefix(32)
        let flags = data[32]
        let signCount = data.subdata(in: 33..<37).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        var attested: ParsedAttestedCredentialData?
        if flags & WebAuthnFlags.attestedCredentialData != 0 {
            guard data.count >= 55 else {
                throw PasskeyError(code: "authdata", message: "Attested credential data is truncated.")
            }
            let aaguid = data.subdata(in: 37..<53)
            let credentialIDLength = Int(data[53]) << 8 | Int(data[54])
            let idStart = 55
            let idEnd = idStart + credentialIDLength
            guard data.count >= idEnd else {
                throw PasskeyError(code: "authdata", message: "Credential id is truncated.")
            }
            let credentialID = data.subdata(in: idStart..<idEnd)
            let coseKey = data.subdata(in: idEnd..<data.count)
            attested = ParsedAttestedCredentialData(
                aaguid: aaguid,
                credentialID: credentialID,
                coseKey: coseKey
            )
        }
        return ParsedAuthenticatorData(
            rpIDHash: Data(rpIDHash),
            flags: flags,
            signCount: signCount,
            attested: attested
        )
    }

    private static func intValue(_ value: CBOR?, name: String) throws -> Int {
        switch value {
        case .unsigned(let n) where n <= UInt64(Int.max):
            return Int(n)
        case .negative(let n):
            return Int(n)
        default:
            throw PasskeyError(code: "cose", message: "COSE key is missing \(name).")
        }
    }
}

struct AttestedCredentialData: Sendable {
    var aaguid: Data
    var credentialID: Data
    var coseKey: Data

    var bytes: Data {
        var data = aaguid
        let length = UInt16(credentialID.count).bigEndian
        var lengthBytes = length
        data.append(Data(bytes: &lengthBytes, count: 2))
        data.append(credentialID)
        data.append(coseKey)
        return data
    }

    init(aaguid: Data, credentialID: Data, coseKey: Data) throws {
        guard aaguid.count == 16 else {
            throw PasskeyError(code: "authdata", message: "AAGUID must be 16 bytes.")
        }
        guard credentialID.count >= 16, credentialID.count <= 1023 else {
            throw PasskeyError(code: "authdata", message: "Credential id length is out of range.")
        }
        self.aaguid = aaguid
        self.credentialID = credentialID
        self.coseKey = coseKey
    }
}

struct ParsedAuthenticatorData: Equatable, Sendable {
    var rpIDHash: Data
    var flags: UInt8
    var signCount: UInt32
    var attested: ParsedAttestedCredentialData?
}

struct ParsedAttestedCredentialData: Equatable, Sendable {
    var aaguid: Data
    var credentialID: Data
    var coseKey: Data
}
