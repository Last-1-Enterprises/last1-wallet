import CryptoKit
import Foundation

public struct WalletError: Error, Equatable, Sendable {
    public var code: String
    public var message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public extension Data {
    /// Base64url without padding, as used by JWS and SD-JWT.
    @_spi(Testing)
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    @_spi(Testing)
    init?(base64URLEncoded string: String) {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".unicodeScalars)
        guard string.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        var padded = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let remainder = padded.count % 4
        if remainder > 0 {
            padded += String(repeating: "=", count: 4 - remainder)
        }
        self.init(base64Encoded: padded)
    }
}

func sha256(_ data: Data) -> Data {
    Data(SHA256.hash(data: data))
}

func sha256Base64URL(_ data: Data) -> String {
    sha256(data).base64URLEncodedString()
}

func sha256Base64URL(_ string: String) -> String {
    sha256Base64URL(Data(string.utf8))
}

func timingSafeEqual(_ left: String, _ right: String) -> Bool {
    let a = Array(left.utf8)
    let b = Array(right.utf8)
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for index in a.indices {
        diff |= a[index] ^ b[index]
    }
    return diff == 0
}

func randomBytes(_ count: Int) -> Data {
    var data = Data(count: count)
    var generator = SystemRandomNumberGenerator()
    for index in 0..<count {
        data[index] = UInt8.random(in: .min ... .max, using: &generator)
    }
    return data
}
