import CryptoKit
import Foundation

/// A site's two-factor setup: the shared key and how to turn it into the
/// 6-digit code that changes every 30 seconds (TOTP, RFC 6238).
struct OneTimeCode: Equatable, Sendable {
    enum Algorithm: String, Sendable {
        case sha1 = "SHA1"
        case sha256 = "SHA256"
        case sha512 = "SHA512"
    }

    let key: Data
    let algorithm: Algorithm
    let digits: Int
    let period: Int

    init(key: Data, algorithm: Algorithm = .sha1, digits: Int = 6, period: Int = 30) throws {
        guard !key.isEmpty, (6...8).contains(digits), (1...3600).contains(period) else {
            throw PasskeyError(code: "code", message: "Last1 Wallet can't make this kind of two-factor code.")
        }
        self.key = key
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
    }

    /// Reads a scanned QR code (otpauth://totp/...) or a setup key typed from
    /// the site, such as "abcd efgh ijkl mnop".
    init(_ raw: String) throws {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = text.lowercased()
        if lower.hasPrefix("otpauth-migration:") {
            throw PasskeyError(code: "code", message: "That is an export of many codes from Google Authenticator. Add them one at a time, with the setup key or QR code from each site.")
        }
        guard text.contains(":") else {
            guard let key = Base32.decode(text) else {
                throw PasskeyError(code: "code", message: "That is not a setup key. It has only letters and the digits 2 to 7.")
            }
            try self.init(key: key)
            return
        }
        guard let parts = URLComponents(string: text), parts.scheme?.lowercased() == "otpauth" else {
            throw PasskeyError(code: "code", message: "That is not a two-factor setup code.")
        }
        guard parts.host?.lowercased() == "totp" else {
            throw PasskeyError(code: "code", message: "Last1 Wallet can't make this kind of two-factor code.")
        }
        var values: [String: String] = [:]
        for item in parts.queryItems ?? [] { values[item.name.lowercased()] = item.value }
        guard let key = values["secret"].flatMap(Base32.decode),
              let algorithm = Self.algorithm(named: values["algorithm"] ?? "SHA1"),
              let digits = Int(values["digits"] ?? "6"),
              let period = Int(values["period"] ?? "30") else {
            throw PasskeyError(code: "code", message: "That two-factor setup code is damaged.")
        }
        try self.init(key: key, algorithm: algorithm, digits: digits, period: period)
    }

    static func algorithm(named name: String) -> Algorithm? {
        Algorithm(rawValue: name.uppercased().replacingOccurrences(of: "-", with: ""))
    }

    /// The form that is stored and backed up. Other authenticator apps read it.
    var uri: String {
        "otpauth://totp/Last1?secret=\(Base32.encode(key))&algorithm=\(algorithm.rawValue)&digits=\(digits)&period=\(period)"
    }

    func code(at date: Date = Date()) -> String {
        let counter = UInt64(max(0, date.timeIntervalSince1970)) / UInt64(period)
        let message = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
        let symmetric = SymmetricKey(data: key)
        let hash: [UInt8]
        switch algorithm {
        case .sha1: hash = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: symmetric))
        case .sha256: hash = Array(HMAC<SHA256>.authenticationCode(for: message, using: symmetric))
        case .sha512: hash = Array(HMAC<SHA512>.authenticationCode(for: message, using: symmetric))
        }
        let offset = Int(hash[hash.count - 1] & 0x0f)
        let number = hash[offset..<offset + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) } & 0x7fff_ffff
        let modulus = (0..<digits).reduce(UInt32(1)) { value, _ in value * 10 }
        let text = String(number % modulus)
        return String(repeating: "0", count: digits - text.count) + text
    }

    func secondsLeft(at date: Date = Date()) -> Int {
        period - Int(max(0, date.timeIntervalSince1970)) % period
    }
}

/// RFC 4648 base32, the way sites write setup keys.
enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    static func encode(_ data: Data) -> String {
        var output: [UInt8] = []
        var buffer = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8 | Int(byte)) & 0xffff
            bits += 8
            while bits >= 5 {
                bits -= 5
                output.append(alphabet[buffer >> bits & 31])
            }
        }
        if bits > 0 { output.append(alphabet[buffer << (5 - bits) & 31]) }
        return String(decoding: output, as: UTF8.self)
    }

    /// Ignores case, spaces, dashes and padding. Nil when empty or when any
    /// other character is in it.
    static func decode(_ text: String) -> Data? {
        var output = Data()
        var buffer = 0
        var bits = 0
        for character in text.uppercased().utf8 {
            if character == UInt8(ascii: " ") || character == UInt8(ascii: "-") || character == UInt8(ascii: "=") { continue }
            guard let value = alphabet.firstIndex(of: character) else { return nil }
            buffer = (buffer << 5 | value) & 0xffff
            bits += 5
            if bits >= 8 {
                bits -= 8
                output.append(UInt8(buffer >> bits & 0xff))
            }
        }
        return output.isEmpty ? nil : output
    }
}
