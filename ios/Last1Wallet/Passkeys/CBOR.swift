import Foundation

/// Minimal definite-length CBOR for WebAuthn attestation objects and COSE keys.
/// Maps are encoded in CTAP2 canonical order (sorted by encoded key bytes).
enum CBOR: Equatable, Sendable {
    case unsigned(UInt64)
    case negative(Int64)
    case bytes(Data)
    case text(String)
    case array([CBOR])
    case map([CBOR: CBOR])

    static func int(_ value: Int) -> CBOR {
        if value >= 0 {
            return .unsigned(UInt64(value))
        }
        return .negative(Int64(value))
    }
}

enum CBORCodec {
    static func encode(_ value: CBOR) -> Data {
        switch value {
        case .unsigned(let n):
            return encodeHead(major: 0, value: n)
        case .negative(let n):
            let encoded = UInt64(bitPattern: Int64(-1 - n))
            return encodeHead(major: 1, value: encoded)
        case .bytes(let data):
            var out = encodeHead(major: 2, value: UInt64(data.count))
            out.append(data)
            return out
        case .text(let string):
            let utf8 = Data(string.utf8)
            var out = encodeHead(major: 3, value: UInt64(utf8.count))
            out.append(utf8)
            return out
        case .array(let items):
            var out = encodeHead(major: 4, value: UInt64(items.count))
            for item in items {
                out.append(encode(item))
            }
            return out
        case .map(let pairs):
            let encodedPairs = pairs.map { (encode($0.key), encode($0.value)) }
            let sorted = encodedPairs.sorted { lhs, rhs in
                lhs.0.lexicographicallyPrecedes(rhs.0)
            }
            var out = encodeHead(major: 5, value: UInt64(sorted.count))
            for pair in sorted {
                out.append(pair.0)
                out.append(pair.1)
            }
            return out
        }
    }

    static func decode(_ data: Data) throws -> CBOR {
        var offset = 0
        let value = try decode(data, offset: &offset)
        guard offset == data.count else {
            throw PasskeyError(code: "cbor", message: "CBOR had trailing bytes.")
        }
        return value
    }

    static func decode(_ data: Data, offset: inout Int) throws -> CBOR {
        let first = try next(data, offset: &offset)
        let major = first >> 5
        let additional = first & 0x1F
        let argument = try readArgument(additional, data: data, offset: &offset)
        switch major {
        case 0:
            return .unsigned(argument)
        case 1:
            let n = Int64(bitPattern: ~argument)
            return .negative(n)
        case 2:
            return .bytes(try slice(data, offset: &offset, count: Int(argument)))
        case 3:
            let bytes = try slice(data, offset: &offset, count: Int(argument))
            guard let text = String(data: bytes, encoding: .utf8) else {
                throw PasskeyError(code: "cbor", message: "CBOR text was not UTF-8.")
            }
            return .text(text)
        case 4:
            var items: [CBOR] = []
            items.reserveCapacity(Int(argument))
            for _ in 0..<argument {
                items.append(try decode(data, offset: &offset))
            }
            return .array(items)
        case 5:
            var pairs: [CBOR: CBOR] = [:]
            pairs.reserveCapacity(Int(argument))
            for _ in 0..<argument {
                let key = try decode(data, offset: &offset)
                let value = try decode(data, offset: &offset)
                pairs[key] = value
            }
            return .map(pairs)
        default:
            throw PasskeyError(code: "cbor", message: "Unsupported CBOR major type.")
        }
    }

    private static func encodeHead(major: UInt8, value: UInt64) -> Data {
        let hi = major << 5
        if value < 24 {
            return Data([hi | UInt8(value)])
        }
        if value <= UInt64(UInt8.max) {
            return Data([hi | 24, UInt8(value)])
        }
        if value <= UInt64(UInt16.max) {
            var out = Data([hi | 25])
            out.append(UInt8(value >> 8))
            out.append(UInt8(value & 0xFF))
            return out
        }
        if value <= UInt64(UInt32.max) {
            var out = Data([hi | 26])
            for shift in [24, 16, 8, 0] {
                out.append(UInt8((value >> shift) & 0xFF))
            }
            return out
        }
        var out = Data([hi | 27])
        for shift in [56, 48, 40, 32, 24, 16, 8, 0] {
            out.append(UInt8((value >> shift) & 0xFF))
        }
        return out
    }

    private static func readArgument(_ additional: UInt8, data: Data, offset: inout Int) throws -> UInt64 {
        if additional < 24 {
            return UInt64(additional)
        }
        switch additional {
        case 24:
            return UInt64(try next(data, offset: &offset))
        case 25:
            let hi = UInt64(try next(data, offset: &offset))
            let lo = UInt64(try next(data, offset: &offset))
            return (hi << 8) | lo
        case 26:
            var value: UInt64 = 0
            for _ in 0..<4 {
                value = (value << 8) | UInt64(try next(data, offset: &offset))
            }
            return value
        case 27:
            var value: UInt64 = 0
            for _ in 0..<8 {
                value = (value << 8) | UInt64(try next(data, offset: &offset))
            }
            return value
        default:
            throw PasskeyError(code: "cbor", message: "Indefinite CBOR is not used for passkeys.")
        }
    }

    private static func next(_ data: Data, offset: inout Int) throws -> UInt8 {
        guard offset < data.count else {
            throw PasskeyError(code: "cbor", message: "CBOR ended early.")
        }
        let byte = data[offset]
        offset += 1
        return byte
    }

    private static func slice(_ data: Data, offset: inout Int, count: Int) throws -> Data {
        guard count >= 0, offset + count <= data.count else {
            throw PasskeyError(code: "cbor", message: "CBOR ended early.")
        }
        let slice = data[offset..<(offset + count)]
        offset += count
        return Data(slice)
    }
}

extension CBOR: Hashable {
    func hash(into hasher: inout Hasher) {
        switch self {
        case .unsigned(let n):
            hasher.combine(0)
            hasher.combine(n)
        case .negative(let n):
            hasher.combine(1)
            hasher.combine(n)
        case .bytes(let data):
            hasher.combine(2)
            hasher.combine(data)
        case .text(let string):
            hasher.combine(3)
            hasher.combine(string)
        case .array(let items):
            hasher.combine(4)
            hasher.combine(items)
        case .map(let pairs):
            hasher.combine(5)
            hasher.combine(pairs.count)
            for key in pairs.keys {
                hasher.combine(key)
                hasher.combine(pairs[key])
            }
        }
    }
}
