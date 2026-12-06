import Foundation

/// JSON value with stable encoding order for objects built as pairs.
public enum JSON: Sendable, Equatable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSON])
    case object([(String, JSON)])

    public static func == (lhs: JSON, rhs: JSON) -> Bool {
        switch (lhs, rhs) {
        case (.null, .null):
            return true
        case (.bool(let left), .bool(let right)):
            return left == right
        case (.number(let left), .number(let right)):
            return left == right
        case (.string(let left), .string(let right)):
            return left == right
        case (.array(let left), .array(let right)):
            return left == right
        case (.object(let left), .object(let right)):
            guard left.count == right.count else { return false }
            var remaining = right
            for pair in left {
                guard let index = remaining.firstIndex(where: { $0.0 == pair.0 && $0.1 == pair.1 }) else { return false }
                remaining.remove(at: index)
            }
            return remaining.isEmpty
        default:
            return false
        }
    }

    public subscript(key: String) -> JSON? {
        guard case .object(let pairs) = self else { return nil }
        return pairs.first { $0.0 == key }?.1
    }

    public var string: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    public var number: Double? {
        if case .number(let value) = self { return value }
        return nil
    }

    public var bool: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    public var array: [JSON]? {
        if case .array(let value) = self { return value }
        return nil
    }

    public func int() throws -> Int {
        guard let number, number.isFinite, number.rounded() == number, abs(number) <= Double(Int.max) else {
            throw WalletError(code: "malformed", message: "expected an integer")
        }
        return Int(number)
    }
}

func parseJSON(_ data: Data) throws -> JSON {
    let value: Any
    do {
        value = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
    } catch {
        throw WalletError(code: "malformed", message: "JSON is not valid")
    }
    return try jsonValue(value)
}

func parseJSON(_ string: String) throws -> JSON {
    guard let data = string.data(using: .utf8) else {
        throw WalletError(code: "malformed", message: "JSON is not UTF-8")
    }
    return try parseJSON(data)
}

private func jsonValue(_ value: Any) throws -> JSON {
    if value is NSNull { return .null }
    if let number = value as? NSNumber {
        if CFGetTypeID(number) == CFBooleanGetTypeID() {
            return .bool(number.boolValue)
        }
        return .number(number.doubleValue)
    }
    if let string = value as? String { return .string(string) }
    if let array = value as? [Any] { return .array(try array.map(jsonValue)) }
    if let object = value as? [String: Any] {
        return .object(try object.map { key, entry in (key, try jsonValue(entry)) })
    }
    throw WalletError(code: "malformed", message: "unsupported JSON value")
}

func encodeJSON(_ json: JSON) -> String {
    switch json {
    case .null:
        return "null"
    case .bool(let value):
        return value ? "true" : "false"
    case .number(let value):
        return encodeNumber(value)
    case .string(let value):
        return encodeString(value)
    case .array(let values):
        return "[" + values.map(encodeJSON).joined(separator: ",") + "]"
    case .object(let pairs):
        let body = pairs.map { key, value in encodeString(key) + ":" + encodeJSON(value) }.joined(separator: ",")
        return "{" + body + "}"
    }
}

private func encodeNumber(_ value: Double) -> String {
    if value.isFinite, value.rounded() == value, abs(value) < 9_007_199_254_740_992 {
        return String(Int64(value))
    }
    return String(value)
}

private func encodeString(_ value: String) -> String {
    var out = "\""
    for scalar in value.unicodeScalars {
        switch scalar.value {
        case 0x22: out += "\\\""
        case 0x5C: out += "\\\\"
        case 0x08: out += "\\b"
        case 0x0C: out += "\\f"
        case 0x0A: out += "\\n"
        case 0x0D: out += "\\r"
        case 0x09: out += "\\t"
        case 0..<0x20:
            out += String(format: "\\u%04x", scalar.value)
        default:
            out.unicodeScalars.append(scalar)
        }
    }
    out += "\""
    return out
}
