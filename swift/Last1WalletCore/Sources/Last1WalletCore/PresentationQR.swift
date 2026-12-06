import Foundation

/// Multi-part QR encoding for an SD-JWT presentation.
///
/// A frame is ASCII: `L1Q1.<index>.<count>.<base64url>`.
/// `index` is 0-based. `count` is the number of frames. The base64url payload is one
/// slice of the zlib-compressed UTF-8 presentation. Frames can arrive in any order.
/// The QR expires after `lifetimeSeconds`. See `docs/M2_2_QR.md`.
public enum PresentationQR {
    public static let lifetimeSeconds = 120
    public static let chunkBytes = 180
    /// ML-DSA-65 presentations zlib-compress to about 13 KiB, which is about 74
    /// frames at `chunkBytes`.
    public static let maxParts = 128
    public static let maxCompressedBytes = 262_144

    public static func encode(_ presentation: String, chunkBytes: Int = PresentationQR.chunkBytes) throws -> [String] {
        guard chunkBytes > 0 else {
            throw WalletError(code: "malformed", message: "QR chunk size is invalid")
        }
        guard !presentation.isEmpty else {
            throw WalletError(code: "malformed", message: "presentation is empty")
        }
        let compressed = try deflateZlib(Data(presentation.utf8))
        guard compressed.count <= maxCompressedBytes else {
            throw WalletError(code: "malformed", message: "presentation is too large for a QR code")
        }
        var frames: [String] = []
        var offset = 0
        let count = max(1, (compressed.count + chunkBytes - 1) / chunkBytes)
        guard count <= maxParts else {
            throw WalletError(code: "malformed", message: "presentation is too large for a QR code")
        }
        if compressed.isEmpty {
            frames.append(frame(index: 0, count: 1, chunk: Data()))
            return frames
        }
        while offset < compressed.count {
            let end = min(offset + chunkBytes, compressed.count)
            frames.append(frame(index: frames.count, count: count, chunk: compressed.subdata(in: offset..<end)))
            offset = end
        }
        return frames
    }

    public static func freshNonce() -> String {
        randomBytes(16).base64URLEncodedString()
    }

    private static func frame(index: Int, count: Int, chunk: Data) -> String {
        "L1Q1.\(index).\(count).\(chunk.base64URLEncodedString())"
    }
}

public struct PresentationQRAssembler: Equatable, Sendable {
    public private(set) var count: Int?
    private var parts: [Int: Data] = [:]

    public init() {}

    public var missing: [Int] {
        guard let count else { return [] }
        return (0..<count).filter { parts[$0] == nil }
    }

    public mutating func add(_ frame: String) throws {
        let parsed = try Self.parse(frame)
        if let count, count != parsed.count {
            throw WalletError(code: "qr_conflict", message: "QR part count does not match")
        }
        if let existing = parts[parsed.index] {
            if existing != parsed.chunk {
                throw WalletError(code: "qr_conflict", message: "QR part does not match an earlier frame")
            }
            return
        }
        let snapshot = (count, parts)
        count = parsed.count
        parts[parsed.index] = parsed.chunk
        if missing.isEmpty {
            do {
                _ = try presentation()
            } catch {
                count = snapshot.0
                parts = snapshot.1
                throw error
            }
        }
    }

    /// The presentation when every part has arrived. Nil while a part is still missing.
    public func presentation() throws -> String? {
        guard let count, missing.isEmpty else { return nil }
        var combined = Data()
        for index in 0..<count {
            guard let chunk = parts[index] else { return nil }
            combined.append(chunk)
        }
        let inflated: Data
        do {
            inflated = try inflateZlib(combined, maxBytes: PresentationQR.maxCompressedBytes)
        } catch {
            throw WalletError(code: "qr_invalid", message: "QR payload is not a presentation")
        }
        guard let text = String(data: inflated, encoding: .utf8), !text.isEmpty else {
            throw WalletError(code: "qr_invalid", message: "QR payload is not a presentation")
        }
        return text
    }

    private static func parse(_ frame: String) throws -> (index: Int, count: Int, chunk: Data) {
        let pieces = frame.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard pieces.count == 4, pieces[0] == "L1Q1" else {
            throw WalletError(code: "malformed", message: "QR frame is not a Last1 presentation")
        }
        guard let index = Int(pieces[1]), let count = Int(pieces[2]), index >= 0, count >= 1, count <= PresentationQR.maxParts, index < count else {
            throw WalletError(code: "malformed", message: "QR frame is not a Last1 presentation")
        }
        guard let chunk = Data(base64URLEncoded: pieces[3]) else {
            throw WalletError(code: "malformed", message: "QR frame is not a Last1 presentation")
        }
        return (index, count, chunk)
    }
}
