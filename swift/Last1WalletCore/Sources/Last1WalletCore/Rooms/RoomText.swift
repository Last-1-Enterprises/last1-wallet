import CryptoKit
import Foundation

/// What "the same text" means in a room, down to the byte. The phone signs a
/// commitment to the text, and the room recalculates it, so both must agree.
///
/// Text is Unicode NFC with single line feeds as line breaks and no space at
/// the start or end. Control, invisible and direction-changing characters are
/// refused. The same rules are in ts/packages/core/src/room/text.ts, and both
/// run vectors/room/room-v1.json.
public enum RoomText {
    public static let maxCharacters = 4_000
    static let commitmentLabel = "last1-room-text-v1"
    public static let saltByteCount = 32

    /// Characters that can hide or reorder what a person reads. Written as
    /// fixed ranges, not Unicode categories, so a system update can't make the
    /// phone and the room disagree.
    static let refused: [ClosedRange<UInt32>] = [
        0x0000...0x0009, 0x000B...0x001F, 0x007F...0x00A0, 0x00AD...0x00AD, 0x034F...0x034F,
        0x061C...0x061C, 0x115F...0x1160, 0x1680...0x1680, 0x17B4...0x17B5, 0x180B...0x180F,
        0x2000...0x200F, 0x2028...0x202F, 0x205F...0x206F, 0x2800...0x2800, 0x3000...0x3000,
        0x3164...0x3164, 0xD800...0xF8FF, 0xFDD0...0xFDEF, 0xFE00...0xFE0F, 0xFEFF...0xFEFF,
        0xFFA0...0xFFA0, 0xFFF0...0xFFFB, 0x1BCA0...0x1BCA3, 0x1D173...0x1D17A, 0x13430...0x1343F,
        0xE0000...0x10FFFF,
    ]

    static func isRefused(_ value: UInt32) -> Bool {
        value & 0xFFFE == 0xFFFE || refused.contains { $0.contains(value) }
    }

    /// Nil when the text can be signed as it is, otherwise what is wrong.
    public static func problem(_ text: String) -> String? {
        let scalars = text.unicodeScalars
        guard let first = scalars.first, let last = scalars.last else { return "The text is empty." }
        if scalars.count > maxCharacters { return "The text is longer than \(maxCharacters.formatted()) characters." }
        if scalars.contains(where: { isRefused($0.value) }) { return "The text has hidden or control characters." }
        if isSpace(first) || isSpace(last) { return "The text starts or ends with a space." }
        // Swift strings compare equal across Unicode forms, so compare bytes.
        if Array(text.utf8) != Array(text.precomposedStringWithCanonicalMapping.utf8) {
            return "The text is not in the agreed form."
        }
        return nil
    }

    public static func isCanonical(_ text: String) -> Bool {
        problem(text) == nil
    }

    /// Tidies text a person typed. The result can still be refused, for example
    /// when it holds a direction-changing character. Text to approve is never
    /// tidied on the phone: it is shown as it is, or refused.
    public static func normalized(_ typed: String) -> String {
        var out = String.UnicodeScalarView()
        var previous: Unicode.Scalar?
        for scalar in typed.unicodeScalars {
            defer { previous = scalar }
            switch scalar.value {
            case 0x0A where previous?.value == 0x0D:
                continue
            case 0x0D, 0x2028, 0x2029:
                out.append("\n")
            case 0x09, 0xA0, 0x1680, 0x2000...0x200A, 0x202F, 0x205F, 0x3000:
                out.append(" ")
            case 0xFE0E, 0xFE0F:
                // Emoji style marks. The emoji shows without them.
                continue
            case 0x200D where previous.map({ $0.value == 0xFE0F || $0.properties.isEmoji }) == true:
                // Joins emoji into one picture. They show side by side without it.
                continue
            default:
                out.append(scalar)
            }
        }
        while let first = out.first, isSpace(first) { out.removeFirst() }
        while let last = out.last, isSpace(last) { out.removeLast() }
        return String(out).precomposedStringWithCanonicalMapping
    }

    /// SHA-256 of the label, 32 random bytes and the text. The random bytes stop
    /// anyone who only has the commitment from testing guesses.
    public static func commitment(text: String, salt: Data) throws -> Data {
        guard salt.count == saltByteCount else {
            throw WalletError(code: "malformed", message: "The message is missing its random bytes.")
        }
        if let problem = problem(text) {
            throw WalletError(code: "text_refused", message: problem)
        }
        return Data(SHA256.hash(data: Data(commitmentLabel.utf8) + salt + Data(text.utf8)))
    }

    private static func isSpace(_ scalar: Unicode.Scalar) -> Bool {
        scalar.value == 0x20 || scalar.value == 0x0A
    }

    // MARK: - Words that mix alphabets

    /// Words written in more than one alphabet, which can make one word look
    /// like another ("раypal" with Cyrillic letters). Shown marked, not refused.
    public static func mixedAlphabetWords(_ text: String) -> [Range<String.Index>] {
        var found: [Range<String.Index>] = []
        var start: String.Index?
        var alphabets: Set<Alphabet> = []
        let scalars = text.unicodeScalars
        func finish(_ end: String.Index) {
            if let start, alphabets.count > 1 { found.append(start..<end) }
            start = nil
            alphabets = []
        }
        for index in scalars.indices {
            let scalar = scalars[index]
            guard let alphabet = Alphabet(scalar) else {
                // Marks and digits stay inside a word; anything else ends it.
                let inWord = scalar.properties.isAlphabetic || scalar.properties.numericType != nil
                    || scalar.properties.generalCategory == .nonspacingMark
                if !inWord { finish(index) }
                continue
            }
            if start == nil { start = index }
            alphabets.insert(alphabet)
        }
        finish(scalars.endIndex)
        return found
    }

    enum Alphabet {
        case latin, greek, cyrillic, armenian, hebrew, arabic, georgian, cherokee, styled

        init?(_ scalar: Unicode.Scalar) {
            guard scalar.properties.isAlphabetic else { return nil }
            switch scalar.value {
            case 0x41...0x24F, 0x1E00...0x1EFF, 0x2C60...0x2C7F, 0xA720...0xA7FF, 0xAB30...0xAB64: self = .latin
            case 0x250...0x2AF, 0x1D00...0x1DBF: self = .styled
            case 0x370...0x3FF, 0x1F00...0x1FFF: self = .greek
            case 0x400...0x52F, 0x1C80...0x1C8F, 0x2DE0...0x2DFF, 0xA640...0xA69F: self = .cyrillic
            case 0x530...0x58F: self = .armenian
            case 0x590...0x5FF, 0xFB1D...0xFB4F: self = .hebrew
            case 0x600...0x6FF, 0x750...0x77F, 0x8A0...0x8FF, 0xFB50...0xFDFF, 0xFE70...0xFEFE: self = .arabic
            case 0x10A0...0x10FF, 0x1C90...0x1CBF, 0x2D00...0x2D2F: self = .georgian
            case 0x13A0...0x13FF, 0xAB70...0xABBF: self = .cherokee
            // Letter look-alikes: circled, fullwidth and mathematical styles.
            case 0x2100...0x214F, 0x24B6...0x24E9, 0xFF21...0xFF5A, 0x1D400...0x1D7FF, 0x1F130...0x1F189: self = .styled
            default: return nil
            }
        }
    }
}
