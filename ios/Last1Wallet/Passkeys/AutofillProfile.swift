import Foundation
import LocalAuthentication

/// One piece of the person's AutoFill profile. The order of `allCases` is the
/// order the editor and the AutoFill picker show.
enum AutofillField: String, CaseIterable, Codable, Identifiable, Sendable {
    case fullName
    case givenName
    case familyName
    case username
    case email
    case phone
    case streetAddress
    case addressLine2
    case city
    case region
    case postalCode
    case country
    case birthday

    var id: String { rawValue }

    var label: String {
        switch self {
        case .fullName: return "Full name"
        case .givenName: return "First name"
        case .familyName: return "Last name"
        case .username: return "Username"
        case .email: return "Email"
        case .phone: return "Phone"
        case .streetAddress: return "Street address"
        case .addressLine2: return "Apartment, suite, unit"
        case .city: return "City"
        case .region: return "State or region"
        case .postalCode: return "ZIP or postal code"
        case .country: return "Country"
        case .birthday: return "Birthday"
        }
    }

    /// Phone, address and birthday ask for Face ID before AutoFill inserts them.
    /// Name, username and email are what every signup asks for, so they don't.
    var needsUserVerification: Bool {
        switch self {
        case .phone, .streetAddress, .addressLine2, .city, .region, .postalCode, .country, .birthday:
            return true
        case .fullName, .givenName, .familyName, .username, .email:
            return false
        }
    }

    static let addressFields: [AutofillField] = [
        .streetAddress, .addressLine2, .city, .region, .postalCode, .country,
    ]
}

/// A line the AutoFill picker offers: one field, or the whole address joined.
struct AutofillEntry: Identifiable, Equatable, Sendable {
    let id: String
    let label: String
    let text: String
    /// Copied from the signed-in Last1 ID and not edited since.
    let fromLast1: Bool
    let needsUserVerification: Bool
}

/// What the person keeps for filling signup forms on any site or app.
/// It stays on this iPhone; nothing here is sent to Last1 ID.
struct AutofillProfile: Codable, Equatable, Sendable {
    /// Keyed by `AutofillField.rawValue` so the file stays readable if fields are added.
    private(set) var values: [String: String] = [:]
    /// Fields whose value came from the Last1 ID sign-in and is unchanged.
    private(set) var fromLast1: Set<String> = []
    var updatedAt: Date?

    init() {}

    func value(_ field: AutofillField) -> String {
        values[field.rawValue] ?? ""
    }

    func isFromLast1(_ field: AutofillField) -> Bool {
        fromLast1.contains(field.rawValue)
    }

    var isEmpty: Bool {
        AutofillField.allCases.allSatisfy { filled($0).isEmpty }
    }

    /// The person typed a value. It is kept as typed (so a space between words
    /// survives each keystroke) and trimmed when filled. Editing a Last1 value
    /// makes it their own.
    mutating func set(_ field: AutofillField, _ newValue: String) {
        guard newValue != value(field) else { return }
        if newValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            values.removeValue(forKey: field.rawValue)
        } else {
            values[field.rawValue] = newValue
        }
        fromLast1.remove(field.rawValue)
    }

    /// The value as it goes into a field: no leading or trailing spaces.
    func filled(_ field: AutofillField) -> String {
        value(field).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Copies name and email from a signed-in Last1 ID into empty fields only,
    /// so nothing the person typed is overwritten. Returns how many fields changed.
    @discardableResult
    mutating func fillEmpty(fromLast1Name name: String?, email: String?) -> Int {
        var changed = 0
        func put(_ field: AutofillField, _ candidate: String?) {
            let trimmed = (candidate ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, filled(field).isEmpty else { return }
            values[field.rawValue] = trimmed
            fromLast1.insert(field.rawValue)
            changed += 1
        }
        put(.email, email)
        put(.fullName, name)
        let parts = Self.splitName(name)
        put(.givenName, parts.given)
        put(.familyName, parts.family)
        return changed
    }

    /// The last word is the family name and the rest is the given name, which
    /// fits most US signups ("Mary Ann Smith" -> "Mary Ann", "Smith"). A single
    /// word is a given name only. The person can correct either in the editor.
    static func splitName(_ name: String?) -> (given: String?, family: String?) {
        let words = (name ?? "")
            .split(whereSeparator: { $0.isWhitespace })
            .map(String.init)
        guard let last = words.last else { return (nil, nil) }
        if words.count == 1 { return (last, nil) }
        return (words.dropLast().joined(separator: " "), last)
    }

    /// One line, the way most single-field address boxes want it.
    var joinedAddress: String {
        let street = [filled(.streetAddress), filled(.addressLine2)]
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        let regionPostal = [filled(.region), filled(.postalCode)]
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        return [street, filled(.city), regionPostal, filled(.country)]
            .filter { !$0.isEmpty }
            .joined(separator: ", ")
    }

    /// What the AutoFill picker lists: every filled field in order, with the
    /// whole address right after the address fields when two or more are filled.
    var entries: [AutofillEntry] {
        let filledAddress = AutofillField.addressFields.filter { !filled($0).isEmpty }
        let lastAddressField = filledAddress.count >= 2 ? filledAddress.last : nil
        var result: [AutofillEntry] = []
        for field in AutofillField.allCases {
            let text = filled(field)
            guard !text.isEmpty else { continue }
            result.append(AutofillEntry(
                id: field.rawValue,
                label: field.label,
                text: text,
                fromLast1: isFromLast1(field),
                needsUserVerification: field.needsUserVerification
            ))
            if field == lastAddressField {
                result.append(AutofillEntry(
                    id: "wholeAddress",
                    label: "Whole address",
                    text: joinedAddress,
                    fromLast1: false,
                    needsUserVerification: true
                ))
            }
        }
        return result
    }
}

/// Reads and writes the profile in the app group, next to the passkey list,
/// so the AutoFill extension can read it. Erase this wallet removes that
/// folder, which removes the profile too.
struct AutofillProfileStore: Sendable {
    let directory: URL

    static var live: AutofillProfileStore {
        AutofillProfileStore(directory: PasskeyEnvironment.live.directory)
    }

    static let fileName = "autofill-profile.json"

    var url: URL { directory.appendingPathComponent(Self.fileName) }

    func load() -> AutofillProfile {
        guard let data = try? Data(contentsOf: url),
              let profile = try? JSONDecoder().decode(AutofillProfile.self, from: data) else {
            return AutofillProfile()
        }
        return profile
    }

    func save(_ profile: AutofillProfile) throws {
        var stamped = profile
        stamped.updatedAt = Date()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(stamped)
        // Readable only while the iPhone is unlocked. AutoFill runs only then.
        try data.write(to: url, options: [.atomic, .completeFileProtection])
    }

    func delete() {
        try? FileManager.default.removeItem(at: url)
    }
}

enum AutofillUserVerification {
    static func evaluate(label: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        let policy = LAPolicy.deviceOwnerAuthentication
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required to fill this.")
        }
        do {
            let ok = try await context.evaluatePolicy(policy, localizedReason: "Confirm it is you to fill your \(label.lowercased()).")
            guard ok else { throw PasskeyError(code: "uv", message: "Filling was cancelled.") }
        } catch let error as PasskeyError {
            throw error
        } catch {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required to fill this.")
        }
    }
}
