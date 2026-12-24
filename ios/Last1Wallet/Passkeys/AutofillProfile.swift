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

    /// A profile as a backup file kept it.
    init(values: [String: String], fromLast1: Set<String>, updatedAt: Date?) {
        self.values = values
        self.fromLast1 = fromLast1.intersection(values.keys)
        self.updatedAt = updatedAt
    }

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

    /// Copies details into empty fields only, so nothing the person typed is
    /// overwritten. Returns how many fields changed.
    @discardableResult
    mutating func fillEmpty(from other: AutofillProfile) -> Int {
        var changed = 0
        for field in AutofillField.allCases where filled(field).isEmpty && !other.filled(field).isEmpty {
            set(field, other.filled(field))
            changed += 1
        }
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

/// One named AutoFill profile, such as Personal or Work. Profiles are not
/// tied to a Last1 ID account: any of them can be filled from any account.
struct NamedAutofillProfile: Codable, Equatable, Identifiable, Sendable {
    var id: String
    var name: String
    var profile: AutofillProfile

    init(id: String = UUID().uuidString, name: String, profile: AutofillProfile = AutofillProfile()) {
        self.id = id
        self.name = name
        self.profile = profile
    }

    /// The name as shown, never blank.
    var title: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "Profile" : trimmed
    }
}

/// Every AutoFill profile on this iPhone, in the order the person sees them.
struct AutofillProfileBook: Codable, Equatable, Sendable {
    var profiles: [NamedAutofillProfile]

    static let firstProfileName = "Personal"

    /// A book always has at least one profile to type into.
    static var starter: AutofillProfileBook {
        AutofillProfileBook(profiles: [NamedAutofillProfile(name: firstProfileName)])
    }

    func profile(id: String) -> NamedAutofillProfile? {
        profiles.first { $0.id == id }
    }

    /// A name not used yet: "Work", then "Profile 3" and so on.
    var suggestedNewName: String {
        let taken = Set(profiles.map { $0.title.lowercased() })
        if !taken.contains("work") { return "Work" }
        var number = profiles.count + 1
        while taken.contains("profile \(number)") { number += 1 }
        return "Profile \(number)"
    }

    /// Adds a profile made from a contact. A book with only an untouched empty
    /// profile uses that one, so no blank profile is left behind.
    mutating func add(_ profile: AutofillProfile, named name: String) {
        var stamped = profile
        stamped.updatedAt = Date()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = trimmed.isEmpty ? suggestedNewName : trimmed
        if profiles.count == 1, profiles[0].profile.isEmpty {
            if profiles[0].title == Self.firstProfileName, !trimmed.isEmpty { profiles[0].name = trimmed }
            profiles[0].profile = stamped
        } else {
            profiles.append(NamedAutofillProfile(name: title, profile: stamped))
        }
    }

    /// Puts profiles from a backup file back. Filled profiles already here stay.
    mutating func restore(_ restored: [NamedAutofillProfile]) {
        let kept = profiles.filter { !$0.profile.isEmpty }
        let ids = Set(kept.map(\.id))
        profiles = kept + restored.filter { !ids.contains($0.id) }
    }

    /// What the AutoFill picker lists. With one filled profile the lines read
    /// as before; with more, each line says which profile it is from.
    var entries: [AutofillEntry] {
        let filled = profiles.filter { !$0.profile.isEmpty }
        let named = filled.count > 1
        return filled.flatMap { item in
            item.profile.entries.map { entry in
                AutofillEntry(
                    id: "\(item.id):\(entry.id)",
                    label: named ? "\(item.title) · \(entry.label)" : entry.label,
                    text: entry.text,
                    fromLast1: entry.fromLast1,
                    needsUserVerification: entry.needsUserVerification
                )
            }
        }
    }
}

/// Reads and writes the profiles in the app group, next to the passkey list,
/// so the AutoFill extension can read them. Erase this wallet removes that
/// folder, which removes the profiles too.
struct AutofillProfileStore: Sendable {
    let directory: URL

    static var live: AutofillProfileStore {
        AutofillProfileStore(directory: PasskeyEnvironment.live.directory)
    }

    /// Wallet 1.0 kept one profile in this file. It becomes the first profile.
    static let legacyFileName = "autofill-profile.json"
    static let fileName = "autofill-profiles.json"

    var url: URL { directory.appendingPathComponent(Self.fileName) }
    var legacyURL: URL { directory.appendingPathComponent(Self.legacyFileName) }

    func loadBook() -> AutofillProfileBook {
        if let data = try? Data(contentsOf: url),
           let book = try? JSONDecoder().decode(AutofillProfileBook.self, from: data),
           !book.profiles.isEmpty {
            return book
        }
        if let data = try? Data(contentsOf: legacyURL),
           let profile = try? JSONDecoder().decode(AutofillProfile.self, from: data) {
            return AutofillProfileBook(profiles: [NamedAutofillProfile(name: AutofillProfileBook.firstProfileName, profile: profile)])
        }
        return .starter
    }

    func saveBook(_ book: AutofillProfileBook) throws {
        let kept = book.profiles.isEmpty ? AutofillProfileBook.starter : book
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(kept)
        // Readable only while the iPhone is unlocked. AutoFill runs only then.
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        try? FileManager.default.removeItem(at: legacyURL)
    }

    /// The first profile.
    func load() -> AutofillProfile {
        loadBook().profiles.first?.profile ?? AutofillProfile()
    }

    /// Saves one profile's details. With no id, the first profile.
    func save(_ profile: AutofillProfile, id: String? = nil) throws {
        var book = loadBook()
        let index = id.flatMap { wanted in book.profiles.firstIndex { $0.id == wanted } } ?? 0
        guard book.profiles.indices.contains(index) else { return }
        var stamped = profile
        stamped.updatedAt = Date()
        book.profiles[index].profile = stamped
        try saveBook(book)
    }

    func delete() {
        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.removeItem(at: legacyURL)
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
