import Contacts
import ContactsUI
import SwiftUI
import UIKit

extension AutofillProfile {
    /// The details of one contact card. The first email, phone and address on
    /// the card are used. A birthday with no year is left out.
    init(contact: CNContact) {
        self.init()
        func put(_ field: AutofillField, _ text: String?) {
            set(field, (text ?? "").trimmingCharacters(in: .whitespacesAndNewlines))
        }
        put(.fullName, [contact.givenName, contact.familyName].filter { !$0.isEmpty }.joined(separator: " "))
        put(.givenName, contact.givenName)
        put(.familyName, contact.familyName)
        put(.email, contact.emailAddresses.first.map { $0.value as String })
        put(.phone, contact.phoneNumbers.first?.value.stringValue)
        if let address = contact.postalAddresses.first?.value {
            // A card keeps the street and the apartment as lines of one field.
            let lines = address.street.split(whereSeparator: \.isNewline).map(String.init)
            put(.streetAddress, lines.first)
            put(.addressLine2, lines.dropFirst().joined(separator: ", "))
            put(.city, address.city)
            put(.region, address.state)
            put(.postalCode, address.postalCode)
            put(.country, address.country)
        }
        if let birthday = contact.birthday, let year = birthday.year, let month = birthday.month, let day = birthday.day {
            put(.birthday, String(format: "%02d/%02d/%04d", month, day, year))
        }
    }
}

/// Presents the system contact picker. iOS runs it outside the app, so there
/// is no Contacts permission: the wallet sees only the card the person picks.
private struct ContactPicker: UIViewControllerRepresentable {
    @Binding var isPresented: Bool
    let onPick: (AutofillProfile) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIViewController(context: Context) -> UIViewController {
        UIViewController()
    }

    func updateUIViewController(_ host: UIViewController, context: Context) {
        let coordinator = context.coordinator
        coordinator.onPick = onPick
        guard isPresented else { return }
        Task { @MainActor in
            isPresented = false
            guard host.presentedViewController == nil else { return }
            let picker = CNContactPickerViewController()
            picker.delegate = coordinator
            host.present(picker, animated: true)
        }
    }

    @MainActor
    final class Coordinator: NSObject, CNContactPickerDelegate {
        var onPick: (AutofillProfile) -> Void = { _ in }

        /// UIKit calls this on the main thread. Only the copied details cross
        /// over, not the contact card.
        nonisolated func contactPicker(_ picker: CNContactPickerViewController, didSelect contact: CNContact) {
            let profile = AutofillProfile(contact: contact)
            MainActor.assumeIsolated {
                onPick(profile)
            }
        }
    }
}

/// Me tab > AutoFill profiles: named sets of details (Personal, Work…) the
/// person types into signup forms, kept on this iPhone and offered by
/// AutoFill in any app or site.
struct AutofillProfilesView: View {
    @ObservedObject var model: WalletModel
    var store: AutofillProfileStore = .live
    @State private var book = AutofillProfileBook.starter
    @State private var message: String?
    @State private var deleting: NamedAutofillProfile?
    @State private var pickingContact = false

    var body: some View {
        List {
            Section {
                ForEach(book.profiles) { item in
                    NavigationLink {
                        AutofillProfileView(model: model, store: store, profileID: item.id)
                    } label: {
                        VStack(alignment: .leading, spacing: BrandSpace.xs) {
                            Text(item.title)
                                .font(BrandFont.headline)
                                .foregroundStyle(BrandColor.foreground)
                            Text(summary(item.profile))
                                .font(BrandFont.caption)
                                .foregroundStyle(BrandColor.mutedForeground)
                                .lineLimit(1)
                        }
                        .padding(.vertical, BrandSpace.xs)
                    }
                    .accessibilityIdentifier("autofill.profile")
                    .swipeActions(edge: .trailing) {
                        if book.profiles.count > 1 {
                            Button("Delete", role: .destructive) { deleting = item }
                        }
                    }
                }
                Button {
                    addProfile()
                } label: {
                    Label("Add profile", systemImage: "plus.circle")
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("autofill.addProfile")
                Button {
                    pickingContact = true
                } label: {
                    Label("Add from a contact", systemImage: "person.crop.circle.badge.plus")
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("autofill.addFromContact")
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                }
            } footer: {
                Text("Keep one profile, or one for each part of your life, such as Personal and Work. When you fill a form, AutoFill lists every profile by name. Any profile can copy its name and email from any Last1 ID you are signed in to. Add from a contact copies one card you pick, such as your own. The wallet does not see your other contacts.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
        }
        .brandScreen()
        .navigationTitle("AutoFill profiles")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("autofill.profiles")
        .background(ContactPicker(isPresented: $pickingContact) { addFromContact($0) })
        .onAppear { book = store.loadBook() }
        .confirmationDialog(
            "Delete \(deleting?.title ?? "this profile")?",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
            titleVisibility: .visible
        ) {
            Button("Delete profile", role: .destructive) {
                if let item = deleting { remove(item) }
                deleting = nil
            }
            Button("Cancel", role: .cancel) { deleting = nil }
        } message: {
            Text("Its details are removed from this iPhone. Your other profiles and your Last1 ID are not changed.")
        }
    }

    private func summary(_ profile: AutofillProfile) -> String {
        let shown = [profile.filled(.fullName), profile.filled(.email)].filter { !$0.isEmpty }
        return shown.isEmpty ? "Empty" : shown.joined(separator: " · ")
    }

    private func addProfile() {
        var updated = store.loadBook()
        updated.profiles.append(NamedAutofillProfile(name: updated.suggestedNewName))
        save(updated)
    }

    private func addFromContact(_ profile: AutofillProfile) {
        guard !profile.isEmpty else {
            message = "That contact has no details to copy."
            return
        }
        var updated = store.loadBook()
        updated.add(profile, named: profile.filled(.fullName))
        save(updated)
    }

    private func remove(_ item: NamedAutofillProfile) {
        var updated = store.loadBook()
        guard updated.profiles.count > 1 else { return }
        updated.profiles.removeAll { $0.id == item.id }
        save(updated)
    }

    private func save(_ updated: AutofillProfileBook) {
        do {
            try store.saveBook(updated)
            book = updated
            message = nil
        } catch {
            message = "AutoFill profiles could not be saved on this iPhone."
        }
    }
}

/// One AutoFill profile's details.
struct AutofillProfileView: View {
    @ObservedObject var model: WalletModel
    var store: AutofillProfileStore = .live
    /// Which profile to edit. Nil edits the first one.
    var profileID: String?
    @State private var profile = AutofillProfile()
    @State private var name = ""
    @State private var resolvedID: String?
    @State private var loaded = false
    @State private var message: String?
    @State private var confirmClear = false
    @State private var pickingContact = false

    var body: some View {
        Form {
            Section("Profile name") {
                TextField("Profile name", text: Binding(get: { name }, set: { rename($0) }), prompt: Text("Personal, Work…"))
                    .textInputAutocapitalization(.words)
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("autofill.profileName")
            }
            .listRowBackground(BrandColor.card)
            Section {
                Text("Fill signups on any site or app from one profile. Long-press a text field, tap AutoFill, then Passwords, and choose Last1 Wallet.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                if !model.last1Accounts.isEmpty {
                    Menu {
                        ForEach(model.last1Accounts) { account in
                            Button(account.label) { fillFromLast1(account) }
                        }
                    } label: {
                        Label("Fill name and email from Last1 ID", systemImage: "checkmark.seal")
                            .frame(minHeight: BrandSpace.tap)
                    }
                    .accessibilityIdentifier("autofill.fromLast1")
                }
                Button {
                    pickingContact = true
                } label: {
                    Label("Fill from a contact", systemImage: "person.crop.circle")
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("autofill.fromContact")
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("autofill.message")
                }
            } footer: {
                Text("This profile stays on this iPhone and in the encrypted backup you save. Last1 does not receive it, and sites only get what you choose to fill. Phone, address and birthday ask for Face ID before they are filled.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)

            Section("Name") {
                field(.fullName)
                field(.givenName)
                field(.familyName)
                field(.username)
            }
            .listRowBackground(BrandColor.card)
            Section("Contact") {
                field(.email)
                field(.phone)
            }
            .listRowBackground(BrandColor.card)
            Section("Address") {
                ForEach(AutofillField.addressFields) { field($0) }
            }
            .listRowBackground(BrandColor.card)
            Section("Other") {
                field(.birthday)
            }
            .listRowBackground(BrandColor.card)
            Section {
                Button(role: .destructive) {
                    confirmClear = true
                } label: {
                    Label("Clear AutoFill profile", systemImage: "trash")
                        .frame(minHeight: BrandSpace.tap)
                }
                .disabled(profile.isEmpty)
                .accessibilityIdentifier("autofill.clear")
            }
            .listRowBackground(BrandColor.card)
        }
        .brandList()
        .background(ContactPicker(isPresented: $pickingContact) { fillFromContact($0) })
        .navigationTitle(name.isEmpty ? "AutoFill profile" : name)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            guard !loaded else { return }
            let book = store.loadBook()
            let item = profileID.flatMap { book.profile(id: $0) } ?? book.profiles.first
            profile = item?.profile ?? AutofillProfile()
            name = item?.name ?? AutofillProfileBook.firstProfileName
            resolvedID = item?.id
            loaded = true
        }
        .confirmationDialog("Clear this AutoFill profile?", isPresented: $confirmClear, titleVisibility: .visible) {
            Button("Clear profile", role: .destructive) {
                profile = AutofillProfile()
                persist()
                message = nil
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Every detail here is removed from this iPhone. Your Last1 ID and credentials are not changed.")
        }
    }

    private func field(_ field: AutofillField) -> some View {
        HStack {
            TextField(field.label, text: binding(field), prompt: Text(placeholder(field)))
                .textContentType(contentType(field))
                .keyboardType(keyboard(field))
                .textInputAutocapitalization(capitalization(field))
                .autocorrectionDisabled()
                .frame(minHeight: BrandSpace.tap)
                .accessibilityLabel(field.label)
                .accessibilityIdentifier("autofill.field.\(field.rawValue)")
            if profile.isFromLast1(field) {
                Image(systemName: "checkmark.seal.fill")
                    .foregroundStyle(BrandColor.success)
                    .accessibilityLabel("From your Last1 ID")
            }
        }
    }

    private func binding(_ field: AutofillField) -> Binding<String> {
        Binding(
            get: { profile.value(field) },
            set: { newValue in
                profile.set(field, newValue)
                persist()
            }
        )
    }

    private func fillFromLast1(_ account: Last1Account) {
        let changed = profile.fillEmpty(fromLast1Name: account.name, email: account.email)
        if changed == 0 {
            message = "Nothing to add. Name and email are already filled in. Clear a field first to replace it."
        } else {
            message = "Added \(changed) \(changed == 1 ? "detail" : "details") from \(account.label)."
            persist()
        }
    }

    private func fillFromContact(_ details: AutofillProfile) {
        let changed = profile.fillEmpty(from: details)
        if changed == 0 {
            message = "Nothing to add. Clear a field first to replace it."
        } else {
            message = "Added \(changed) \(changed == 1 ? "detail" : "details") from the contact."
            persist()
        }
    }

    private func rename(_ newName: String) {
        name = newName
        var book = store.loadBook()
        guard let index = book.profiles.firstIndex(where: { $0.id == resolvedID }) else { return }
        book.profiles[index].name = newName
        do {
            try store.saveBook(book)
        } catch {
            message = "The AutoFill profile could not be saved on this iPhone."
        }
    }

    private func persist() {
        do {
            try store.save(profile, id: resolvedID)
        } catch {
            message = "The AutoFill profile could not be saved on this iPhone."
        }
    }

    private func placeholder(_ field: AutofillField) -> String {
        switch field {
        case .fullName: return "Full name"
        case .givenName: return "First name"
        case .familyName: return "Last name"
        case .username: return "Username you like to use"
        case .email: return "Email"
        case .phone: return "Phone"
        case .streetAddress: return "Street address"
        case .addressLine2: return "Apartment, suite, unit"
        case .city: return "City"
        case .region: return "State or region"
        case .postalCode: return "ZIP or postal code"
        case .country: return "Country"
        case .birthday: return "MM/DD/YYYY"
        }
    }

    private func contentType(_ field: AutofillField) -> UITextContentType? {
        switch field {
        case .fullName: return .name
        case .givenName: return .givenName
        case .familyName: return .familyName
        case .username: return .nickname
        case .email: return .emailAddress
        case .phone: return .telephoneNumber
        case .streetAddress: return .streetAddressLine1
        case .addressLine2: return .streetAddressLine2
        case .city: return .addressCity
        case .region: return .addressState
        case .postalCode: return .postalCode
        case .country: return .countryName
        case .birthday: return .birthdate
        }
    }

    private func keyboard(_ field: AutofillField) -> UIKeyboardType {
        switch field {
        case .email: return .emailAddress
        case .phone: return .phonePad
        case .postalCode: return .numbersAndPunctuation
        case .birthday: return .numbersAndPunctuation
        default: return .default
        }
    }

    private func capitalization(_ field: AutofillField) -> TextInputAutocapitalization {
        switch field {
        case .email, .username: return .never
        default: return .words
        }
    }
}
