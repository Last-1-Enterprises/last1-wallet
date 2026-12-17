import SwiftUI
import UIKit

/// Settings > AutoFill profile: the details the person types into signup
/// forms, kept on this iPhone and offered by AutoFill in any app or site.
struct AutofillProfileView: View {
    @ObservedObject var model: WalletModel
    var store: AutofillProfileStore = .live
    @State private var profile = AutofillProfile()
    @State private var loaded = false
    @State private var message: String?
    @State private var confirmClear = false

    var body: some View {
        Form {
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
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("autofill.message")
                }
            } footer: {
                Text("This profile stays on this iPhone. Last1 does not receive it, and sites only get what you choose to fill. Phone, address and birthday ask for Face ID before they are filled.")
                    .font(BrandFont.footnote)
            }

            Section("Name") {
                field(.fullName)
                field(.givenName)
                field(.familyName)
                field(.username)
            }
            Section("Contact") {
                field(.email)
                field(.phone)
            }
            Section("Address") {
                ForEach(AutofillField.addressFields) { field($0) }
            }
            Section("Other") {
                field(.birthday)
            }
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
        }
        .navigationTitle("AutoFill profile")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            guard !loaded else { return }
            profile = store.load()
            loaded = true
        }
        .confirmationDialog("Clear your AutoFill profile?", isPresented: $confirmClear, titleVisibility: .visible) {
            Button("Clear profile", role: .destructive) {
                profile = AutofillProfile()
                store.delete()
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

    private func persist() {
        do {
            try store.save(profile)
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
