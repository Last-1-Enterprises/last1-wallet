import SwiftUI

/// Shown when AutoFill asks Last1 Wallet for a password: the logins saved for
/// this site first, then every other saved login (searchable). Also used for
/// two-factor codes, with only the logins that have one.
struct PasswordPickerScreen: View {
    enum Kind {
        case password, code
    }

    var kind = Kind.password
    let site: String?
    let matching: [LoginRecord]
    let all: [LoginRecord]
    let onCancel: () -> Void
    let onSelect: (LoginRecord) -> Void
    @State private var search = ""
    @State private var busy = false

    private var others: [LoginRecord] {
        let ids = Set(matching.map(\.id))
        let rest = all.filter { !ids.contains($0.id) }
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !query.isEmpty else { return rest }
        return rest.filter { $0.site.contains(query) || $0.username.lowercased().contains(query) }
    }

    var body: some View {
        NavigationStack {
            List {
                if all.isEmpty {
                    Section {
                        Text(kind == .code ? "No two-factor codes are saved in Last1 Wallet yet. In the app, open the login in the Logins tab and choose Add two-factor code." : "No passwords are saved in Last1 Wallet yet. Sign in once with your password and choose Save to Last1 Wallet, or add logins in the app under Settings, Passwords.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("passwords.picker.empty")
                    }
                }
                if !matching.isEmpty {
                    Section {
                        ForEach(matching) { row($0) }
                    } header: {
                        Text(site.map { "For \($0)" } ?? "For this site")
                    }
                }
                if !others.isEmpty {
                    Section {
                        ForEach(others) { row($0) }
                    } header: {
                        Text(kind == .code ? (matching.isEmpty ? "Saved codes" : "Other saved codes") : (matching.isEmpty ? "Saved passwords" : "Other saved passwords"))
                    } footer: {
                        Text("Only fill a \(kind == .code ? "code" : "password") saved for another site if you are sure this site is the same service.")
                            .font(BrandFont.footnote)
                    }
                }
            }
            .searchable(text: $search, prompt: kind == .code ? "Search saved codes" : "Search saved passwords")
            .navigationTitle("Last1 Wallet")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { onCancel() }
                }
            }
        }
        .tint(BrandColor.primaryText)
    }

    private func row(_ record: LoginRecord) -> some View {
        Button {
            busy = true
            onSelect(record)
        } label: {
            VStack(alignment: .leading, spacing: BrandSpace.xs) {
                Text(record.username.isEmpty ? "No username" : record.username)
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.foreground)
                Text(record.site)
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.mutedForeground)
            }
            .frame(maxWidth: .infinity, minHeight: BrandSpace.tap, alignment: .leading)
        }
        .disabled(busy)
        .accessibilityIdentifier("passwords.picker.row")
    }
}

/// iOS offers to save a password after a sign-in or signup form is sent.
struct SavePasswordScreen: View {
    let site: String
    let username: String
    let replacesExisting: Bool
    let onCancel: () -> Void
    let onSave: () -> Void
    @State private var busy = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BrandSpace.md) {
                    Text(replacesExisting ? "Update saved password?" : "Save this password?")
                        .font(BrandFont.title)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityAddTraits(.isHeader)
                    labeled("Site", site)
                    labeled("Username", username.isEmpty ? "No username" : username)
                    Text("It stays on this iPhone, protected by your passcode and Face ID. Last1 never receives it.")
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
                    Button(replacesExisting ? "Update password" : "Save to Last1 Wallet") {
                        busy = true
                        onSave()
                    }
                    .buttonStyle(BrandPrimaryButtonStyle())
                    .disabled(busy)
                    .accessibilityIdentifier("passwords.save")
                    Button("Not now") { onCancel() }
                        .buttonStyle(BrandSecondaryButtonStyle())
                        .disabled(busy)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(BrandSpace.lg)
            }
            .brandScreen()
            .navigationTitle("Last1 Wallet")
            .navigationBarTitleDisplayMode(.inline)
        }
        .tint(BrandColor.primaryText)
    }

    private func labeled(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: BrandSpace.xs) {
            Text(title)
                .font(BrandFont.caption)
                .foregroundStyle(BrandColor.mutedForeground)
            Text(value)
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
        }
    }
}
