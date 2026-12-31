import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Logins tab > Passwords: every login saved for other sites and apps.
struct PasswordsView: View {
    var vault = PasswordVault(environment: .live)
    @State private var logins: [LoginRecord] = []
    @State private var search = ""
    @State private var adding = false
    @State private var addingCode = false
    @State private var choosingCSV = false
    @State private var csvImport: IdentifiedBatch?
    @State private var csvError: String?
    @ObservedObject private var desktop = DesktopCenter.shared
    let onNewEmail: () -> Void

    init(onNewEmail: @escaping () -> Void) {
        self.onNewEmail = onNewEmail
    }

    private var shown: [LoginRecord] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !query.isEmpty else { return logins }
        return logins.filter { $0.site.contains(query) || $0.username.lowercased().contains(query) }
    }

    var body: some View {
        List {
            Section {
                BrandTip(systemImage: "key.horizontal.fill", text: "Last1 Wallet saves and fills passwords for any site or app. Turn it on under Settings, General, AutoFill & Passwords. When you sign in or sign up, iOS offers to save the password here. Passwords stay on this iPhone, behind your passcode and Face ID.")
                    .listRowBackground(Color.clear)
            }
            Section {
                Text("To move passwords from Apple Passwords, open the Passwords app, tap the More button, choose Export Data to Another App, and pick Last1 Wallet. From Chrome, Firefox, 1Password, Bitwarden or LastPass, export a CSV file and import it here.")
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Import a CSV file") {
                    choosingCSV = true
                }
                .accessibilityIdentifier("passwords.importCSV")
                if let csvError {
                    Text(csvError)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("passwords.importError")
                }
            } header: {
                Text("Import")
            }
            .listRowBackground(BrandColor.card)
            if logins.isEmpty {
                Section {
                    Text("No passwords saved yet")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("passwords.empty")
                }
                .listRowBackground(BrandColor.card)
            } else {
                Section {
                    ForEach(shown) { record in
                        NavigationLink {
                            LoginDetailView(vault: vault, recordID: record.id, onChange: reload)
                        } label: {
                            HStack(spacing: BrandSpace.sm + 4) {
                                BrandMonogram(name: record.site)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(record.site)
                                        .font(BrandFont.headline)
                                        .foregroundStyle(BrandColor.foreground)
                                    Text(record.username.isEmpty ? "No username" : record.username)
                                        .font(BrandFont.caption)
                                        .foregroundStyle(BrandColor.mutedForeground)
                                }
                            }
                            .padding(.vertical, BrandSpace.xs)
                        }
                        .accessibilityIdentifier("passwords.row")
                    }
                } header: {
                    Text("\(logins.count) \(logins.count == 1 ? "account" : "accounts")")
                }
                .listRowBackground(BrandColor.card)
            }
        }
        .searchable(text: $search, prompt: "Search sites and usernames")
        .brandScreen()
        .navigationTitle("Passwords")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Button("Add password", systemImage: "key.horizontal") { adding = true }
                        .accessibilityIdentifier("passwords.add.password")
                    Button("Add two-factor code", systemImage: "qrcode.viewfinder") { addingCode = true }
                        .accessibilityIdentifier("passwords.add.code")
                    Button("New email address", systemImage: "envelope.badge.shield.half.filled", action: onNewEmail)
                        .accessibilityIdentifier("passwords.add.email")
                } label: {
                    Label("Add", systemImage: "plus")
                }
                .accessibilityIdentifier("passwords.add")
            }
        }
        .sheet(isPresented: $adding) {
            NavigationStack {
                LoginEditView(vault: vault, record: nil) {
                    adding = false
                    reload()
                }
            }
            .keepsOpenForCodeLinks()
        }
        .sheet(isPresented: $addingCode) {
            NewOneTimeCodeView(vault: vault) { addingCode = false }
                .keepsOpenForCodeLinks()
        }
        .onReceive(NotificationCenter.default.publisher(for: .oneTimeCodeSaved)) { _ in reload() }
        .fileImporter(isPresented: $choosingCSV, allowedContentTypes: [.commaSeparatedText, .plainText]) { result in
            readCSV(result)
        }
        .sheet(item: $csvImport) { item in
            PasswordImportSheet(source: .batch(item.batch), vault: vault) {
                csvImport = nil
                reload()
            }
            .keepsOpenForCodeLinks()
        }
        .onAppear(perform: reload)
        // A login saved from Chrome is approved in a sheet over this screen,
        // and closing a sheet doesn't call onAppear.
        .onChange(of: desktop.showRequests) { _, showing in
            if !showing { reload() }
        }
    }

    private func reload() {
        logins = vault.list()
    }

    /// Reads the chosen file and opens the import sheet. Nothing is saved
    /// until the person confirms there.
    private func readCSV(_ result: Result<URL, Error>) {
        guard case .success(let url) = result else {
            csvError = "The file could not be opened."
            return
        }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        guard let data = try? Data(contentsOf: url), let text = PasswordCSV.text(from: data) else {
            csvError = "The file could not be read."
            return
        }
        do {
            csvImport = IdentifiedBatch(batch: try PasswordCSV.parse(text))
            csvError = nil
        } catch let error as PasskeyError {
            csvError = error.message
        } catch {
            csvError = "The file could not be read."
        }
    }
}

private struct IdentifiedBatch: Identifiable {
    let id = UUID()
    let batch: PasswordImportBatch
}

/// One login: shows the site and username, reveals or copies the password
/// after Face ID, and edits or deletes it.
struct LoginDetailView: View {
    let vault: PasswordVault
    let recordID: String
    let onChange: () -> Void
    @State private var revealed: String?
    @State private var message: String?
    @State private var editing = false
    /// The record is read from disk, so a change to it has to redraw the screen.
    @State private var revision = 0
    @State private var confirmDelete = false
    @Environment(\.dismiss) private var dismiss

    private var record: LoginRecord? {
        _ = revision
        return vault.record(id: recordID)
    }

    var body: some View {
        List {
            if let record {
                Section {
                    LabeledContent("Site", value: record.site)
                    LabeledContent("Username", value: record.username.isEmpty ? "None" : record.username)
                    LabeledContent("Password") {
                        Text(revealed ?? "••••••••••••")
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .accessibilityIdentifier("passwords.detail.password")
                    }
                }
                .listRowBackground(BrandColor.card)
                Section {
                    Button(revealed == nil ? "Show password" : "Hide password") {
                        if revealed == nil { Task { await reveal(record) } } else { revealed = nil }
                    }
                    .accessibilityIdentifier("passwords.detail.reveal")
                    CopyButton(title: "Copy password") { await copy(record) }
                        .accessibilityIdentifier("passwords.detail.copy")
                    Button("Edit") { editing = true }
                        .accessibilityIdentifier("passwords.detail.edit")
                } footer: {
                    if let message {
                        Text(message).font(BrandFont.footnote)
                    }
                }
                .listRowBackground(BrandColor.card)
                OneTimeCodeSection(vault: vault, record: record) {
                    revision += 1
                    onChange()
                }
                Section {
                    LabeledContent("Saved", value: record.createdAt.formatted(date: .abbreviated, time: .omitted))
                    if let used = record.lastUsedAt {
                        LabeledContent("Last filled", value: used.formatted(date: .abbreviated, time: .shortened))
                    }
                }
                .listRowBackground(BrandColor.card)
                Section {
                    Button("Delete password", role: .destructive) { confirmDelete = true }
                        .accessibilityIdentifier("passwords.detail.delete")
                } footer: {
                    Text("This removes the password from Last1 Wallet only. Your account on \(record.site) stays open.")
                        .font(BrandFont.footnote)
                }
                .listRowBackground(BrandColor.card)
            } else {
                Text("This login was deleted.")
            }
        }
        .brandScreen()
        .navigationTitle(record?.site ?? "Password")
        .onReceive(NotificationCenter.default.publisher(for: .oneTimeCodeSaved)) { _ in revision += 1 }
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $editing) {
            NavigationStack {
                LoginEditView(vault: vault, record: record) {
                    editing = false
                    revealed = nil
                    onChange()
                }
            }
            .keepsOpenForCodeLinks()
        }
        .confirmationDialog("Delete this password?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) { delete() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text((record?.hasCode == true ? "This also deletes its two-factor code. " : "") + "It can't be brought back. Make sure you can still sign in to \(record?.site ?? "this site") another way.")
        }
    }

    private func reveal(_ record: LoginRecord) async {
        do {
            try await LoginUserVerification.evaluate(site: record.site)
            revealed = try vault.password(id: record.id)
            message = nil
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The password could not be shown."
        }
    }

    private func copy(_ record: LoginRecord) async -> Bool {
        do {
            try await LoginUserVerification.evaluate(site: record.site)
            let password = try vault.password(id: record.id)
            // Local only and cleared after 90 seconds, so it doesn't reach other devices
            // through Universal Clipboard or sit on the pasteboard.
            UIPasteboard.general.setItems(
                [[UIPasteboard.typeAutomatic: password]],
                options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(90)]
            )
            message = "Copied. It clears from the clipboard in 90 seconds."
            return true
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The password could not be copied."
        }
        return false
    }

    private func delete() {
        guard let record else { return }
        do {
            try vault.delete(id: record.id)
            LoginIdentitySync.remove(record)
            onChange()
            dismiss()
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The password could not be deleted."
        }
    }
}

/// Add a login, or edit one. Leaving the password empty while editing keeps it.
struct LoginEditView: View {
    let vault: PasswordVault
    let record: LoginRecord?
    /// A two-factor code to save with a new login, and who it says it is for.
    var code: OneTimeCode?
    var label: OneTimeCodeLabel?
    var onSaved: (LoginRecord) -> Void = { _ in }
    let onDone: () -> Void
    @State private var site = ""
    @State private var username = ""
    @State private var password = ""
    @State private var message: String?
    @State private var loaded = false
    @State private var closing = false

    var body: some View {
        Form {
            Section {
                TextField("Site, such as amazon.com", text: $site)
                    .textContentType(.URL)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("passwords.edit.site")
                TextField("Username or email", text: $username)
                    .textContentType(.username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("passwords.edit.username")
                HStack {
                    SecureField(record == nil ? "Password" : "New password (leave empty to keep)", text: $password)
                        .textContentType(.password)
                        .accessibilityIdentifier("passwords.edit.password")
                    Button {
                        password = PasswordGenerator.make()
                    } label: {
                        Image(systemName: "dice")
                    }
                    .accessibilityLabel("Make a strong password")
                    .accessibilityIdentifier("passwords.edit.generate")
                }
            } footer: {
                if let message {
                    Text(message).font(BrandFont.footnote)
                }
            }
            .listRowBackground(BrandColor.card)
        }
        .brandList()
        // A swipe would close the form with the password still in it. See close().
        .interactiveDismissDisabled(!(username.isEmpty && password.isEmpty))
        .navigationTitle(record == nil ? "Add password" : "Edit password")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { close() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") { save() }
                    .accessibilityIdentifier("passwords.edit.save")
            }
        }
        .onAppear {
            guard !loaded else { return }
            site = record?.site ?? label?.site ?? ""
            username = record?.username ?? label?.account ?? ""
            loaded = true
        }
    }

    /// iOS offers to keep a login in Apple Passwords when a form closes with the
    /// password still filled in, so empty the fields first and close a moment later.
    private func close() {
        guard !closing else { return }
        closing = true
        site = ""
        username = ""
        password = ""
        Task {
            try? await Task.sleep(for: .milliseconds(50))
            onDone()
        }
    }

    private func save() {
        guard !closing else { return }
        do {
            if let record {
                let updated = try vault.update(
                    id: record.id,
                    site: site,
                    username: username,
                    password: password.isEmpty ? nil : password
                )
                LoginIdentitySync.replace(record, with: updated)
            } else {
                let old = vault.list().first {
                    $0.site == PasswordVault.host(from: site) && $0.username == username.trimmingCharacters(in: .whitespacesAndNewlines)
                }
                if code != nil, old != nil {
                    throw PasskeyError(code: "exists", message: "This login is already saved. Tap Cancel, then pick it from the list.")
                }
                let saved = try vault.save(site: site, username: username, password: password, code: code)
                if let old { LoginIdentitySync.replace(old, with: saved) } else { LoginIdentitySync.save(saved) }
                onSaved(saved)
            }
            close()
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The password could not be saved."
        }
    }
}
