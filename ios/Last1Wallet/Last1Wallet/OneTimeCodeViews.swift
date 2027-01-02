import SwiftUI
import UIKit

/// The two-factor part of a login: adds a code, or shows the current one after
/// Face ID.
struct OneTimeCodeSection: View {
    let vault: PasswordVault
    let record: LoginRecord
    let onChange: () -> Void
    @State private var code: OneTimeCode?
    @State private var message: String?
    @State private var adding = false
    @State private var confirmRemove = false

    var body: some View {
        Section {
            if record.hasCode == true {
                if let code {
                    OneTimeCodeRow(code: code)
                    Button("Hide code") { self.code = nil }
                } else {
                    Button("Show code") { Task { await use { code = $0 } } }
                        .accessibilityIdentifier("passwords.code.show")
                }
                CopyButton(title: "Copy code") {
                    var copied = false
                    await use { code in
                        copy(code)
                        copied = true
                    }
                    return copied
                }
                .accessibilityIdentifier("passwords.code.copy")
                Button("Remove two-factor code", role: .destructive) { confirmRemove = true }
                    .accessibilityIdentifier("passwords.code.remove")
            } else {
                Button("Add two-factor code") { adding = true }
                    .accessibilityIdentifier("passwords.code.add")
            }
        } header: {
            // On the header, which stays when the rows change. On the Section
            // these would be applied to every row.
            Text("Two-factor code")
                .sheet(isPresented: $adding) {
                    NavigationStack {
                        OneTimeCodeAddView(site: record.site) { new, _ in
                            let old = record
                            LoginIdentitySync.replace(old, with: try vault.setCode(new, id: record.id))
                            // Shown right away: the site asks for one to finish setup.
                            code = new
                            message = "Enter this code on \(record.site) to finish turning on two-factor."
                            onChange()
                        }
                    }
                    .keepsOpenForCodeLinks()
                }
                .confirmationDialog("Remove this two-factor code?", isPresented: $confirmRemove, titleVisibility: .visible) {
                    Button("Remove", role: .destructive) { remove() }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("Turn off two-factor on \(record.site) first, or you could be locked out of your account there.")
                }
        } footer: {
            if let message {
                Text(message).font(BrandFont.footnote)
            } else if record.hasCode != true {
                Text("If \(record.site) asks for a code from an authenticator app, Last1 Wallet can make it.")
                    .font(BrandFont.footnote)
            }
        }
        .listRowBackground(BrandColor.card)
    }

    private func use(_ action: (OneTimeCode) -> Void) async {
        do {
            try await LoginUserVerification.evaluate(reason: "Confirm it is you to use your two-factor code for \(record.site).")
            let code = try vault.code(id: record.id)
            message = nil
            action(code)
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The code could not be shown."
        }
    }

    private func copy(_ code: OneTimeCode) {
        message = code.copyToClipboard()
    }

    private func remove() {
        do {
            LoginIdentitySync.replace(record, with: try vault.setCode(nil, id: record.id))
            code = nil
            message = nil
            onChange()
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The code could not be removed."
        }
    }
}

/// Says "Copied" on the button itself. The note below it can sit behind the tab bar.
struct CopyButton: View {
    let title: String
    let copy: () async -> Bool
    @State private var copied = 0
    @State private var showsCopied = false

    var body: some View {
        Button(showsCopied ? "Copied" : title) {
            Task {
                if await copy() {
                    copied += 1
                    showsCopied = true
                }
            }
        }
        .task(id: copied) {
            guard copied > 0, (try? await Task.sleep(for: .seconds(3))) != nil else { return }
            showsCopied = false
        }
    }
}

/// The current code, counting down to the next one.
struct OneTimeCodeRow: View {
    let code: OneTimeCode
    @Environment(\.dynamicTypeSize) private var textSize

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            LabeledContent("Code") {
                VStack(alignment: textSize.isAccessibilitySize ? .leading : .trailing, spacing: 2) {
                    Text(code.code(at: context.date))
                        .font(.title2.monospacedDigit())
                        .textSelection(.enabled)
                        .accessibilityIdentifier("passwords.code.value")
                    Text("New code in \(code.secondsLeft(at: context.date)) seconds")
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                }
            }
        }
    }
}

extension OneTimeCode {
    /// Copies the current code, on this iPhone only. Returns what to tell the person.
    @MainActor
    func copyToClipboard() -> String {
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: code()]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
        )
        return "Copied. It clears from the clipboard in 60 seconds."
    }
}

/// Scan the site's QR code, or type the setup key it shows.
struct OneTimeCodeAddView: View {
    /// Nil when the login is picked after the scan. The sheet then stays open.
    let site: String?
    let save: (OneTimeCode, OneTimeCodeLabel) throws -> Void
    @State private var scanning = false
    @State private var typed = ""
    @State private var message: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                Text("On \(site ?? "the site"), turn on two-factor with an authenticator app. It shows a QR code and a setup key.")
                    .font(BrandFont.body)
                    .fixedSize(horizontal: false, vertical: true)
                if scanning {
                    QRScanner(onFrame: { text in
                        // Frames already queued keep arriving after the first one.
                        guard scanning else { return }
                        scanning = false
                        add(text)
                    }, onUnavailable: {
                        scanning = false
                        message = "The camera is not available. Type the setup key instead."
                    })
                    .frame(height: 280)
                    .listRowInsets(EdgeInsets())
                }
                Button(scanning ? "Stop scanning" : "Scan the QR code") {
                    message = nil
                    scanning.toggle()
                }
                .accessibilityIdentifier("passwords.code.scan")
            }
            .listRowBackground(BrandColor.card)
            Section {
                TextField("Setup key", text: $typed)
                    .font(BrandFont.mono)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("passwords.code.key")
            } footer: {
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .accessibilityIdentifier("passwords.code.error")
                }
            }
            .listRowBackground(BrandColor.card)
        }
        .brandList()
        .navigationTitle("Add code")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button(site == nil ? "Next" : "Add") { add(typed) }
                    .disabled(typed.trimmingCharacters(in: .whitespaces).isEmpty)
                    .accessibilityIdentifier("passwords.code.save")
            }
        }
    }

    private func add(_ text: String) {
        do {
            try save(OneTimeCode(text), OneTimeCodeLabel(text))
            message = nil
            if site != nil { dismiss() }
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The code could not be added."
        }
    }
}

/// A setup link another app, a website or the Camera opened in the wallet.
/// iOS lists apps that open otpauth: links under "Set Up Codes In".
struct OneTimeCodeLink: Identifiable {
    let id = UUID()
    let text: String

    init?(url: URL) {
        guard url.scheme?.lowercased() == "otpauth" else { return nil }
        text = url.absoluteString
    }
}

/// Decides which screen shows a setup link. SwiftUI closes an open sheet, and
/// loses what was typed in it, when the screen under it presents another one.
/// So a link opens on top of the front sheet instead.
@MainActor
final class OneTimeCodeLinkCenter: ObservableObject {
    static let shared = OneTimeCodeLinkCenter()

    private struct Opened {
        let link: OneTimeCodeLink
        /// The sheet it is shown over. Nil is the app's main screen.
        var host: UUID?
    }

    @Published private var opened: [Opened] = []
    /// Open sheets, the front one last.
    private var hosts: [UUID] = []

    /// Shows a link over the front sheet. A newer link replaces one there.
    func open(_ link: OneTimeCodeLink) {
        let host = hosts.last
        opened.removeAll { $0.host == host }
        opened.append(Opened(link: link, host: host))
    }

    func link(over host: UUID?) -> OneTimeCodeLink? {
        opened.last { $0.host == host }?.link
    }

    func close(over host: UUID?) {
        opened.removeAll { $0.host == host }
    }

    func sheetOpened(_ host: UUID) {
        if !hosts.contains(host) { hosts.append(host) }
    }

    /// A link that arrived while the sheet was closing goes to the one below.
    func sheetClosed(_ host: UUID) {
        hosts.removeAll { $0 == host }
        for index in opened.indices where opened[index].host == host {
            opened[index].host = hosts.last
        }
    }
}

extension View {
    /// Put on the content of a sheet someone types in, so a setup link opens
    /// over it and closing the link comes back to it.
    func keepsOpenForCodeLinks() -> some View {
        modifier(OneTimeCodeLinkHost())
    }
}

private struct OneTimeCodeLinkHost: ViewModifier {
    @ObservedObject private var center = OneTimeCodeLinkCenter.shared
    @State private var id = UUID()

    func body(content: Content) -> some View {
        content
            .onAppear { center.sheetOpened(id) }
            .onDisappear { center.sheetClosed(id) }
            .sheet(item: Binding(get: { center.link(over: id) }, set: { if $0 == nil { center.close(over: id) } })) { link in
                NewOneTimeCodeView(vault: PasswordVault(environment: .live), link: link) { center.close(over: id) }
            }
    }
}

extension Notification.Name {
    /// A code was saved from a sheet that the login screens don't own.
    static let oneTimeCodeSaved = Notification.Name("last1.oneTimeCodeSaved")
}

/// Adds a code before its login is known: scan or type it, then pick the login
/// it belongs to or add that login. A setup link skips the scan. Nothing is
/// saved until the person picks.
struct NewOneTimeCodeView: View {
    let vault: PasswordVault
    var link: OneTimeCodeLink?
    let onClose: () -> Void
    @State private var scanned: Scanned?

    private struct Scanned: Hashable {
        let id = UUID()
        let code: OneTimeCode
        let label: OneTimeCodeLabel

        static func == (a: Self, b: Self) -> Bool { a.id == b.id }
        func hash(into hasher: inout Hasher) { hasher.combine(id) }
    }

    var body: some View {
        NavigationStack {
            if let link {
                linked(link)
            } else {
                OneTimeCodeAddView(site: nil) { code, label in
                    scanned = Scanned(code: code, label: label)
                }
                .navigationDestination(item: $scanned) { scanned in
                    OneTimeCodeLoginPicker(vault: vault, code: scanned.code, label: scanned.label, onClose: onClose)
                }
            }
        }
    }

    @ViewBuilder
    private func linked(_ link: OneTimeCodeLink) -> some View {
        switch Result(catching: { try OneTimeCode(link.text) }) {
        case .success(let code):
            OneTimeCodeLoginPicker(vault: vault, code: code, label: OneTimeCodeLabel(link.text), onClose: onClose)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { onClose() }
                    }
                }
        case .failure(let error):
            List {
                Text((error as? PasskeyError)?.message ?? "That two-factor setup code is damaged.")
                    .accessibilityIdentifier("passwords.code.error")
                    .listRowBackground(BrandColor.card)
            }
            .brandList()
            .navigationTitle("Add code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { onClose() }
                }
            }
        }
    }
}

/// Which login a code is for. After the pick it shows the code, because the
/// site asks for one to finish setup.
private struct OneTimeCodeLoginPicker: View {
    let vault: PasswordVault
    let code: OneTimeCode
    let label: OneTimeCodeLabel
    let onClose: () -> Void
    @State private var logins: [LoginRecord] = []
    @State private var search = ""
    @State private var saved: LoginRecord?
    @State private var addingLogin = false
    @State private var replacing: LoginRecord?
    @State private var message: String?

    private var query: String { search.trimmingCharacters(in: .whitespaces).lowercased() }

    var body: some View {
        Group {
            if let saved {
                done(saved)
            } else {
                picker
            }
        }
        // On both screens, so the sheet can close while the picker is replaced.
        .sheet(isPresented: $addingLogin) {
            NavigationStack {
                LoginEditView(vault: vault, record: nil, code: code, label: label, onSaved: finish) {
                    addingLogin = false
                }
            }
            .keepsOpenForCodeLinks()
        }
    }

    private var picker: some View {
        let suggested = query.isEmpty ? label.suggestions(from: logins) : []
        let others = logins.filter { record in
            query.isEmpty
                ? !suggested.contains(record)
                : record.site.contains(query) || record.username.lowercased().contains(query)
        }
        return List {
            Section {
                if !label.issuer.isEmpty { LabeledContent("Code for", value: label.issuer) }
                if !label.account.isEmpty { LabeledContent("Account", value: label.account) }
                Button("Add a new login") { addingLogin = true }
                    .accessibilityIdentifier("passwords.code.newLogin")
            } footer: {
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                } else {
                    Text("Pick the login this code is for. If it isn't saved yet, add it." + (label.issuer.isEmpty && label.account.isEmpty ? "" : " The site and account shown come from the setup code. Last1 Wallet hasn't checked them."))
                        .font(BrandFont.footnote)
                }
            }
            .listRowBackground(BrandColor.card)
            if !suggested.isEmpty {
                Section("Suggested") { rows(suggested) }
                    .listRowBackground(BrandColor.card)
            }
            if !others.isEmpty {
                Section(suggested.isEmpty ? "Logins" : "Other logins") { rows(others) }
                    .listRowBackground(BrandColor.card)
            }
        }
        .searchable(text: $search, prompt: "Search sites and usernames")
        .brandList()
        .navigationTitle("Pick a login")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { logins = vault.list() }
        .confirmationDialog(
            "Replace the two-factor code?",
            isPresented: Binding(get: { replacing != nil }, set: { if !$0 { replacing = nil } }),
            titleVisibility: .visible,
            presenting: replacing
        ) { record in
            Button("Replace", role: .destructive) { add(to: record) }
            Button("Cancel", role: .cancel) {}
        } message: { record in
            Text("\(record.site) already has a code here. The old one can't be brought back, so replace it only if you set up two-factor again on \(record.site).")
        }
    }

    private func rows(_ records: [LoginRecord]) -> some View {
        ForEach(records) { record in
            Button {
                if record.hasCode == true { replacing = record } else { add(to: record) }
            } label: {
                HStack(spacing: BrandSpace.sm + 4) {
                    BrandMonogram(name: record.site)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(record.site)
                            .font(BrandFont.headline)
                            .foregroundStyle(BrandColor.foreground)
                        Text((record.username.isEmpty ? "No username" : record.username) + (record.hasCode == true ? ", has a code" : ""))
                            .font(BrandFont.caption)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                }
                .padding(.vertical, BrandSpace.xs)
            }
            .accessibilityIdentifier("passwords.code.login")
        }
    }

    private func done(_ record: LoginRecord) -> some View {
        List {
            Section {
                LabeledContent("Site", value: record.site)
                LabeledContent("Username", value: record.username.isEmpty ? "None" : record.username)
                OneTimeCodeRow(code: code)
                Button("Copy code") { message = code.copyToClipboard() }
            } footer: {
                Text(message ?? "Enter this code on \(record.site) to finish turning on two-factor. You can find it again in the Logins tab, inside this login.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
        }
        .brandList()
        .navigationTitle("Code added")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden()
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { onClose() }
                    .accessibilityIdentifier("passwords.code.done")
            }
        }
    }

    private func add(to record: LoginRecord) {
        do {
            let new = try vault.setCode(code, id: record.id)
            LoginIdentitySync.replace(record, with: new)
            finish(new)
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The code could not be added."
        }
    }

    private func finish(_ record: LoginRecord) {
        message = nil
        saved = record
        NotificationCenter.default.post(name: .oneTimeCodeSaved, object: nil)
    }
}
