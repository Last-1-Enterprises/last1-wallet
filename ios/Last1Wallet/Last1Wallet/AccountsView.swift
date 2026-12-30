import Last1WalletCore
import SwiftUI

/// Accounts tab: every site this wallet has a login or relay address for,
/// and a way to close each one.
struct AccountsView: View {
    @ObservedObject var model: WalletModel
    var vault = PasswordVault(environment: .live)
    var cache = RelayAliasCache.live

    @State private var sites: [SiteAccount] = []
    @State private var search = ""

    private var shown: [SiteAccount] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !query.isEmpty else { return sites }
        return sites.filter { $0.site.contains(query) }
    }

    var body: some View {
        List {
            Section {
                BrandTip(systemImage: "rectangle.stack.fill", text: "Every site you have a saved login or relay address for. Open one to delete the account, cut off its relay address, or send a formal deletion request.")
                    .listRowBackground(Color.clear)
            }
            Section {
                if shown.isEmpty {
                    Text(sites.isEmpty ? "No accounts yet. Save a login or make a relay address for a site and it shows up here." : "No matching sites")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
                }
                ForEach(shown) { site in
                    NavigationLink {
                        SiteAccountView(model: model, site: site, vault: vault, cache: cache) { reload() }
                    } label: {
                        row(site)
                    }
                    .accessibilityIdentifier("accounts.row")
                }
            }
            .listRowBackground(BrandColor.card)
        }
        .brandScreen()
        .navigationTitle("Accounts")
        .navigationBarTitleDisplayMode(.large)
        .searchable(text: $search, prompt: "Search sites")
        .onAppear { reload() }
    }

    private func row(_ site: SiteAccount) -> some View {
        HStack(spacing: BrandSpace.sm + 4) {
            BrandMonogram(name: site.site)
            VStack(alignment: .leading, spacing: 2) {
                Text(site.site)
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.foreground)
                Text(summary(site))
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.mutedForeground)
            }
        }
        .padding(.vertical, BrandSpace.xs)
    }

    private func summary(_ site: SiteAccount) -> String {
        var parts: [String] = []
        if let login = site.logins.first {
            parts.append(site.logins.count > 1 ? "\(site.logins.count) logins" : login.username)
        }
        if let alias = site.activeAlias {
            parts.append(alias.alias.enabled ? alias.alias.address : "relay address cut off")
        }
        if let request = DeletionRequestLog.live.latest(for: site.site) {
            parts.append("deletion requested, answer due \(request.dueAt.formatted(date: .abbreviated, time: .omitted))")
        }
        return parts.joined(separator: " · ")
    }

    private func reload() {
        model.reloadLast1Accounts()
        let owned = cache.loadAccounts().flatMap { pair in
            pair.value.aliases.map { OwnedRelayAlias(alias: $0, accountId: pair.key) }
        }
        sites = SiteAccount.build(logins: vault.list(), aliases: owned)
    }
}

/// One site: how to delete the account there, and the wallet's own steps
/// (cut off the relay address, delete the saved login, send a request).
struct SiteAccountView: View {
    @ObservedObject var model: WalletModel
    @State var site: SiteAccount
    var vault: PasswordVault
    var cache: RelayAliasCache
    let onChange: () -> Void

    @Environment(\.openURL) private var openURL
    @State private var directory: DeletionDirectory?
    @State private var loadingDirectory = true
    @State private var busy = false
    @State private var message: String?
    @State private var confirmCutOff = false
    @State private var deletingLogin: LoginRecord?
    @State private var writing = false
    @State private var sent: SentDeletionRequest?

    private var entry: DeletionSite? { directory?.site(for: site.site) }

    var body: some View {
        List {
            Section("Delete on \(site.site)") {
                if loadingDirectory {
                    ProgressView()
                } else if let entry {
                    Text(entry.difficulty.summary)
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                    if let notes = entry.notes {
                        Text(notes)
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let url = entry.safeURL {
                        Button {
                            openURL(url)
                        } label: {
                            Label("Open \(entry.name)'s delete page", systemImage: "safari")
                        }
                        .accessibilityIdentifier("accounts.deletePage")
                    }
                } else {
                    Text("This site isn't in the deletion list. Look for \"Delete account\" in its settings, or send a deletion request below.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .listRowBackground(BrandColor.card)

            if !site.aliases.isEmpty {
                Section {
                    ForEach(site.aliases, id: \.alias.id) { owned in
                        VStack(alignment: .leading, spacing: BrandSpace.xs) {
                            Text(owned.alias.address)
                                .font(BrandFont.body)
                                .foregroundStyle(owned.alias.enabled ? BrandColor.foreground : BrandColor.mutedForeground)
                                .textSelection(.enabled)
                            Text(owned.alias.enabled ? "On: mail is forwarded to you" : "Cut off: mail to it bounces")
                                .font(BrandFont.caption)
                                .foregroundStyle(BrandColor.mutedForeground)
                        }
                    }
                    if site.aliases.contains(where: { $0.alias.enabled }) {
                        Button("Cut off relay address", role: .destructive) { confirmCutOff = true }
                            .disabled(busy)
                            .accessibilityIdentifier("accounts.cutOff")
                    }
                } header: {
                    Text("Relay address")
                } footer: {
                    Text("Cutting off stops the site's mail at once. You can turn it back on in the Logins tab, under Emails.")
                }
                .listRowBackground(BrandColor.card)
            }

            if !site.logins.isEmpty {
                Section {
                    ForEach(site.logins) { login in
                        HStack {
                            Text(login.username)
                                .font(BrandFont.body)
                                .foregroundStyle(BrandColor.foreground)
                            Spacer()
                            Button("Delete", role: .destructive) { deletingLogin = login }
                                .buttonStyle(.borderless)
                                .accessibilityIdentifier("accounts.deleteLogin")
                        }
                    }
                } header: {
                    Text("Saved login")
                } footer: {
                    Text("Delete the saved login after the site has closed the account, so you can still sign in to finish.")
                }
                .listRowBackground(BrandColor.card)
            }

            Section {
                if let sent {
                    Text("Request sent to \(sent.to) on \(sent.sentAt.formatted(date: .abbreviated, time: .omitted)). Answer due by \(sent.dueAt.formatted(date: .long, time: .omitted)).")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Clear this reminder") {
                        try? DeletionRequestLog.live.remove(site: site.site)
                        self.sent = nil
                        onChange()
                    }
                }
                Button {
                    writing = true
                } label: {
                    Label(sent == nil ? "Write a deletion request" : "Write another request", systemImage: "envelope")
                }
                .accessibilityIdentifier("accounts.writeRequest")
            } header: {
                Text("Formal request")
            } footer: {
                Text("A GDPR or CCPA request asks the site to delete the account and all your data. Sites covered by those laws must answer within one month or 45 days.")
            }
            .listRowBackground(BrandColor.card)

            if let message {
                Section {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("accounts.message")
                }
                .listRowBackground(BrandColor.card)
            }
        }
        .overlay { if busy { ProgressView() } }
        .brandScreen()
        .navigationTitle(site.site)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            sent = DeletionRequestLog.live.latest(for: site.site)
            directory = await DeletionDirectoryStore.live.load(issuer: Last1OAuthClient.issuer)
            loadingDirectory = false
        }
        .confirmationDialog("Cut off the relay address for \(site.site)?", isPresented: $confirmCutOff, titleVisibility: .visible) {
            Button("Cut off", role: .destructive) { Task { await cutOff() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Mail from \(site.site) will bounce from now on, including password resets. If you still need to sign in to close the account, do that first.")
        }
        .confirmationDialog(
            "Delete the saved login \(deletingLogin?.username ?? "")?",
            isPresented: Binding(get: { deletingLogin != nil }, set: { if !$0 { deletingLogin = nil } }),
            titleVisibility: .visible
        ) {
            Button("Delete", role: .destructive) {
                if let login = deletingLogin { delete(login) }
                deletingLogin = nil
            }
            Button("Cancel", role: .cancel) { deletingLogin = nil }
        } message: {
            Text("This only removes it from this wallet. It doesn't close the account on \(site.site).")
        }
        .sheet(isPresented: $writing) {
            NavigationStack {
                DeletionRequestView(model: model, site: site, siteEmail: entry?.email, siteName: entry?.name ?? site.site) { request in
                    try? DeletionRequestLog.live.add(request)
                    sent = request
                    onChange()
                }
            }
            .keepsOpenForCodeLinks()
        }
    }

    private func account(for owned: OwnedRelayAlias) -> Last1Account? {
        model.last1Accounts.first { $0.identityId == owned.accountId } ?? (owned.accountId.isEmpty ? model.last1Accounts.first : nil)
    }

    private func cutOff() async {
        busy = true
        defer { busy = false }
        for (index, owned) in site.aliases.enumerated() where owned.alias.enabled {
            guard let account = account(for: owned) else {
                message = "Sign in to the Last1 ID that made \(owned.alias.address) to cut it off."
                continue
            }
            do {
                let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                let client = RelayClient(account: account, store: model.passkeyStore, context: context)
                let updated = try await client.setEnabled(id: owned.alias.id, false)
                site.aliases[index].alias = updated
                var saved = cache.load(account: owned.accountId)
                if let i = saved.firstIndex(where: { $0.id == updated.id }) { saved[i] = updated }
                cache.save(saved, account: owned.accountId, label: account.label)
                message = "\(updated.address) is cut off. Mail to it now bounces."
            } catch {
                message = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached.")
            }
        }
        onChange()
    }

    private func delete(_ login: LoginRecord) {
        do {
            try vault.delete(id: login.id)
            LoginIdentitySync.remove(login)
            site.logins.removeAll { $0.id == login.id }
            message = "The saved login is deleted from this wallet."
            onChange()
        } catch let error as PasskeyError {
            message = error.message
        } catch {
            message = "The login could not be deleted."
        }
    }
}

/// Drafts a GDPR or CCPA deletion request and opens it in Mail, addressed
/// so it goes out from the site's relay address.
struct DeletionRequestView: View {
    @ObservedObject var model: WalletModel
    let site: SiteAccount
    let siteEmail: String?
    let siteName: String
    let onSent: (SentDeletionRequest) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var law: DeletionRequest.Law = .gdpr
    @State private var recipient = ""
    @State private var busy = false
    @State private var error: String?

    private var request: DeletionRequest {
        DeletionRequest(
            siteName: siteName,
            accountEmail: site.accountEmail ?? "",
            username: site.logins.first?.username,
            law: law
        )
    }

    private var owner: Last1Account? {
        guard let alias = site.activeAlias else { return nil }
        return model.last1Accounts.first { $0.identityId == alias.accountId } ?? (alias.accountId.isEmpty ? model.last1Accounts.first : nil)
    }

    var body: some View {
        Form {
            Section {
                Picker("Law", selection: $law) {
                    ForEach(DeletionRequest.Law.allCases) { Text($0.title).tag($0) }
                }
                TextField("Site's privacy email", text: $recipient)
                    .keyboardType(.emailAddress)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("accounts.recipient")
            } footer: {
                Text("Look for a privacy or data-protection email in the site's privacy policy.")
            }
            .listRowBackground(BrandColor.card)
            Section("Message") {
                Text(request.subject)
                    .font(BrandFont.headline)
                Text(request.body)
                    .font(BrandFont.footnote)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .listRowBackground(BrandColor.card)
            Section {
                if let alias = site.activeAlias, let owner {
                    Text("Mail opens with a draft. Send it from \(owner.label): the relay sends it on from \(alias.alias.address), so the site never sees your real address.")
                        .font(BrandFont.footnote)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("This site has no relay address, so the request goes from your own email. Send it from the address the account uses.")
                        .font(BrandFont.footnote)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let error {
                    Text(error)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .listRowBackground(BrandColor.card)
        }
        .brandList()
        .navigationTitle("Deletion request")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Open in Mail") { Task { await open() } }
                    .disabled(busy || !Self.looksLikeEmail(recipient) || request.accountEmail.isEmpty)
                    .accessibilityIdentifier("accounts.openMail")
            }
        }
        .onAppear { if recipient.isEmpty, let siteEmail { recipient = siteEmail } }
    }

    nonisolated static func looksLikeEmail(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespaces).range(of: #"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$"#, options: .regularExpression) != nil
    }

    private func open() async {
        busy = true
        defer { busy = false }
        error = nil
        let to = recipient.trimmingCharacters(in: .whitespaces).lowercased()
        var draftTo = to
        var from = request.accountEmail
        if let alias = site.activeAlias, alias.alias.enabled {
            guard let owner else {
                error = "Sign in to the Last1 ID that made \(alias.alias.address) first."
                return
            }
            do {
                let context = try await PasskeyUserVerification.evaluate(rpID: owner.rpID)
                let client = RelayClient(account: owner, store: model.passkeyStore, context: context)
                let compose = try await client.compose(id: alias.alias.id, to: to)
                draftTo = compose.address
                from = compose.from
            } catch {
                self.error = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached.")
                return
            }
        }
        guard let url = request.mailURL(to: draftTo) else {
            error = "The draft could not be made."
            return
        }
        openURL(url)
        let now = Date()
        onSent(SentDeletionRequest(
            id: UUID().uuidString,
            site: site.site,
            law: law.rawValue,
            sentFrom: from,
            to: to,
            sentAt: now,
            dueAt: law.deadline(from: now)
        ))
        dismiss()
    }
}
