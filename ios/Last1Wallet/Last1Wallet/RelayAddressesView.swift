import LocalAuthentication
import SwiftUI
import UIKit

/// Logins tab, Emails: a different email address for each site,
/// forwarded to the Last1 ID email. Pause one to stop its mail, or delete
/// it for good.
struct RelayAddressesView: View {
    @ObservedObject var model: WalletModel
    var cache = RelayAliasCache.live
    /// True when the + menu asked for a new address. Read once.
    @Binding var startNew: Bool

    @State private var accountID: String?
    @State private var context: LAContext?
    @State private var aliases: [RelayAlias] = []
    @State private var loading = false
    @State private var message: String?
    @State private var creating = false
    @State private var deleting: RelayAlias?

    private var account: Last1Account? {
        if let accountID, let chosen = model.last1Accounts.first(where: { $0.identityId == accountID }) { return chosen }
        return model.last1Accounts.first
    }

    private var client: RelayClient? {
        guard let account, let context else { return nil }
        return RelayClient(account: account, store: model.passkeyStore, context: context)
    }

    var body: some View {
        List {
            Section {
                BrandTip(systemImage: "envelope.badge.shield.half.filled", text: "Give each site its own email address. Mail to it is forwarded to your Last1 ID email, so the site never learns your real address. If a site leaks it or sends spam, pause or delete that address. To fill one into a signup form, long-press the email field, tap AutoFill, then Passwords, and pick Last1 Wallet.")
                    .listRowBackground(Color.clear)
            }
            if model.last1Accounts.count > 1 {
                Section {
                    Picker("Account", selection: Binding(get: { account?.identityId ?? "" }, set: { switchAccount(to: $0) })) {
                        ForEach(model.last1Accounts) { Text($0.label).tag($0.identityId) }
                    }
                    .accessibilityIdentifier("relay.account")
                } footer: {
                    Text("Each Last1 ID has its own relay addresses. Mail to them goes to that account's email. AutoFill offers the addresses of every account.")
                }
                .listRowBackground(BrandColor.card)
            }
            if model.last1Accounts.isEmpty {
                Section {
                    Text("Sign in to Last1 ID first. Relay addresses forward to the email of that account.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Sign in to Last1 ID") { model.signInToLast1ID() }
                        .disabled(model.accountSignInInFlight)
                        .accessibilityIdentifier("relay.signIn")
                }
                .listRowBackground(BrandColor.card)
            } else if client == nil {
                Section {
                    Button {
                        Task { await unlock() }
                    } label: {
                        Label("Show relay addresses", systemImage: "faceid")
                    }
                    .disabled(loading)
                    .accessibilityIdentifier("relay.unlock")
                } footer: {
                    Text("Face ID lets this wallet prove to Last1 ID that it's you. No password or token is stored.")
                }
                .listRowBackground(BrandColor.card)
            } else {
                Section {
                    Button {
                        creating = true
                    } label: {
                        Label("New relay address", systemImage: "plus.circle")
                    }
                    .disabled(loading)
                    .accessibilityIdentifier("relay.new")
                }
                .listRowBackground(BrandColor.card)
                Section {
                    if aliases.isEmpty && !loading {
                        Text("No relay addresses yet")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                    ForEach(aliases) { alias in
                        row(alias)
                    }
                } header: {
                    Text(account.map { "Forwarding to \($0.label)" } ?? "")
                }
                .listRowBackground(BrandColor.card)
            }
            ForEach(otherAccounts) { other in
                let saved = cache.load(account: other.identityId)
                if !saved.isEmpty {
                    Section {
                        ForEach(saved) { alias in
                            savedRow(alias)
                        }
                    } header: {
                        Text("Saved for \(other.label)")
                    } footer: {
                        Text("Pick \(other.label) above to make, pause or delete its addresses.")
                    }
                    .listRowBackground(BrandColor.card)
                }
            }
            if let message {
                Section {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("relay.message")
                }
                .listRowBackground(BrandColor.card)
            }
        }
        .overlay { if loading { ProgressView() } }
        .brandScreen()
        .navigationTitle("Relay addresses")
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await reload() }
        .sheet(isPresented: $creating) {
            NavigationStack {
                NewRelayAddressView(forwardsTo: account?.label) { site, label in
                    await create(site: site, label: label)
                }
            }
            .keepsOpenForCodeLinks()
        }
        .confirmationDialog(
            "Delete \(deleting?.address ?? "this address")?",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
            titleVisibility: .visible
        ) {
            Button("Delete", role: .destructive) {
                if let alias = deleting { Task { await delete(alias) } }
                deleting = nil
            }
            Button("Cancel", role: .cancel) { deleting = nil }
        } message: {
            Text("Mail to this address will bounce from now on, and it is never given out again. Change your email on that site first if you still need the account.")
        }
        .onAppear {
            model.reloadLast1Accounts()
            aliases = account.map { cache.load(account: $0.identityId) } ?? []
            #if DEBUG
            // Screenshot demo: show the saved addresses without Face ID or Last1 ID.
            if DebugDemoData.isOn, account != nil, context == nil { context = LAContext() }
            #endif
        }
        .task {
            guard startNew else { return }
            startNew = false
            if context == nil { await unlock() }
            if context != nil { creating = true }
        }
    }

    /// Signed-in accounts other than the one shown.
    private var otherAccounts: [Last1Account] {
        model.last1Accounts.filter { $0.identityId != account?.identityId }
    }

    private func switchAccount(to identityId: String) {
        guard identityId != account?.identityId else { return }
        accountID = identityId
        aliases = cache.load(account: identityId)
        message = nil
        if context != nil {
            Task { await reload() }
        }
    }

    private func saveCache() {
        guard let account else { return }
        cache.save(aliases, account: account.identityId, label: account.label)
    }

    /// Another account's address, as last seen on this iPhone. Copy only.
    private func savedRow(_ alias: RelayAlias) -> some View {
        HStack(alignment: .top, spacing: BrandSpace.sm + 4) {
        BrandMonogram(name: alias.title)
        VStack(alignment: .leading, spacing: BrandSpace.xs) {
            Text(alias.title)
                .font(BrandFont.headline)
                .foregroundStyle(BrandColor.foreground)
            Text(alias.address)
                .font(BrandFont.body)
                .foregroundStyle(alias.enabled ? BrandColor.foreground : BrandColor.mutedForeground)
                .textSelection(.enabled)
        }
        }
        .padding(.vertical, BrandSpace.xs)
        .contextMenu {
            Button("Copy address", systemImage: "doc.on.doc") { copy(alias.address) }
        }
        .swipeActions(edge: .leading) {
            Button("Copy") { copy(alias.address) }.tint(.blue)
        }
        .accessibilityIdentifier("relay.savedRow")
    }

    private func row(_ alias: RelayAlias) -> some View {
        HStack(alignment: .top, spacing: BrandSpace.sm + 4) {
        BrandMonogram(name: alias.title)
            .opacity(alias.enabled ? 1 : 0.45)
        VStack(alignment: .leading, spacing: BrandSpace.xs) {
            Text(alias.title)
                .font(BrandFont.headline)
                .foregroundStyle(BrandColor.foreground)
            Text(alias.address)
                .font(BrandFont.body)
                .foregroundStyle(alias.enabled ? BrandColor.foreground : BrandColor.mutedForeground)
                .textSelection(.enabled)
            Text(alias.enabled
                 ? "\(alias.forwardedCount) forwarded"
                 : "Paused: mail to it bounces")
                .font(BrandFont.caption)
                .foregroundStyle(BrandColor.mutedForeground)
        }
        }
        .padding(.vertical, BrandSpace.xs)
        .contextMenu {
            Button("Copy address", systemImage: "doc.on.doc") { copy(alias.address) }
        }
        .swipeActions(edge: .trailing) {
            Button("Delete", role: .destructive) { deleting = alias }
            Button(alias.enabled ? "Pause" : "Resume") {
                Task { await setEnabled(alias, !alias.enabled) }
            }
            .tint(.orange)
        }
        .swipeActions(edge: .leading) {
            Button("Copy") { copy(alias.address) }.tint(.blue)
        }
        .accessibilityIdentifier("relay.row")
    }

    private func copy(_ address: String) {
        UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: address]], options: [.localOnly: true])
        message = "Copied \(address)."
    }

    private func unlock() async {
        guard let account else { return }
        do {
            context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
            await reload()
            if let context { await RoomAccess.shared.refreshIfDue(model.last1Accounts, store: model.passkeyStore, context: context) }
        } catch {
            message = passkeyFlowMessage(error, fallback: "Face ID did not unlock relay addresses.")
        }
    }

    private func run(_ work: (RelayClient) async throws -> Void) async {
        guard let client else { return }
        loading = true
        defer { loading = false }
        do {
            try await work(client)
            message = nil
        } catch {
            message = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached.")
        }
    }

    private func reload() async {
        #if DEBUG
        if DebugDemoData.isOn {
            aliases = account.map { cache.load(account: $0.identityId) } ?? []
            return
        }
        #endif
        let showing = account?.identityId
        await run { client in
            let fresh = try await client.list()
            // The person may have picked another account while this loaded.
            guard showing == account?.identityId else { return }
            aliases = fresh
            saveCache()
        }
    }

    private func create(site: String, label: String) async -> String? {
        var made: RelayAlias?
        await run { client in
            made = try await client.create(site: site, label: label)
        }
        guard let made else { return message ?? "The address could not be made." }
        aliases.insert(made, at: 0)
        saveCache()
        copy(made.address)
        creating = false
        message = "\(made.address) is ready and copied. Paste it into the email field."
        return nil
    }

    private func setEnabled(_ alias: RelayAlias, _ enabled: Bool) async {
        await run { client in
            let updated = try await client.setEnabled(id: alias.id, enabled)
            if let index = aliases.firstIndex(where: { $0.id == alias.id }) { aliases[index] = updated }
            saveCache()
        }
    }

    private func delete(_ alias: RelayAlias) async {
        await run { client in
            try await client.delete(id: alias.id)
            aliases.removeAll { $0.id == alias.id }
            saveCache()
        }
    }
}

/// Asks what the new address is for. Both lines are optional.
struct NewRelayAddressView: View {
    /// The account whose email gets the mail.
    let forwardsTo: String?
    let onCreate: (String, String) async -> String?
    @Environment(\.dismiss) private var dismiss
    @State private var site = ""
    @State private var label = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                TextField("Site, such as shop.com", text: $site)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .accessibilityIdentifier("relay.site")
                TextField("Note (optional)", text: $label)
                    .accessibilityIdentifier("relay.label")
            } footer: {
                Text((forwardsTo.map { "Mail is forwarded to \($0). " } ?? "") + "The site and note help you tell your addresses apart. Last1 ID keeps them with the address.")
            }
            .listRowBackground(BrandColor.card)
            if let error {
                Text(error)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
            }
        }
        .brandList()
        .navigationTitle("New relay address")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Create") {
                    busy = true
                    Task {
                        error = await onCreate(site.trimmingCharacters(in: .whitespaces), label.trimmingCharacters(in: .whitespaces))
                        busy = false
                    }
                }
                .disabled(busy)
                .accessibilityIdentifier("relay.create")
            }
        }
    }
}
