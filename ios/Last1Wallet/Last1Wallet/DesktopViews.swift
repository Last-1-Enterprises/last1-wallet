import Last1WalletCore
import LocalAuthentication
import SwiftUI

// MARK: - Pair a computer

/// Shown when the Camera opens a computer's pairing QR.
struct DesktopPairSheet: View {
    @ObservedObject var model: WalletModel
    let link: DesktopPairLink
    let close: () -> Void

    @State private var accountID: String?
    @State private var working = false
    @State private var message: String?
    @State private var done = false
    @State private var notificationsOff = false

    private var account: Last1Account? {
        if model.last1Accounts.count == 1 { return model.last1Accounts.first }
        return model.last1Accounts.first { $0.identityId == accountID }
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                Text(done ? "Paired with \(link.name)" : "Pair with \(link.name)?")
                    .font(BrandFont.title)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("desktop.pair.title")
                Text(done
                     ? "When Chrome on that computer asks for a login, a code or your details, Last1 Wallet shows the site here and sends it only after Face ID."
                     : "Chrome on this computer will be able to ask this iPhone for logins, two-factor codes, your details and your list of accounts. Each one needs your Face ID here, and passwords are never stored on the computer. It will also show when a program or a Parley room is waiting for you. Pair only a computer in front of you. If someone sent you this code, don't pair.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .fixedSize(horizontal: false, vertical: true)
                if notificationsOff {
                    Text("Notifications are off, so this iPhone won't tell you when the computer asks. Turn them on in Settings > Apps > Last1 Wallet, or open Me > Computers > Check login requests within two minutes.")
                        .font(BrandFont.subheadline)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("desktop.pair.notificationsOff")
                }
                if model.last1Accounts.isEmpty {
                    Text("Sign in to Last1 ID on the Me tab first.")
                        .font(BrandFont.subheadline)
                        .foregroundStyle(BrandColor.danger)
                } else if model.last1Accounts.count > 1 && !done {
                    Picker("Account", selection: $accountID) {
                        Text("Choose an account").tag(Optional<String>.none)
                        ForEach(model.last1Accounts) { Text($0.label).tag(Optional($0.identityId)) }
                    }
                    .pickerStyle(.menu)
                    .accessibilityIdentifier("desktop.pair.account")
                }
                if let message {
                    Text(message)
                        .font(BrandFont.subheadline)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("desktop.pair.message")
                }
                Spacer()
                if done {
                    Button("Done", action: close)
                        .buttonStyle(.borderedProminent)
                        .frame(maxWidth: .infinity)
                } else {
                    Button {
                        Task { await pair() }
                    } label: {
                        if working { ProgressView() } else { Text("Pair with Face ID") }
                    }
                    .buttonStyle(.borderedProminent)
                    .frame(maxWidth: .infinity)
                    .disabled(working || account == nil)
                    .accessibilityIdentifier("desktop.pair.approve")
                    Button("Cancel", role: .cancel, action: close)
                        .frame(maxWidth: .infinity)
                }
            }
            .padding(BrandSpace.lg)
            .background(BrandColor.background)
        }
    }

    private func pair() async {
        guard let account else { return }
        working = true
        defer { working = false }
        do {
            let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
            let client = DesktopClient(account: account, store: model.passkeyStore, context: context)
            _ = try await DesktopPairingFlow.pair(link: link, account: account, client: client)
            message = nil
            done = true
            notificationsOff = !(await DesktopCenter.shared.turnOnNotifications(client, account: account))
        } catch {
            message = passkeyFlowMessage(error, fallback: "This computer could not be paired. Show a new QR on it and scan again.")
        }
    }
}

// MARK: - Requests from computers

/// Login requests waiting from paired computers. Opened from a notification
/// or from the Computers screen.
struct DesktopRequestsSheet: View {
    @ObservedObject var model: WalletModel
    let close: () -> Void
    var vault = PasswordVault()
    var pairings = DesktopPairingStore.live
    var profiles = AutofillProfileStore.live
    var aliases = RelayAliasCache.live

    @State private var context: LAContext?
    @State private var requests: [DesktopRequest] = []
    @State private var loading = false
    @State private var message: String?
    @State private var answered: [String: String] = [:]

    var body: some View {
        NavigationStack {
            List {
                if context == nil {
                    Section {
                        Button {
                            Task { await unlock() }
                        } label: {
                            Label("Show requests", systemImage: "faceid")
                        }
                        .disabled(loading)
                        .accessibilityIdentifier("desktop.requests.unlock")
                    } footer: {
                        Text("Face ID lets this wallet prove to Last1 ID that it's you before it lists what your computers asked for.")
                    }
                    .listRowBackground(BrandColor.card)
                } else if requests.isEmpty && !loading {
                    Section {
                        Text("No computer is waiting. Requests last two minutes.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                    .listRowBackground(BrandColor.card)
                }
                ForEach(requests) { request in
                    DesktopRequestRow(
                        request: request,
                        logins: request.logins(in: vault.list()),
                        profiles: request.kind == .profile ? filledProfiles : [],
                        state: saveState(request),
                        outcome: answered[request.id],
                        answer: { choice in
                            Task { await answer(request, choice) }
                        }
                    )
                }
                if let message {
                    Section {
                        Text(message)
                            .font(BrandFont.subheadline)
                            .foregroundStyle(BrandColor.danger)
                            .accessibilityIdentifier("desktop.requests.message")
                    }
                    .listRowBackground(BrandColor.card)
                }
            }
            .brandList()
            .navigationTitle("Login requests")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Close", action: close) }
                if context != nil {
                    ToolbarItem(placement: .primaryAction) {
                        Button { Task { await load() } } label: { Image(systemName: "arrow.clockwise") }
                            .accessibilityLabel("Check again")
                            .disabled(loading)
                    }
                }
            }
            .overlay { if loading { ProgressView() } }
        }
    }

    private var pairedAccounts: [Last1Account] {
        let ids = Set(pairings.all().map(\.identityId))
        return model.last1Accounts.filter { ids.contains($0.identityId) }
    }

    private var filledProfiles: [NamedAutofillProfile] {
        profiles.loadBook().profiles.filter { !$0.profile.isEmpty }
    }

    private func saveState(_ request: DesktopRequest) -> String {
        guard case .save(let username, let password) = request.kind else { return "" }
        guard let record = vault.list().first(where: { $0.site == request.host && $0.username == username }) else { return "new" }
        return ((try? vault.password(id: record.id)) ?? "") == password ? "same" : "changed"
    }

    private func unlock() async {
        guard let first = pairedAccounts.first else {
            message = "No computer is paired. Pair one from the Computers screen on the Me tab."
            return
        }
        do {
            context = try await PasskeyUserVerification.evaluate(rpID: first.rpID)
            await load()
        } catch {
            message = passkeyFlowMessage(error, fallback: "Face ID did not unlock login requests.")
        }
    }

    private func load() async {
        guard let context else { return }
        loading = true
        defer { loading = false }
        var found: [DesktopRequest] = []
        do {
            for account in pairedAccounts {
                let client = DesktopClient(account: account, store: model.passkeyStore, context: context)
                await DesktopCenter.shared.sendPushTokenIfNeeded(client, account: account)
                for pending in try await client.pending() {
                    // A request that can't be opened with this phone's key, or
                    // is too old, is never shown.
                    guard let pairing = pairings.pairing(id: pending.pairingId), pairing.identityId == account.identityId,
                          let request = DesktopRequest.open(pending, pairing: pairing) else { continue }
                    found.append(request)
                }
            }
            requests = found
            message = nil
            // A login saved on a trusted computer a moment ago may be the one asked for.
            await DesktopTrust.sync(model.last1Accounts)
            await RoomAccess.shared.refreshIfDue(model.last1Accounts, store: model.passkeyStore, context: context)
        } catch {
            message = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached.")
        }
    }

    /// Sends the sealed answer. Anything that sends or saves something needs Face ID again.
    private func answer(_ request: DesktopRequest, _ choice: DesktopAnswer) async {
        guard let account = model.last1Accounts.first(where: { $0.identityId == request.pairing.identityId }) else { return }
        loading = true
        defer { loading = false }
        do {
            var signing = context
            var trusting = false
            var body: [String: Any]
            switch choice {
            case .approve(let loginID):
                signing = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                guard let record = vault.record(id: loginID), PasswordVault.matches(site: record.site, host: request.host) else {
                    throw WalletError(code: "site", message: "That login isn't saved for this site.")
                }
                body = ["status": "approved", "username": record.username, "password": try vault.password(id: loginID)]
            case .save(let trust):
                trusting = trust
                guard case .save(let username, let password) = request.kind else { return }
                signing = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                let record = try vault.save(site: request.host, username: username, password: password)
                LoginIdentitySync.save(record)
                body = ["status": "saved"]
            case .sendCode(let loginID):
                signing = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                guard let record = vault.record(id: loginID), PasswordVault.matches(site: record.site, host: request.host) else {
                    throw WalletError(code: "site", message: "That login isn't saved for this site.")
                }
                body = ["status": "approved", "username": record.username, "code": try vault.code(id: loginID).code()]
            case .sendProfile(let profileID):
                signing = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                guard let item = filledProfiles.first(where: { $0.id == profileID }) else { return }
                body = DesktopReplies.profile(item)
            case .makeRelay:
                let fresh = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                signing = fresh
                let made = try await RelayClient(account: account, store: model.passkeyStore, context: fresh)
                    .create(site: request.host, label: nil)
                aliases.save([made] + aliases.load(account: account.identityId), account: account.identityId, label: account.label)
                body = ["status": "approved", "address": made.address]
            case .sendList(let trust):
                trusting = trust
                signing = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                body = DesktopReplies.list(logins: try vault.readableList(), aliases: aliases.load(account: account.identityId))
                body["at"] = Int(Date().timeIntervalSince1970 * 1000)
            case .alreadySaved:
                body = ["status": "saved"]
            case .noLogin:
                body = ["status": "none"]
            case .decline:
                body = ["status": "declined"]
            }
            guard let signing else { return }
            let client = DesktopClient(account: account, store: model.passkeyStore, context: signing)
            let delivered = try await client.reply(id: request.id, sealedReply: try request.sealReply(body))
            let status = body["status"] as? String ?? ""
            answered[request.id] = delivered
                ? (status == "approved" ? "Sent to \(request.computer)." : status == "saved" ? "Saved." : "Answered.")
                : request.kind == .relay && status == "approved"
                    ? "The address was made, but the computer stopped waiting. It's on the Logins tab, under Emails."
                    : "That request expired. Try again on the computer."
            if trusting {
                do {
                    try await DesktopTrust(pairings: pairings).turnOn(request.pairing, signed: client)
                    answered[request.id, default: ""] += " This computer is now trusted."
                    await DesktopTrust.sync(model.last1Accounts)
                } catch {
                    answered[request.id, default: ""] += " It couldn't be trusted yet. Try again under Me > Computers."
                }
            }
            message = nil
        } catch {
            message = passkeyFlowMessage(error, fallback: "The answer could not be sent.")
        }
    }
}

/// What the person chose for one request.
enum DesktopAnswer: Sendable {
    /// Fill: send this saved login (after Face ID).
    case approve(loginID: String)
    /// Save the login the computer sent (after Face ID).
    /// `trust` also trusts the computer from now on.
    case save(trust: Bool)
    /// Send the current two-factor code of this login (after Face ID).
    case sendCode(loginID: String)
    /// Send the details in this AutoFill profile (after Face ID).
    case sendProfile(id: String)
    /// Make a relay address for the site and send it (after Face ID).
    case makeRelay
    /// Send sites, usernames and relay addresses (after Face ID).
    /// `trust` also trusts the computer from now on.
    case sendList(trust: Bool)
    case alreadySaved
    case noLogin
    case decline
}

private struct DesktopRequestRow: View {
    let request: DesktopRequest
    let logins: [LoginRecord]
    let profiles: [NamedAutofillProfile]
    let state: String
    let outcome: String?
    let answer: (DesktopAnswer) -> Void

    var body: some View {
        Section {
            if let outcome {
                Text(outcome)
                    .font(BrandFont.subheadline)
                    .foregroundStyle(BrandColor.success)
            } else {
                switch request.kind {
                case .fill:
                    if logins.isEmpty {
                        Text("No login is saved for \(request.host).")
                            .font(BrandFont.body)
                        Button("Tell the computer") { answer(.noLogin) }
                    } else {
                        ForEach(logins) { login in
                            Button {
                                answer(.approve(loginID: login.id))
                            } label: {
                                Label(login.username.isEmpty ? login.site : login.username, systemImage: "faceid")
                            }
                            .accessibilityIdentifier("desktop.request.fill")
                        }
                    }
                    Button("Decline", role: .destructive) { answer(.decline) }
                case .save(let username, _):
                    Text(state == "same"
                         ? "This login is already saved."
                         : state == "changed"
                            ? "Update the password saved for \(username.isEmpty ? request.host : username)?"
                            : "Save the login for \(username.isEmpty ? request.host : username)?")
                        .font(BrandFont.body)
                    if state == "same" {
                        Button("OK") { answer(.alreadySaved) }
                    } else {
                        Button {
                            answer(.save(trust: false))
                        } label: {
                            Label(state == "changed" ? "Update with Face ID" : "Save with Face ID", systemImage: "faceid")
                        }
                        .accessibilityIdentifier("desktop.request.save")
                        if state == "new", request.pairing.trustToken == nil {
                            faceIDButton("Save, and trust this computer", id: "desktop.request.save.trust") { answer(.save(trust: true)) }
                        }
                    }
                    Button("Don't save", role: .destructive) { answer(.decline) }
                case .code:
                    if logins.isEmpty {
                        Text("No two-factor code is saved for \(request.host).")
                            .font(BrandFont.body)
                        Button("Tell the computer") { answer(.noLogin) }
                    }
                    ForEach(logins) { login in
                        faceIDButton("Send the code for \(login.username.isEmpty ? login.site : login.username)", id: "desktop.request.code") {
                            answer(.sendCode(loginID: login.id))
                        }
                    }
                    Button("Decline", role: .destructive) { answer(.decline) }
                case .profile:
                    if profiles.isEmpty {
                        Text("Your AutoFill profile is empty. Add your details on the Me tab.")
                            .font(BrandFont.body)
                        Button("Tell the computer") { answer(.noLogin) }
                    }
                    ForEach(profiles) { item in
                        faceIDButton("Send \(item.title)", id: "desktop.request.profile") { answer(.sendProfile(id: item.id)) }
                    }
                    Button("Decline", role: .destructive) { answer(.decline) }
                case .relay:
                    faceIDButton("Make a relay address", id: "desktop.request.relay") { answer(.makeRelay) }
                    Button("Decline", role: .destructive) { answer(.decline) }
                case .list:
                    faceIDButton("Send the list", id: "desktop.request.list") { answer(.sendList(trust: false)) }
                    if request.pairing.trustToken == nil {
                        faceIDButton("Send, and trust this computer", id: "desktop.request.list.trust") { answer(.sendList(trust: true)) }
                    }
                    Button("Decline", role: .destructive) { answer(.decline) }
                }
            }
        } header: {
            Text(heading)
        } footer: {
            if outcome == nil, let explanation {
                Text(explanation)
            }
        }
        .listRowBackground(BrandColor.card)
    }

    private func faceIDButton(_ title: String, id: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Label(title, systemImage: "faceid") }
            .accessibilityIdentifier(id)
    }

    private var heading: String {
        switch request.kind {
        case .fill: return "\(request.computer) wants to sign in to \(request.host)"
        case .save: return "\(request.computer) signed in to \(request.host)"
        case .code: return "\(request.computer) wants the two-factor code for \(request.host)"
        case .profile: return "\(request.computer) wants to fill your details on \(request.host)"
        case .relay: return "\(request.computer) wants a relay address for \(request.host)"
        case .list: return "\(request.computer) wants to show your accounts"
        }
    }

    private var explanation: String? {
        switch request.kind {
        case .fill, .code: return "Approve only if you're signing in on that computer right now."
        case .save: return state == "new" && request.pairing.trustToken == nil ? DesktopComputersView.trustExplanation : nil
        case .profile: return "Sends the name, contact details, address and birthday saved in the profile you pick. Approve only if you're filling in a form on that computer right now."
        case .relay: return "Mail to the new address is forwarded to your Last1 ID email."
        case .list: return "Sends your saved sites, usernames and relay addresses. No passwords. The list stays in that browser until you remove it or unpair."
            + (request.pairing.trustToken == nil ? " " + DesktopComputersView.trustExplanation : "")
        }
    }
}

// MARK: - Computers screen (Me tab)

struct DesktopComputersView: View {
    static let trustExplanation = "A trusted computer saves new logins and keeps its list of accounts up to date without asking. Filling a login and changing a saved password still need Face ID. Trust only a computer that is yours."

    @ObservedObject var model: WalletModel
    var pairings = DesktopPairingStore.live

    @State private var local: [DesktopPairing] = []
    @State private var removing: DesktopPairing?
    @State private var message: String?
    @State private var working = false

    var body: some View {
        List {
            Section {
                Text("Install the free Last1 extension from the Chrome Web Store in Chrome on your computer, click its icon and choose Pair with my iPhone. Scan the code with the iPhone Camera. Chrome then asks this iPhone for each login, code or form, and fills it after Face ID here.")
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .fixedSize(horizontal: false, vertical: true)
                    .listRowBackground(Color.clear)
            }
            Section {
                ShareLink(item: WalletLinks.chromeExtension) {
                    Label("Send the Chrome extension link to your computer", systemImage: "square.and.arrow.up")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("computers.chromeStoreLink")
            } footer: {
                Text("Or search for Last1 in the Chrome Web Store: chromewebstore.google.com")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                if local.isEmpty {
                    Text("No computer is paired.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                }
                ForEach(local) { pairing in
                    VStack(alignment: .leading, spacing: BrandSpace.xs) {
                        Text(pairing.label).font(BrandFont.body)
                        Text("Paired \(pairing.pairedAt.formatted(date: .abbreviated, time: .omitted))")
                            .font(BrandFont.caption)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                    .swipeActions {
                        Button("Unpair", role: .destructive) { removing = pairing }
                    }
                    .accessibilityIdentifier("desktop.computer")
                    Toggle("Trust this computer", isOn: Binding(
                        get: { pairing.trustToken != nil },
                        set: { on in Task { await setTrust(pairing, on) } }
                    ))
                    .font(BrandFont.body)
                    .accessibilityHint(pairing.label)
                    .accessibilityIdentifier("desktop.computer.trust")
                }
            } header: {
                Text("Paired computers")
            } footer: {
                if !local.isEmpty {
                    Text(Self.trustExplanation + " New logins arrive when you open the wallet.")
                }
            }
            .listRowBackground(BrandColor.card)
            if !local.isEmpty {
                Section {
                    Button {
                        DesktopCenter.shared.showRequests = true
                    } label: {
                        Label("Check login requests", systemImage: "laptopcomputer.and.iphone")
                    }
                    .accessibilityIdentifier("desktop.requests.open")
                }
                .listRowBackground(BrandColor.card)
            }
            if let message {
                Section {
                    Text(message).font(BrandFont.subheadline).foregroundStyle(BrandColor.danger)
                }
                .listRowBackground(BrandColor.card)
            }
        }
        .brandList()
        .navigationTitle("Computers")
        .onAppear { local = pairings.all() }
        .confirmationDialog(
            "Unpair \(removing?.label ?? "this computer")?",
            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
            titleVisibility: .visible
        ) {
            Button("Unpair", role: .destructive) {
                if let pairing = removing { Task { await unpair(pairing) } }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("That computer can no longer ask this iPhone for logins. Pair it again to use it.")
        }
        .disabled(working)
    }

    private func setTrust(_ pairing: DesktopPairing, _ on: Bool) async {
        working = true
        defer {
            working = false
            local = pairings.all()
        }
        do {
            if on {
                guard let account = model.last1Accounts.first(where: { $0.identityId == pairing.identityId }) else {
                    throw WalletError(code: "not_linked", message: "Sign in to Last1 ID on the Me tab first.")
                }
                let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                try await DesktopTrust(pairings: pairings).turnOn(
                    pairing, signed: DesktopClient(account: account, store: model.passkeyStore, context: context)
                )
                await DesktopTrust.sync(model.last1Accounts)
            } else {
                // Logins still waiting are added first.
                await DesktopTrust.sync(model.last1Accounts)
                try await DesktopTrust(pairings: pairings).turnOff(pairing.id)
            }
            message = nil
        } catch {
            message = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached. Try again.")
        }
    }

    private func unpair(_ pairing: DesktopPairing) async {
        working = true
        defer { working = false }
        // Adds logins still waiting before the key that opens them goes.
        await DesktopTrust.sync(model.last1Accounts)
        if let account = model.last1Accounts.first(where: { $0.identityId == pairing.identityId }) {
            do {
                let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
                try await DesktopClient(account: account, store: model.passkeyStore, context: context).revoke(id: pairing.id)
            } catch {
                message = passkeyFlowMessage(error, fallback: "Last1 ID could not be reached. The computer was unpaired on this iPhone only.")
            }
        }
        await DesktopTrust(pairings: pairings).endForUnpairing(pairing.id)
        // Without its key here, the computer's requests can't be read anyway.
        pairings.remove(id: pairing.id)
        local = pairings.all()
    }
}
