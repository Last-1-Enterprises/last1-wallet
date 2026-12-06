import Last1WalletCore
import SwiftUI
import UniformTypeIdentifiers

struct CredentialListView: View {
    private enum Route: Hashable {
        case security
        case verify
    }

    @ObservedObject var model: WalletModel
    @State private var exporting = false
    @State private var document = BackupFileDocument()
    @State private var backupError: String?
    /// Session-only. The banner returns on the next launch until a backup is saved.
    @State private var dismissedNudge: String?
    @State private var route: Route?

    var body: some View {
        NavigationStack {
            List {
                if let nudge = bannerNudge {
                    Section {
                        backupBanner(nudge)
                            .listRowInsets(EdgeInsets(top: BrandSpace.sm, leading: BrandSpace.md, bottom: BrandSpace.sm, trailing: BrandSpace.md))
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)
                    }
                }
                // Debug only, and above the Last1 ID card so UI tests find it without scrolling.
                #if DEBUG
                if !ProcessInfo.processInfo.arguments.contains("-ui-screenshots") {
                    Section {
                        Button("Add test credential") {
                            model.addTestCredential()
                        }
                        .frame(minHeight: BrandSpace.tap)
                        .accessibilityIdentifier("credentials.addTest")
                    }
                }
                #endif
                if model.credentials.isEmpty && model.activeIdentityBatch == nil {
                    Section {
                        emptyState
                            .listRowInsets(EdgeInsets(top: BrandSpace.lg, leading: BrandSpace.md, bottom: BrandSpace.lg, trailing: BrandSpace.md))
                            .listRowBackground(BrandColor.card)
                    }
                } else if !model.credentials.isEmpty {
                    Section {
                        ForEach(model.credentials) { credential in
                            NavigationLink {
                                CredentialDetailView(model: model, credential: credential)
                            } label: {
                                VStack(alignment: .leading, spacing: BrandSpace.xs) {
                                    Text(credential.vct)
                                        .font(BrandFont.headline)
                                        .foregroundStyle(BrandColor.foreground)
                                    Text(visibleHolderBinding(credential))
                                        .font(BrandFont.caption)
                                        .foregroundStyle(BrandColor.mutedForeground)
                                }
                                .padding(.vertical, BrandSpace.xs)
                            }
                            .accessibilityIdentifier("credential.row")
                        }
                    }
                }
                Section {
                    if model.activeIdentityBatch != nil {
                        NavigationLink {
                            IdentityCredentialView(model: model)
                        } label: {
                            VStack(alignment: .leading, spacing: BrandSpace.xs) {
                                Text("Last1 ID")
                                    .font(BrandFont.headline)
                                    .foregroundStyle(BrandColor.foreground)
                                Text(identitySummary)
                                    .font(BrandFont.caption)
                                    .foregroundStyle(BrandColor.mutedForeground)
                            }
                            .padding(.vertical, BrandSpace.xs)
                        }
                        .accessibilityIdentifier("identity.row")
                    } else {
                        identityGetCard
                            .listRowInsets(EdgeInsets(top: BrandSpace.lg, leading: BrandSpace.md, bottom: BrandSpace.lg, trailing: BrandSpace.md))
                            .listRowBackground(BrandColor.card)
                    }
                }
                if let notice = model.notice {
                    Section {
                        Text(notice)
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.foreground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("credential.notice")
                    }
                }
            }
            .listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(BrandColor.background)
            .accessibilityIdentifier("credentials.list")
            .navigationTitle("Credentials")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        route = .security
                    } label: {
                        Image(systemName: "gearshape")
                            .frame(minWidth: BrandSpace.tap, minHeight: BrandSpace.tap)
                    }
                    .accessibilityLabel("Security settings")
                    .accessibilityIdentifier("settings.open")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        route = .verify
                    } label: {
                        Image(systemName: "qrcode.viewfinder")
                            .frame(minWidth: BrandSpace.tap, minHeight: BrandSpace.tap)
                    }
                    .accessibilityLabel("Verify a presentation")
                    .accessibilityIdentifier("verifier.open")
                }
            }
            .navigationDestination(item: $route) { route in
                switch route {
                case .security:
                    SecuritySettingsView(model: model)
                case .verify:
                    VerifyView(model: model)
                }
            }
            .fileExporter(
                isPresented: $exporting,
                document: document,
                contentType: .json,
                defaultFilename: "last1-wallet-backup.json"
            ) { result in
                if case .success = result {
                    model.notePortableBackupSaved()
                    backupError = nil
                }
            }
        }
    }

    private var identitySummary: String {
        let claims = model.identityClaims.count
        let unused = model.identityCopiesUnused
        return "\(claims) \(claims == 1 ? "proof" : "proofs") · \(unused) unused \(unused == 1 ? "copy" : "copies")"
    }

    private var identityGetCard: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            Image(systemName: "person.badge.shield.checkmark")
                .font(.title2)
                .foregroundStyle(BrandColor.primaryText)
                .accessibilityHidden(true)
            Text("Add your Last1 ID")
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
                .accessibilityAddTraits(.isHeader)
            Text("Sign in once to bring your last1.id checks, such as a verified email, to this phone. Then share only what you choose, even offline.")
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
            IdentityGetButton(model: model, title: "Get my Last1 ID credential")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var bannerNudge: String? {
        guard let nudge = model.backupNudge, dismissedNudge != nudge else { return nil }
        return nudge
    }

    private var emptyState: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            Image(systemName: "person.text.rectangle")
                .font(.title2)
                .foregroundStyle(BrandColor.primaryText)
                .accessibilityHidden(true)
            Text("No credentials yet")
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
                .accessibilityIdentifier("credentials.empty")
                .accessibilityAddTraits(.isHeader)
            Text("A credential is a proof you can show, such as a verification from an organization. It stays on this device, and you can use it offline. Start with your Last1 ID below.")
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func backupBanner(_ nudge: String) -> some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            HStack(alignment: .center, spacing: BrandSpace.sm) {
                Text("Back up your wallet")
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.foreground)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityAddTraits(.isHeader)
                Button {
                    dismissedNudge = nudge
                } label: {
                    Image(systemName: "xmark")
                        .frame(minWidth: BrandSpace.tap, minHeight: BrandSpace.tap)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Dismiss backup reminder")
                .accessibilityHint("Hides this reminder until you open the app again. It stays until a backup is saved.")
            }
            Text(nudge)
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("backup.nudge")
            Button("Save backup to Files") {
                beginBackupExport(model, document: $document, exporting: $exporting, errorText: $backupError)
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .accessibilityIdentifier("backup.banner.save")
            if let backupError {
                Text(backupError)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("backup.error")
            }
        }
        .padding(BrandSpace.md)
        .background(BrandColor.warning.opacity(0.14))
        .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                .stroke(BrandColor.warning, lineWidth: 1)
        )
    }
}

struct SecuritySettingsView: View {
    @ObservedObject var model: WalletModel
    @State private var exporting = false
    @State private var document = BackupFileDocument()
    @State private var backupError: String?

    var body: some View {
        List {
            Section {
                Button {
                    beginBackupExport(model, document: $document, exporting: $exporting, errorText: $backupError)
                } label: {
                    Label("Save backup to Files", systemImage: "square.and.arrow.down")
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("backup.save")
                if let backupError {
                    Text(backupError)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .accessibilityIdentifier("backup.error")
                }
            } header: {
                Text("Backup")
                    .accessibilityIdentifier("settings.security")
            } footer: {
                Text("Keep the file and the 24-word phrase. The phrase opens the file. Last1 does not keep a copy.")
                    .font(BrandFont.footnote)
            }
            Section {
                Button {
                    Task { await model.addPasskeyBackupRecovery() }
                } label: {
                    Label("Add passkey recovery", systemImage: "person.badge.key")
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                }
                .disabled(model.passkeyInFlight)
                .accessibilityIdentifier("backup.passkey")
            } footer: {
                Text("A passkey plus the backup file can open this wallet. It does not replace the 24-word phrase. A restored credential needs a new signing key on the device.")
                    .font(BrandFont.footnote)
            }
            Section {
                Button(model.passkeyUnlockEnabled ? "Check passkey quick unlock" : "Add passkey quick unlock") {
                    Task { await model.usePasskeyUnlock() }
                }
                .disabled(model.passkeyInFlight)
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("passkey.unlock")
                if model.passkeyUnlockEnabled {
                    Button("Remove passkey quick unlock") {
                        model.removePasskeyUnlock()
                    }
                    .disabled(model.passkeyInFlight)
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("passkey.remove")
                    Text("Remove does not delete the passkey from the password manager.")
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .accessibilityIdentifier("passkey.remove.note")
                }
                if let passkeyMessage = model.passkeyMessage {
                    Text(passkeyMessage)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("passkey.message")
                }
            } header: {
                Text("Quick unlock")
            } footer: {
                Text("Quick unlock opens this wallet on this device. It does not replace the 24-word phrase, and it does not move to a new phone.")
                    .font(BrandFont.footnote)
            }
            Section {
                LabeledContent("Signing key") {
                    Text(model.keyBackendLabel)
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                }
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("credential.keyBackend")
            } header: {
                Text("This device")
            } footer: {
                Text("This key signs what you share from this device. It is not in the backup.")
                    .font(BrandFont.footnote)
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(BrandColor.background)
        .navigationTitle("Security")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("settings.security")
        .fileExporter(
            isPresented: $exporting,
            document: document,
            contentType: .json,
            defaultFilename: "last1-wallet-backup.json"
        ) { result in
            if case .success = result {
                model.notePortableBackupSaved()
                backupError = nil
            }
        }
    }
}

struct CredentialDetailView: View {
    @ObservedObject var model: WalletModel
    let credential: StoredCredential

    var body: some View {
        let claims = visibleClaims(credential)
        List {
            Section {
                NavigationLink {
                    PresentView(model: model, credential: credential)
                } label: {
                    Text("Present")
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("present.open")
            }
            Section("Signing") {
                Text(visibleHolderBinding(credential))
                    .font(BrandFont.body)
                    .accessibilityIdentifier("credential.holderBinding")
            }
            Section("Status") {
                Text(displayStatus(credential.status))
                    .font(BrandFont.body)
                    .accessibilityIdentifier("credential.status")
                Text("Index \(visibleStatusIndex(credential))")
                    .font(BrandFont.body)
                Text(visibleStatusURI(credential))
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.mutedForeground)
                if let age = model.statusCacheAge(uri: visibleStatusURI(credential)) {
                    Text("Cached status list, \(readableCacheAge(age)) old.")
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .accessibilityIdentifier("credential.statusAge")
                }
                if let statusMessage = model.statusMessage {
                    Text(statusMessage)
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .accessibilityIdentifier("credential.statusMessage")
                }
            }
            Section("Claims") {
                if claims.isEmpty {
                    Text("No disclosed claims.")
                        .font(BrandFont.body)
                } else {
                    ForEach(claims) { claim in
                        Text("\(claim.name): \(claim.value)")
                            .font(BrandFont.body)
                            .accessibilityIdentifier("credential.claim.\(claim.name)")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(BrandColor.background)
        .navigationTitle("Credential")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("credential.detail")
    }
}

struct BackupFileDocument: FileDocument, Sendable {
    static var readableContentTypes: [UTType] { [.json] }
    var data: Data

    init(data: Data = Data()) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

@MainActor
func beginBackupExport(
    _ model: WalletModel,
    document: Binding<BackupFileDocument>,
    exporting: Binding<Bool>,
    errorText: Binding<String?>
) {
    do {
        document.wrappedValue = BackupFileDocument(data: try model.portableBackupData())
        exporting.wrappedValue = true
        errorText.wrappedValue = nil
    } catch {
        errorText.wrappedValue = walletScreenMessage(error, fallback: "The backup could not be prepared.")
    }
}

struct BackupActions: View {
    @ObservedObject var model: WalletModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var importing = false
    @State private var restoreData: Data?
    @State private var phrase = ""
    @State private var backupError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            if model.stage == .onboarding {
                Button("Restore a backup") {
                    importing = true
                }
                .buttonStyle(BrandSecondaryButtonStyle())
                .accessibilityIdentifier("backup.restore")
            }
            if let backupError {
                Text(backupError)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("backup.error")
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
            switch result {
            case .success(let url):
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                restoreData = try? Data(contentsOf: url)
                phrase = ""
                backupError = restoreData == nil ? "The backup file could not be read." : nil
            case .failure:
                backupError = "The backup file could not be read."
            }
        }
        .sheet(isPresented: Binding(get: { restoreData != nil }, set: { if !$0 { restoreData = nil; phrase = "" } })) {
            restoreSheet
        }
    }

    private var restoreSheet: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                Text("Restore backup")
                    .font(BrandFont.title)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityAddTraits(.isHeader)
                Text("The 24-word phrase opens this file. A synced passkey plus this file opens it when the file was saved with a passkey. Restored credentials need a new signing key. This replaces nothing if a wallet is already on the device.")
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .fixedSize(horizontal: false, vertical: true)
                SecureField("24-word recovery phrase", text: $phrase)
                    .textFieldStyle(.roundedBorder)
                    .font(BrandFont.body)
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("backup.phrase")
                Button("Restore with phrase") {
                    guard let restoreData else { return }
                    do {
                        try model.restorePortableBackup(data: restoreData, phrase: phrase)
                        self.restoreData = nil
                        phrase = ""
                        backupError = nil
                    } catch {
                        backupError = walletScreenMessage(error, fallback: "The backup could not be opened.")
                    }
                }
                .buttonStyle(BrandPrimaryButtonStyle())
                .accessibilityIdentifier("backup.restore.phrase")
                Button("Restore with passkey") {
                    Task { await restoreWithPasskey() }
                }
                .buttonStyle(BrandSecondaryButtonStyle())
                .disabled(model.passkeyInFlight)
                .accessibilityIdentifier("backup.restore.passkey")
                if let backupError {
                    Text(backupError)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("backup.error")
                }
            }
            .padding(BrandSpace.lg)
        }
        .brandScreen()
        .overlay {
            if coversSensitiveScreen(sceneIsActive: scenePhase == .active) {
                BrandColor.background.ignoresSafeArea()
            }
        }
    }

    private func restoreWithPasskey() async {
        guard model.beginPasskey() else { return }
        defer { model.endPasskey() }
        guard let restoreData else { return }
        guard let object = try? JSONSerialization.jsonObject(with: restoreData) as? [String: Any],
              let bundle = try? parsePortableBackup(object),
              let wrap = bundle.passkeyWrap else {
            backupError = "This backup has no passkey recovery. Use the 24-word phrase."
            return
        }
        let authorizer = PlatformPasskeyAuthorizer()
        do {
            let ceremony = try await authorizer.assert(challenge: passkeyChallenge(), credentialID: wrap.credentialID, prfSalt: wrap.salt)
            guard ceremony.credentialID == wrap.credentialID else {
                backupError = "This passkey does not match the one in this backup. Use the 24-word phrase."
                return
            }
            guard ceremony.prfSupported, let prf = ceremony.prfOutput else {
                backupError = "This passkey did not return a PRF output. Use the 24-word phrase."
                return
            }
            try model.restorePortableBackup(data: restoreData, prf: prf)
            self.restoreData = nil
            backupError = nil
        } catch {
            backupError = walletScreenMessage(error, fallback: "The backup could not be opened.")
        }
    }
}


/// Starts sign-in plus download, and shows progress and the last error.
struct IdentityGetButton: View {
    @ObservedObject var model: WalletModel
    let title: String

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            Button {
                model.getLast1IDCredential()
            } label: {
                HStack(spacing: BrandSpace.sm) {
                    if model.issuanceInFlight {
                        ProgressView()
                    }
                    Text(model.issuanceInFlight ? "Getting your credential…" : title)
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .disabled(model.issuanceInFlight)
            .accessibilityIdentifier("identity.get")
            if let message = model.authorizationMessage ?? model.issuanceMessage {
                Text(message)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("identity.message")
            }
        }
    }
}

/// Plain-language names for Last1 ID claims. Unknown names are shown as sent.
func identityClaimLabel(_ name: String) -> String {
    switch name {
    case "email_verified": return "Email verified"
    case "phone_verified": return "Phone verified"
    case "human_verified": return "Human verified"
    case "profile_completed": return "Profile completed"
    case "veteran_status": return "Veteran status"
    case "identity_proofed": return "Government ID checked"
    default: return name
    }
}

struct IdentityCredentialView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        List {
            Section {
                if model.identityClaims.isEmpty {
                    Text("This credential has no proofs to share.")
                } else {
                    ForEach(model.identityClaims) { claim in
                        HStack {
                            Text(identityClaimLabel(claim.name))
                            Spacer()
                            Text(claim.value)
                                .foregroundStyle(BrandColor.mutedForeground)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("identity.claim.\(claim.name)")
                    }
                }
            } header: {
                Text("What Last1 ID confirmed")
            } footer: {
                Text("You choose which of these to share each time. Nothing is shared until you show a QR code.")
            }
            Section {
                NavigationLink {
                    PresentView(model: model, source: .identity)
                } label: {
                    Text("Share with someone")
                }
                .accessibilityIdentifier("identity.present")
            } footer: {
                Text("Scan the request code on their screen, pick what to share, and show them the QR code your phone makes.")
            }
            Section {
                Text("\(model.identityCopiesUnused) unused copies on this phone")
                    .accessibilityIdentifier("identity.copies")
            } footer: {
                Text("Each person or app you share with gets a different copy, so two of them cannot match their records to find you. Get a fresh credential when you run low or after your Last1 ID changes.")
            }
            Section {
                IdentityGetButton(model: model, title: "Get a fresh credential")
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(BrandColor.background)
        .navigationTitle("Last1 ID")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("identity.detail")
    }
}
