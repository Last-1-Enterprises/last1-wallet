import Last1WalletCore
import SwiftUI
import UniformTypeIdentifiers

struct CredentialListView: View {
    private enum ToolbarRoute: Hashable {
        case identity
        case scan
        case verify
        case present(String)
        case prove
        case received
        case automaticBackup
    }

    @ObservedObject var model: WalletModel
    @State private var exporting = false
    @State private var document = BackupFileDocument()
    @State private var backupError: String?
    /// Session-only. The banner returns on the next launch until a backup is saved.
    @State private var dismissedNudge: String?
    @State private var path = NavigationPath()

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if let nudge = bannerNudge {
                    Section {
                        backupBanner(nudge)
                            .listRowInsets(EdgeInsets(top: BrandSpace.sm, leading: BrandSpace.md, bottom: BrandSpace.sm, trailing: BrandSpace.md))
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)
                    }
                }
                if model.showsAutomaticBackupNotice {
                    Section {
                        automaticBackupNotice
                            .listRowBackground(BrandColor.card)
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
                    .listRowBackground(BrandColor.card)
                }
                #endif
                if model.credentials.isEmpty && !hasIdentityCredential {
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
                    .listRowBackground(BrandColor.card)
                }
                Section {
                    if hasIdentityCredential {
                        ForEach(identityCards) { card in
                            if let batch = card.batch {
                                identityRow(card, batch: batch)
                                    .listRowInsets(EdgeInsets(top: BrandSpace.sm, leading: BrandSpace.md, bottom: BrandSpace.sm, trailing: BrandSpace.md))
                                    .listRowBackground(Color.clear)
                                    .listRowSeparator(.hidden)
                            } else {
                                identityMissingRow(card)
                                    .listRowBackground(BrandColor.card)
                            }
                        }
                    } else {
                        identityGetCard
                            .listRowInsets(EdgeInsets(top: BrandSpace.lg, leading: BrandSpace.md, bottom: BrandSpace.lg, trailing: BrandSpace.md))
                            .listRowBackground(BrandColor.card)
                    }
                } header: {
                    if identityCards.count > 1 {
                        Text("Your Last1 IDs")
                    }
                }
                Section {
                    actionTiles
                        .listRowInsets(EdgeInsets(top: BrandSpace.xs, leading: BrandSpace.md, bottom: BrandSpace.xs, trailing: BrandSpace.md))
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                } footer: {
                    Text("Sign in on a computer, or prove something to someone.")
                        .font(BrandFont.footnote)
                }
                if let only = singleIdentityBatch {
                    let claims = model.identityClaims(in: only)
                    if !claims.isEmpty {
                        Section {
                            ForEach(claims) { claim in
                                IdentityClaimRow(claim: claim)
                                    .accessibilityIdentifier("home.claim.\(claim.name)")
                            }
                            .listRowBackground(BrandColor.card)
                        } header: {
                            Text("What Last1 ID confirmed")
                        } footer: {
                            Text("You choose which of these to share each time. Nothing is shared until you show a QR code.")
                                .font(BrandFont.footnote)
                        }
                    }
                }
                if !model.last1Accounts.isEmpty {
                    Section {
                        NavigationLink(value: ToolbarRoute.received) {
                            HStack(spacing: BrandSpace.sm + 4) {
                                BrandIconChip(systemName: "tray.and.arrow.down")
                                VStack(alignment: .leading, spacing: BrandSpace.xs) {
                                    Text("Received")
                                        .font(BrandFont.body)
                                        .foregroundStyle(BrandColor.foreground)
                                    Text("What apps confirmed about you")
                                        .font(BrandFont.caption)
                                        .foregroundStyle(BrandColor.mutedForeground)
                                }
                            }
                            .frame(minHeight: BrandSpace.tap)
                        }
                        .accessibilityIdentifier("home.received")
                    }
                    .listRowBackground(BrandColor.card)
                }
                if let notice = model.notice {
                    Section {
                        Text(notice)
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.foreground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("credential.notice")
                    }
                    .listRowBackground(BrandColor.card)
                }
            }
            .listStyle(.insetGrouped)
            .listSectionSpacing(BrandSpace.md)
            .brandList()
            .accessibilityIdentifier("credentials.list")
            .navigationTitle("ID")
            .navigationBarTitleDisplayMode(.large)
            // NavigationLink in the toolbar does not push on the CI Mac (iOS 26).
            // A Button that appends to the stack path does.
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        path.append(ToolbarRoute.scan)
                    } label: {
                        Label("Scan", systemImage: "qrcode.viewfinder")
                            .labelStyle(.titleAndIcon)
                            .frame(minHeight: BrandSpace.tap)
                    }
                    .accessibilityLabel("Scan a code")
                    .accessibilityIdentifier("scan.open")
                }
            }
            .navigationDestination(for: ToolbarRoute.self) { route in
                switch route {
                case .identity:
                    IdentityCredentialView(model: model)
                case .scan:
                    ScanView(model: model) { destination in
                        switch destination {
                        case .verify:
                            path.append(ToolbarRoute.verify)
                        case .present(let raw):
                            path.append(ToolbarRoute.present(raw))
                        }
                    }
                case .verify:
                    VerifyView(model: model)
                case .present(let raw):
                    PresentView(model: model, source: .identity, initialRequest: raw)
                case .prove:
                    PresentView(model: model, source: .identity)
                case .received:
                    ReceivedEventsView(model: model)
                case .automaticBackup:
                    AutomaticBackupView(model: model)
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

    private var identityCards: [IdentityCard] { model.identityCards }

    private var hasIdentityCredential: Bool {
        identityCards.contains { $0.batch != nil }
    }

    /// A Last1 ID with a credential on this iPhone. One account reads
    /// "Last1 ID" as before; more than one shows whose each is.
    private func identityRow(_ card: IdentityCard, batch: CredentialBatch) -> some View {
        let claims = model.identityClaims(in: batch).count
        let unused = model.identityCopiesUnused(in: batch)
        let status: (String, Bool) = !card.signedIn ? ("Signed out", false) : unused == 0 ? ("No copies left", false) : ("Active", true)
        let several = identityCards.count > 1
        return Button {
            model.selectIdentity(card)
            path.append(ToolbarRoute.identity)
        } label: {
            BrandIdentityCard(
                title: several ? card.label : "Last1 ID",
                account: several || card.label == "Last1 ID" ? nil : card.label,
                status: status.0,
                statusIsGood: status.1,
                proofs: "\(claims) \(claims == 1 ? "proof" : "proofs")",
                copies: "\(unused) unused \(unused == 1 ? "copy" : "copies")"
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens what this Last1 ID confirmed")
        .accessibilityIdentifier("identity.row")
    }

    /// The one Last1 ID credential on this iPhone, when there is exactly one.
    private var singleIdentityBatch: CredentialBatch? {
        let withBatch = identityCards.compactMap(\.batch)
        return identityCards.count == 1 && withBatch.count == 1 ? withBatch[0] : nil
    }

    /// Scan, and prove (with a Last1 ID) or check someone (without one).
    private var actionTiles: some View {
        GlassEffectContainer(spacing: BrandSpace.md) {
            HStack(spacing: BrandSpace.sm + 4) {
                Button {
                    path.append(ToolbarRoute.scan)
                } label: {
                    BrandTileLabel(title: "Scan a code", systemImage: "qrcode.viewfinder", iconTint: BrandColor.onPrimary)
                }
                .buttonStyle(BrandTileButtonStyle(prominent: true))
                .accessibilityIdentifier("home.scan")
                if let card = identityCards.first(where: { $0.batch != nil }) {
                    Button {
                        model.selectIdentity(card)
                        path.append(ToolbarRoute.prove)
                    } label: {
                        BrandTileLabel(title: "Prove something", systemImage: "qrcode", iconTint: BrandColor.primaryText)
                    }
                    .buttonStyle(BrandTileButtonStyle())
                    .accessibilityIdentifier("home.prove")
                } else {
                    Button {
                        path.append(ToolbarRoute.verify)
                    } label: {
                        BrandTileLabel(title: "Check someone", systemImage: "person.crop.circle.badge.checkmark", iconTint: BrandColor.primaryText)
                    }
                    .buttonStyle(BrandTileButtonStyle())
                    .accessibilityIdentifier("home.verify")
                }
            }
        }
    }

    /// A signed-in account whose credential is not on this iPhone yet.
    private func identityMissingRow(_ card: IdentityCard) -> some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            HStack(spacing: BrandSpace.md) {
                BrandMark(side: 44, decorative: true)
                    .opacity(0.5)
                VStack(alignment: .leading, spacing: BrandSpace.xs) {
                    Text(card.label)
                        .font(BrandFont.headline)
                        .foregroundStyle(BrandColor.foreground)
                    Text("No credential on this iPhone yet. Sign in as \(card.label) to get it.")
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            IdentityGetButton(model: model, title: "Get credential", secondary: true)
        }
        .padding(.vertical, BrandSpace.xs)
        .accessibilityIdentifier("identity.missing")
    }

    private var identityGetCard: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            BrandMark(side: 56, decorative: true)
                .padding(.bottom, BrandSpace.xs)
            Text("Add your Last1 ID")
                .font(BrandFont.title)
                .foregroundStyle(BrandColor.foreground)
                .accessibilityAddTraits(.isHeader)
            Text("Sign in once to bring your Last1 ID proofs, such as a confirmed email, to this device. Then share only what you choose, even offline.")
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
            BrandIconChip(systemName: "person.text.rectangle", fill: BrandColor.secondary)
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

    private var automaticBackupNotice: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            BrandTip(
                systemImage: "icloud",
                text: "Your wallet, passwords included, now backs up to your own iCloud Drive every day. It is encrypted on this iPhone, so Apple and Last1 can't read it."
            )
            .accessibilityIdentifier("backup.auto.notice")
            HStack(spacing: BrandSpace.md) {
                Button("OK") { model.dismissAutomaticBackupNotice() }
                    .accessibilityIdentifier("backup.auto.notice.ok")
                Button("Change or turn off") {
                    model.dismissAutomaticBackupNotice()
                    path.append(ToolbarRoute.automaticBackup)
                }
                .accessibilityIdentifier("backup.auto.notice.change")
            }
            .buttonStyle(.borderless)
            .font(BrandFont.body)
            .frame(minHeight: BrandSpace.tap)
        }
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
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system
    @State private var exporting = false
    @State private var document = BackupFileDocument()
    @State private var backupError: String?

    var body: some View {
        List {
            Section {
                NavigationLink {
                    AutofillProfilesView(model: model)
                } label: {
                    Label("AutoFill profiles", systemImage: "person.text.rectangle.fill")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("autofill.open")
            } header: {
                Text("Fill signups anywhere")
            } footer: {
                Text("Keep your name, username, email, phone and address here once, then fill them into any signup form with AutoFill. Add a second profile, such as Work, if you need one.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                NavigationLink {
                    AutomaticBackupView(model: model)
                } label: {
                    LabeledContent {
                        Text(model.automaticBackupEnabled ? "On" : "Off")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                    } label: {
                        Label("Automatic backup", systemImage: "icloud")
                            .font(BrandFont.body)
                    }
                    .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("backup.auto.open")
                NavigationLink {
                    RecoveryView(model: model)
                } label: {
                    LabeledContent {
                        Text("\(model.recovery.own?.piecesSetUp ?? 0) of 3")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                    } label: {
                        Label("Recovery", systemImage: "lifepreserver")
                            .font(BrandFont.body)
                    }
                    .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("recovery.open")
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
            } footer: {
                Text("Backups hold your credentials and the passwords you saved, encrypted. Your 24-word phrase opens them, or any two recovery pieces. Last1 does not keep a copy.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                Button {
                    Task { await model.useFaceIDUnlock() }
                } label: {
                    Label(model.faceIDUnlockEnabled ? "Check Face ID unlock" : "Unlock with Face ID on this iPhone", systemImage: "faceid")
                }
                .disabled(model.unlockInFlight)
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("unlock.faceid")
                if model.faceIDUnlockEnabled {
                    Button {
                        model.removeFaceIDUnlock()
                    } label: {
                        Label("Remove Face ID unlock", systemImage: "minus.circle")
                    }
                    .disabled(model.unlockInFlight)
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("unlock.faceid.remove")
                    Text("Remove does not delete credentials or the backup file.")
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .accessibilityIdentifier("unlock.faceid.remove.note")
                }
                if let unlockMessage = model.unlockMessage {
                    Text(unlockMessage)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("unlock.message")
                }
            } header: {
                Text("Quick unlock")
            } footer: {
                Text("Face ID opens this wallet on this iPhone. The key never leaves this phone. It does not replace the 24-word phrase, and it does not move to a new phone.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                Picker(selection: $appearance) {
                    ForEach(AppAppearance.allCases) { option in
                        Label(option.title, systemImage: option.symbol).tag(option)
                    }
                } label: {
                    Label("Appearance", systemImage: "circle.lefthalf.filled")
                        .font(BrandFont.body)
                }
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("settings.appearance")
            } header: {
                Text("Display")
            } footer: {
                Text("System follows this device's Light or Dark setting.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                LabeledContent {
                    Text(model.keyBackendLabel)
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                } label: {
                    Label("Signing key", systemImage: "cpu")
                }
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("credential.keyBackend")
            } header: {
                Text("This device")
            } footer: {
                Text("This key signs what you share from this device. It is not in the backup.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            AccountSections(model: model)
        }
        .listStyle(.insetGrouped)
        .labelStyle(BrandChipLabelStyle())
        .brandList()
        .navigationTitle("Me")
        .navigationBarTitleDisplayMode(.large)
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
            .listRowBackground(BrandColor.card)
            Section("Signing") {
                Text(visibleHolderBinding(credential))
                    .font(BrandFont.body)
                    .accessibilityIdentifier("credential.holderBinding")
            }
            .listRowBackground(BrandColor.card)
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
            .listRowBackground(BrandColor.card)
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
            .listRowBackground(BrandColor.card)
        }
        .listStyle(.insetGrouped)
        .brandList()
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
        let backup = try model.portableBackup()
        document.wrappedValue = BackupFileDocument(data: backup.data)
        exporting.wrappedValue = true
        errorText.wrappedValue = backup.contents.missingPasswordsText
    } catch {
        errorText.wrappedValue = walletScreenMessage(error, fallback: "The backup could not be prepared.")
    }
}

struct BackupActions: View {
    @ObservedObject var model: WalletModel
    @State private var importing = false
    @State private var restoreData: Data?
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
                backupError = restoreData == nil ? "The backup file could not be read." : nil
            case .failure:
                backupError = "The backup file could not be read."
            }
        }
        .sheet(isPresented: Binding(get: { restoreData != nil }, set: { if !$0 { restoreData = nil } })) {
            if let restoreData {
                RestoreBackupSheet(model: model, data: restoreData) { self.restoreData = nil }
            }
        }
    }
}

/// Asks for the 24 words that open a backup file, then restores it.
struct RestoreBackupSheet: View {
    @ObservedObject var model: WalletModel
    let data: Data
    let onDone: () -> Void
    @Environment(\.scenePhase) private var scenePhase
    @State private var phrase = ""
    @State private var backupError: String?
    @State private var usingPieces = false

    /// Nil when the file was saved before recovery pieces existed.
    private var attempt: RecoveryAttempt? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let backup = try? parsePortableBackup(object) else { return nil }
        return RecoveryAttempt(backup: backup)
    }

    private var phraseWordCount: Int {
        plainRecoveryPhrase(phrase).split(separator: " ").count
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                Text("Restore backup")
                    .font(BrandFont.title)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityAddTraits(.isHeader)
                if usingPieces, let attempt {
                    RestoreWithPiecesView(model: model, data: data, attempt: attempt, onDone: onDone)
                    Button("Use my 24 words") { usingPieces = false }
                        .frame(minHeight: BrandSpace.tap)
                } else {
                    phraseEntry
                    if attempt != nil {
                        Button("I don't have my words") { usingPieces = true }
                            .frame(minHeight: BrandSpace.tap)
                            .accessibilityIdentifier("backup.restore.pieces")
                    }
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

    @ViewBuilder private var phraseEntry: some View {
        Text("The 24-word phrase opens this file. Restored credentials need a new signing key. This replaces nothing if a wallet is already on the device.")
            .font(BrandFont.footnote)
            .foregroundStyle(BrandColor.mutedForeground)
            .fixedSize(horizontal: false, vertical: true)
        SecureField("24-word recovery phrase", text: $phrase)
            .textFieldStyle(.roundedBorder)
            .font(BrandFont.body)
            .frame(minHeight: BrandSpace.tap)
            .accessibilityIdentifier("backup.phrase")
        HStack(spacing: BrandSpace.md) {
            PasteButton(payloadType: String.self) { strings in
                phrase = plainRecoveryPhrase(strings.first ?? "")
                backupError = nil
            }
            .accessibilityIdentifier("backup.phrase.paste")
            Text("\(phraseWordCount) of 24 words")
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .accessibilityIdentifier("backup.phrase.count")
        }
        Button("Restore with phrase") {
            do {
                try model.restorePortableBackup(data: data, phrase: plainRecoveryPhrase(phrase))
                phrase = ""
                onDone()
            } catch {
                backupError = walletScreenMessage(error, fallback: "The backup could not be opened.")
            }
        }
        .buttonStyle(BrandPrimaryButtonStyle())
        .accessibilityIdentifier("backup.restore.phrase")
        if let backupError {
            Text(backupError)
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.danger)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("backup.error")
        }
    }
}

/// Starts sign-in plus download, and shows progress and the last error.
struct IdentityGetButton: View {
    @ObservedObject var model: WalletModel
    let title: String
    var secondary: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            Button {
                model.getLast1IDCredential()
            } label: {
                HStack(spacing: BrandSpace.sm) {
                    if model.issuanceInFlight {
                        ProgressView()
                    } else {
                        Image(systemName: "arrow.down.circle.fill")
                            .accessibilityHidden(true)
                    }
                    Text(model.issuanceInFlight ? "Getting your credential…" : title)
                }
                .frame(maxWidth: .infinity)
            }
            .modifier(IdentityButtonStyle(secondary: secondary))
            .disabled(model.issuanceInFlight)
            .accessibilityIdentifier("identity.get")
            if let message = model.authorizationMessage ?? model.issuanceMessage {
                let isNote = message == WalletModel.sheetClosedMessage
                Label {
                    Text(message)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: isNote ? "info.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(isNote ? BrandColor.primaryText : BrandColor.danger)
                }
                .font(BrandFont.footnote)
                .foregroundStyle(isNote ? BrandColor.mutedForeground : BrandColor.danger)
                .accessibilityIdentifier("identity.message")
            } else if let success = model.issuanceSuccessMessage, !model.issuanceInFlight {
                Label {
                    Text(success)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                }
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .accessibilityIdentifier("identity.success")
            }
        }
    }
}

private struct IdentityButtonStyle: ViewModifier {
    let secondary: Bool

    func body(content: Content) -> some View {
        if secondary {
            content.buttonStyle(BrandSecondaryButtonStyle())
        } else {
            content.buttonStyle(BrandPrimaryButtonStyle())
        }
    }
}

/// Plain-language names for Last1 ID claims. Unknown names are shown as sent.
func identityClaimLabel(_ name: String) -> String {
    switch name {
    case "email_verified": return "Email verified"
    case "phone_verified": return "Phone verified"
    case "profile_completed": return "Profile completed"
    case "veteran_status": return "Veteran status"
    case "self_reported_name": return "Name (self-reported)"
    case "veteran_verified_by": return "Veteran status checked by"
    case "veteran_verified_on": return "Veteran status checked on"
    default: return name
    }
}

/// Plain-language value for a Last1 ID claim. Codes become words; other values are shown as sent.
func identityClaimValueLabel(name: String, value: String) -> String {
    guard name == "veteran_verified_by" else { return value }
    switch value {
    case "va_confirmation": return "VA Veteran Confirmation"
    case "dd214_reviewed": return "DD-214 reviewed by a person"
    case "dd214_auto": return "DD-214 read automatically"
    default: return value
    }
}

/// SF Symbol for each Last1 ID claim.
func identityClaimSymbol(_ name: String) -> String {
    switch name {
    case "email_verified": return "envelope.fill"
    case "phone_verified": return "phone.fill"
    case "profile_completed": return "list.bullet.clipboard.fill"
    case "veteran_status": return "medal.fill"
    case "self_reported_name": return "person.text.rectangle"
    case "veteran_verified_by": return "doc.text.magnifyingglass"
    case "veteran_verified_on": return "calendar"
    default: return "checkmark.seal.fill"
    }
}

/// True and false claims show a mark instead of the words "true" and "false".
enum IdentityClaimState: Equatable {
    case confirmed
    case notConfirmed
    case value(String)

    init(_ raw: String) {
        switch raw.lowercased() {
        case "true": self = .confirmed
        case "false": self = .notConfirmed
        default: self = .value(raw)
        }
    }
}

struct IdentityClaimRow: View {
    let claim: StoredClaim

    var body: some View {
        let state = IdentityClaimState(claim.value)
        HStack(spacing: BrandSpace.md) {
            Image(systemName: identityClaimSymbol(claim.name))
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(state == .notConfirmed ? BrandColor.mutedForeground : BrandColor.primaryText)
                .frame(width: 36, height: 36)
                .background(
                    Circle().fill(state == .notConfirmed ? BrandColor.muted : BrandColor.primary.opacity(0.16))
                )
                .accessibilityHidden(true)
            Text(identityClaimLabel(claim.name))
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
            Spacer(minLength: BrandSpace.sm)
            switch state {
            case .confirmed:
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 22))
                    .foregroundStyle(BrandColor.success)
                    .accessibilityLabel("Confirmed")
            case .notConfirmed:
                Text("Not confirmed")
                    .font(BrandFont.subheadline)
                    .foregroundStyle(BrandColor.mutedForeground)
            case .value(let text):
                Text(identityClaimValueLabel(name: claim.name, value: text))
                    .font(BrandFont.subheadline)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .multilineTextAlignment(.trailing)
            }
        }
        .frame(minHeight: BrandSpace.tap)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("identity.claim.\(claim.name)")
    }
}

struct IdentityCredentialView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.lg) {
                header
                claimsCard
                shareCard
                copiesCard
                IdentityGetButton(model: model, title: "Get a fresh credential", secondary: true)
            }
            .padding(.horizontal, BrandSpace.md)
            .padding(.vertical, BrandSpace.lg)
        }
        .brandScreen()
        .navigationTitle("Last1 ID")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("identity.detail")
    }

    /// Whose Last1 ID this is, when the wallet holds more than one.
    private var accountLabel: String? {
        let cards = model.identityCards
        guard cards.count > 1 else { return nil }
        return cards.first { $0.id == (model.selectedIdentityAccount ?? "") }?.label
    }

    private var confirmedCount: Int {
        model.identityClaims.filter { IdentityClaimState($0.value) == .confirmed }.count
    }

    private var header: some View {
        HStack(spacing: BrandSpace.md) {
            BrandMark(side: 52, decorative: true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Last1 ID")
                    .font(BrandFont.title)
                    .foregroundStyle(BrandColor.foreground)
                if let accountLabel {
                    Text(accountLabel)
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("identity.account")
                }
                Label("Issued by auth.last1.id", systemImage: "checkmark.seal.fill")
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.mutedForeground)
            }
            Spacer(minLength: 0)
        }
        .padding(BrandSpace.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            LinearGradient(
                colors: [BrandColor.primary.opacity(0.22), BrandColor.accent.opacity(0.14)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .background(BrandColor.card)
        .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                .stroke(BrandColor.border, lineWidth: 1)
        )
        .accessibilityElement(children: .combine)
    }

    private var claimsCard: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            HStack {
                Text("What Last1 ID confirmed")
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                if !model.identityClaims.isEmpty {
                    Text("\(confirmedCount) of \(model.identityClaims.count)")
                        .font(BrandFont.caption.weight(.semibold))
                        .foregroundStyle(BrandColor.success)
                        .padding(.horizontal, BrandSpace.sm)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(BrandColor.success.opacity(0.14)))
                }
            }
            VStack(spacing: 0) {
                if model.identityClaims.isEmpty {
                    Text("This credential has no proofs to share.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, BrandSpace.sm)
                } else {
                    ForEach(Array(model.identityClaims.enumerated()), id: \.element.id) { index, claim in
                        if index > 0 {
                            Divider().overlay(BrandColor.border).padding(.leading, 52)
                        }
                        IdentityClaimRow(claim: claim)
                            .padding(.vertical, BrandSpace.xs)
                    }
                }
            }
            .brandCard()
            Text("You choose which of these to share each time. Nothing is shared until you show a QR code.")
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var shareCard: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            NavigationLink {
                PresentView(model: model, source: .identity)
            } label: {
                HStack(spacing: BrandSpace.sm) {
                    Image(systemName: "qrcode")
                        .accessibilityHidden(true)
                    Text("Prove something to someone")
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .accessibilityIdentifier("identity.present")
            Text("Scan the request code on their screen, pick what to share, and show them the QR code your phone makes.")
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var copiesCard: some View {
        let unused = model.identityCopiesUnused
        let total = max(model.activeIdentityBatch?.copies.count ?? 0, unused)
        let low = unused <= 2
        return VStack(alignment: .leading, spacing: BrandSpace.sm) {
            VStack(alignment: .leading, spacing: BrandSpace.sm) {
                HStack(spacing: BrandSpace.sm) {
                    Image(systemName: "square.stack.3d.up.fill")
                        .foregroundStyle(low ? BrandColor.warning : BrandColor.primaryText)
                        .accessibilityHidden(true)
                    Text("\(unused) unused \(unused == 1 ? "copy" : "copies") on this device")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityIdentifier("identity.copies")
                }
                if total > 0 {
                    ProgressView(value: Double(unused), total: Double(total))
                        .tint(low ? BrandColor.warning : BrandColor.primary)
                        .accessibilityHidden(true)
                }
            }
            .brandCard()
            Text("Each person or app you share with gets a different copy, so two of them cannot match their records to find you. Get a fresh credential when you run low or after your Last1 ID changes.")
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
