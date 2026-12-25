import Last1WalletCore
import SwiftUI

/// Me > Recovery.
struct RecoveryView: View {
    @ObservedObject var model: WalletModel
    @State private var message: String?
    @State private var working = false
    @State private var confirmReplace = false
    @State private var keeping = false

    private var own: OwnRecovery? { model.recovery.own }
    private var count: Int { own?.piecesSetUp ?? 0 }

    var body: some View {
        List {
            Section {
                Label(statusText, systemImage: count >= 2 ? "checkmark.shield.fill" : "exclamationmark.shield")
                    .font(BrandFont.body)
                    .foregroundStyle(count >= 2 ? BrandColor.success : BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("recovery.status")
                if !model.automaticBackupEnabled {
                    Text("Automatic backup is off. Pieces open a backup, so turn it on or save one to Files.")
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } footer: {
                Text("Any two pieces open your backup on a new iPhone. One alone opens nothing, so no person or company can open it, including Last1 and Apple. Your 24 words keep working.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                last1Row
                NavigationLink {
                    TrustedPersonView(model: model)
                } label: {
                    row("A trusted person", value: own?.personName ?? "Not set up", icon: "person.2")
                }
                .accessibilityIdentifier("recovery.person")
                NavigationLink {
                    RecoveryCardView(model: model)
                } label: {
                    row("A printed card", value: own?.hasCard == true ? "Done" : "Not set up", icon: "printer")
                }
                .accessibilityIdentifier("recovery.card")
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("recovery.message")
                }
            } header: {
                Text("Your three pieces")
            }
            .listRowBackground(BrandColor.card)
            Section {
                NavigationLink {
                    MoveIPhoneView(model: model)
                } label: {
                    Label("Move to a new iPhone", systemImage: "iphone.gen3.radiowaves.left.and.right")
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("recovery.move")
            } footer: {
                Text("While you still have this iPhone, you need only Face ID here.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                ForEach(model.recovery.kept) { piece in
                    NavigationLink {
                        KeptPieceView(model: model, piece: piece)
                    } label: {
                        row(piece.owner, value: piece.savedAt.formatted(date: .abbreviated, time: .omitted), icon: "key")
                    }
                }
                Button {
                    keeping = true
                } label: {
                    Label("Keep a piece for someone", systemImage: "plus")
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                }
                .accessibilityIdentifier("recovery.keep")
            } header: {
                Text("Pieces you keep for others")
            } footer: {
                Text("A piece doesn't let you see anything of theirs.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            Section {
                Button(role: .destructive) {
                    confirmReplace = true
                } label: {
                    Text("Replace all pieces")
                        .font(BrandFont.body)
                        .frame(minHeight: BrandSpace.tap)
                }
                .disabled(working)
                .accessibilityIdentifier("recovery.replace")
            } footer: {
                Text("Use this if a piece is lost or you no longer trust who has it.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
        }
        .listStyle(.insetGrouped)
        .brandList()
        .navigationTitle("Recovery")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $keeping) {
            KeepPieceSheet(model: model, code: nil) { keeping = false }
        }
        .confirmationDialog("Replace all pieces?", isPresented: $confirmReplace, titleVisibility: .visible) {
            Button("Replace all pieces", role: .destructive) {
                run { message = try await model.replaceRecoveryPieces() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The pieces you gave out stop working for new backups, and older automatic backups are deleted once a new one has uploaded. Backups you saved to Files yourself still open with the old pieces. You then set up each piece again.")
        }
        .task {
            do {
                try model.ownRecovery()
            } catch {
                message = walletScreenMessage(error, fallback: "Recovery could not be set up.")
            }
        }
    }

    private var statusText: String {
        switch count {
        case 0: return "No pieces are set up. Without your 24 words, a lost iPhone means a lost wallet."
        case 1: return "One piece is set up. Add one more to be able to open a backup without your 24 words."
        default: return "\(count) pieces are set up. You can open a backup without your 24 words."
        }
    }

    @ViewBuilder private var last1Row: some View {
        if let label = own?.last1Label {
            Menu {
                Button("Remove from Last1 ID", role: .destructive) {
                    run { try await model.removeLast1IDPiece() }
                }
            } label: {
                row("Last1 ID", value: label, icon: "person.badge.shield.checkmark")
            }
            .disabled(working)
            .accessibilityIdentifier("recovery.last1")
        } else if model.last1Accounts.isEmpty {
            row("Last1 ID", value: "Sign in on the Me tab", icon: "person.badge.shield.checkmark")
                .accessibilityIdentifier("recovery.last1")
        } else {
            Menu {
                ForEach(model.last1Accounts) { account in
                    Button("Use \(account.label)") {
                        run { try await model.giveLast1IDPiece(account) }
                    }
                }
            } label: {
                row("Last1 ID", value: working ? "Working" : "Not set up", icon: "person.badge.shield.checkmark")
            }
            .disabled(working)
            .accessibilityIdentifier("recovery.last1")
        }
    }

    private func row(_ title: String, value: String, icon: String) -> some View {
        LabeledContent {
            Text(value)
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.mutedForeground)
        } label: {
            Label(title, systemImage: icon)
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
        }
        .frame(minHeight: BrandSpace.tap)
    }

    private func run(_ work: @escaping @MainActor () async throws -> Void) {
        working = true
        message = nil
        Task {
            do {
                try await work()
            } catch {
                message = passkeyFlowMessage(error, fallback: "That did not work. Try again.")
            }
            working = false
        }
    }
}

/// Shows a code after Face ID, and hides it when the app leaves the screen.
struct ProtectedCode: View {
    let reason: String
    let buttonTitle: String
    let makeCode: @MainActor () throws -> String
    /// Hidden again after this long, for codes that open everything.
    var hideAfter: Duration?
    var showsText = true
    @Environment(\.scenePhase) private var scenePhase
    @State private var code: String?
    @State private var message: String?
    @State private var checking = false

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.md) {
            if let code {
                VStack(alignment: .leading, spacing: BrandSpace.md) {
                    QRImage(text: code, identifier: "recovery.qr", label: "Recovery QR code", failureIdentifier: "recovery.qr.failed", side: 260)
                        .padding(BrandSpace.md)
                        .background(BrandColor.qrField)
                        .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
                        .frame(maxWidth: .infinity)
                    if showsText {
                        Text(code)
                            .font(BrandFont.mono)
                            .foregroundStyle(BrandColor.foreground)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("recovery.code")
                    }
                }
                .modifier(CaptureCover())
            } else {
                Button {
                    show()
                } label: {
                    Label(buttonTitle, systemImage: "faceid")
                }
                .buttonStyle(BrandPrimaryButtonStyle())
                .disabled(checking)
                .accessibilityIdentifier("recovery.show")
            }
            if let message {
                Text(message)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background || (phase == .inactive && !checking) { code = nil }
        }
        .task(id: code) {
            guard code != nil, let hideAfter else { return }
            try? await Task.sleep(for: hideAfter)
            if !Task.isCancelled { code = nil }
        }
    }

    private func show() {
        checking = true
        message = nil
        Task {
            do {
                try await RecoveryUserCheck.evaluate(reason: reason)
                code = try makeCode()
            } catch {
                message = walletScreenMessage(error, fallback: "The code could not be made.")
            }
            checking = false
        }
    }
}

private struct RecoveryPage<Content: View>: View {
    let title: String
    let explanation: String
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                Text(explanation)
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(BrandSpace.lg)
        }
        .brandScreen()
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct TrustedPersonView: View {
    @ObservedObject var model: WalletModel
    @State private var name = ""
    @State private var message: String?

    var body: some View {
        RecoveryPage(
            title: "A trusted person",
            explanation: "Pick someone you could call if you lost your iPhone. They need Last1 Wallet. Ask them to open Me, then Recovery, then Keep a piece for someone, and scan this code. They can't see anything of yours."
        ) {
            ProtectedCode(reason: "Show your trusted person's piece", buttonTitle: "Show the code") {
                try model.ownRecovery().code(for: .person)
            }
            if let saved = model.recovery.own?.personName {
                Text("\(saved) has this piece.")
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityIdentifier("recovery.person.saved")
                Button("They no longer have it") { save(nil) }
                    .font(BrandFont.body)
                    .frame(minHeight: BrandSpace.tap)
                Text("To stop a piece from working, use Replace all pieces.")
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.mutedForeground)
            } else {
                TextField("Their name", text: $name)
                    .textFieldStyle(.roundedBorder)
                    .textContentType(.name)
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("recovery.person.name")
                Button("They saved it") { save(name) }
                    .buttonStyle(BrandSecondaryButtonStyle())
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
                    .accessibilityIdentifier("recovery.person.done")
            }
            if let message {
                Text(message).font(BrandFont.footnote).foregroundStyle(BrandColor.danger)
            }
        }
    }

    private func save(_ value: String?) {
        do {
            try model.setTrustedPerson(value)
            message = nil
            Task { await model.backUpAutomatically() }
        } catch {
            message = walletScreenMessage(error, fallback: "That could not be saved.")
        }
    }
}

struct RecoveryCardView: View {
    @ObservedObject var model: WalletModel
    @State private var message: String?

    var body: some View {
        RecoveryPage(
            title: "A printed card",
            explanation: "Print the card, or copy the code onto paper by hand. Keep it somewhere safe, away from your iPhone. Don't take a photo of it."
        ) {
            Button {
                Task {
                    do {
                        try await RecoveryUserCheck.evaluate(reason: "Print your recovery card")
                        RecoveryCard.print(code: try model.ownRecovery().code(for: .card))
                        message = nil
                    } catch {
                        message = walletScreenMessage(error, fallback: "The card could not be printed.")
                    }
                }
            } label: {
                Label("Print the card", systemImage: "printer")
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .accessibilityIdentifier("recovery.card.print")
            ProtectedCode(reason: "Show your recovery card's code", buttonTitle: "Show the code to write down") {
                try model.ownRecovery().code(for: .card)
            }
            Toggle("I have my card", isOn: Binding(
                get: { model.recovery.own?.hasCard ?? false },
                set: { has in
                    do {
                        try model.setHasRecoveryCard(has)
                        message = nil
                        Task { await model.backUpAutomatically() }
                    } catch {
                        message = walletScreenMessage(error, fallback: "That could not be saved.")
                    }
                }
            ))
            .font(BrandFont.body)
            .frame(minHeight: BrandSpace.tap)
            .accessibilityIdentifier("recovery.card.done")
            if let message {
                Text(message).font(BrandFont.footnote).foregroundStyle(BrandColor.danger)
            }
        }
    }
}

struct MoveIPhoneView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        RecoveryPage(
            title: "Move to a new iPhone",
            explanation: "On the new iPhone, sign in to the same Apple Account, install Last1 Wallet and choose your iCloud backup. Tap \"I don't have my words\", then scan this code."
        ) {
            Text(automaticBackupStatusText(record: model.automaticBackup, problem: model.automaticBackupProblem))
                .font(BrandFont.footnote)
                .foregroundStyle(BrandColor.mutedForeground)
                .fixedSize(horizontal: false, vertical: true)
            Text("This code opens your backup by itself. Show it only to your own new iPhone, never on a call or to someone who asks for it.")
                .font(BrandFont.headline)
                .foregroundStyle(BrandColor.danger)
                .fixedSize(horizontal: false, vertical: true)
            ProtectedCode(
                reason: "Show the code that opens your backup",
                buttonTitle: "Show the code",
                makeCode: { try model.ownRecovery().moveCode() },
                hideAfter: .seconds(120),
                showsText: false
            )
        }
        .task { await model.backUpAutomatically() }
    }
}

struct KeptPieceView: View {
    @ObservedObject var model: WalletModel
    let piece: KeptRecoveryPiece
    @Environment(\.dismiss) private var dismiss
    @State private var confirmDelete = false
    @State private var message: String?

    var body: some View {
        RecoveryPage(
            title: piece.owner,
            explanation: "If \(piece.owner) loses their iPhone, show them this code. Make sure it is really them: meet in person, or call a number you already know. Don't trust a text or an email that asks for it."
        ) {
            ProtectedCode(reason: "Show the piece you keep for \(piece.owner)", buttonTitle: "Show the code") { piece.code }
            Button("Stop keeping this piece", role: .destructive) { confirmDelete = true }
                .font(BrandFont.body)
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("recovery.kept.delete")
            if let message {
                Text(message).font(BrandFont.footnote).foregroundStyle(BrandColor.danger)
            }
        }
        .confirmationDialog("Stop keeping this piece?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete the piece", role: .destructive) {
                do {
                    try model.deleteKeptPiece(piece)
                    dismiss()
                } catch {
                    message = walletScreenMessage(error, fallback: "The piece could not be deleted.")
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Tell \(piece.owner) first, so they can give a piece to someone else.")
        }
    }
}

/// The trusted person saves someone's piece. `code` is set when the main
/// scanner already read it.
struct KeepPieceSheet: View {
    @ObservedObject var model: WalletModel
    let code: String?
    let close: () -> Void
    @State private var scanned: String?
    @State private var owner = ""
    @State private var message: String?

    var body: some View {
        NavigationStack {
            RecoveryPage(
                title: "Keep a piece",
                explanation: "Someone who trusts you can ask you to keep one piece of their wallet recovery. It doesn't let you see anything of theirs. If they lose their iPhone, you show it back to them."
            ) {
                if scanned == nil {
                    RecoveryCodeEntry(identifier: "recovery.keep", accept: accept)
                } else {
                    TextField("Whose piece is this?", text: $owner)
                        .textFieldStyle(.roundedBorder)
                        .frame(minHeight: BrandSpace.tap)
                        .accessibilityIdentifier("recovery.keep.owner")
                    Button("Keep this piece") { save() }
                        .buttonStyle(BrandPrimaryButtonStyle())
                        .accessibilityIdentifier("recovery.keep.save")
                }
                if let message {
                    Text(message)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("recovery.keep.message")
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel", action: close) }
            }
        }
        .onAppear { if let code { accept(code) } }
    }

    private func accept(_ text: String) {
        do {
            _ = try KeptRecoveryPiece(owner: "", scanned: text)
            scanned = text
            message = nil
        } catch {
            message = walletScreenMessage(error, fallback: "That code could not be read.")
        }
    }

    private func save() {
        guard let scanned else { return }
        do {
            try model.keepPiece(scanned, owner: owner)
            Task { await model.backUpAutomatically() }
            close()
        } catch {
            message = walletScreenMessage(error, fallback: "The piece could not be saved.")
        }
    }
}

/// Camera, paste or typing.
struct RecoveryCodeEntry: View {
    let identifier: String
    let accept: (String) -> Void
    @State private var scanning = false
    @State private var typed = ""
    @State private var cameraMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.md) {
            if scanning {
                QRScanner(onFrame: { text in
                    // Frames already queued keep arriving after the first one.
                    guard scanning else { return }
                    scanning = false
                    accept(text)
                }, onUnavailable: {
                    scanning = false
                    cameraMessage = "The camera is not available."
                })
                .frame(height: 280)
                .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
            }
            Button(scanning ? "Stop scanning" : "Scan a code") {
                cameraMessage = nil
                scanning.toggle()
            }
            .buttonStyle(BrandSecondaryButtonStyle())
            .accessibilityIdentifier("\(identifier).scan")
            HStack(spacing: BrandSpace.sm) {
                TextField("Or type the code", text: $typed)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .font(BrandFont.mono)
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("\(identifier).typed")
                Button("Add") {
                    let text = typed
                    typed = ""
                    accept(text)
                }
                .disabled(typed.isEmpty)
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("\(identifier).add")
            }
            if let cameraMessage {
                Text(cameraMessage)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
            }
        }
    }
}

/// Opens a backup with two pieces, or with a code from the old iPhone.
struct RestoreWithPiecesView: View {
    @ObservedObject var model: WalletModel
    let data: Data
    @State var attempt: RecoveryAttempt
    let onDone: () -> Void
    @State private var message: String?
    @State private var signingIn = false

    private var hasLast1Piece: Bool { attempt.pieces.contains { $0.holder == .last1ID } }

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.md) {
            Text("Add any two of your pieces: Last1 ID, your trusted person's, or your printed card. If you still have your old iPhone, open Me, then Recovery, then Move to a new iPhone there, and scan its code instead.")
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
                .fixedSize(horizontal: false, vertical: true)
            if let first = attempt.pieces.first {
                Label("\(Self.name(first.holder)) added. One more to go.", systemImage: "checkmark.circle.fill")
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.success)
                    .accessibilityIdentifier("recovery.restore.progress")
            }
            if !hasLast1Piece {
                Button(signingIn ? "Waiting for Last1 ID" : "Get the piece from Last1 ID") {
                    signIn()
                }
                .buttonStyle(BrandPrimaryButtonStyle())
                .accessibilityIdentifier("recovery.restore.last1")
            }
            RecoveryCodeEntry(identifier: "recovery.restore", accept: add)
            if let text = message ?? (signingIn ? model.authorizationMessage : nil) {
                Text(text)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("recovery.restore.message")
            }
        }
        .onDisappear { model.cancelRecoverySignIn() }
    }

    private static func name(_ holder: RecoveryHolder) -> String {
        switch holder {
        case .last1ID: return "Last1 ID's piece"
        case .person: return "Your trusted person's piece"
        case .card: return "Your printed card"
        }
    }

    private func signIn() {
        message = nil
        signingIn = true
        model.signInForRecoveryPiece(setName: attempt.setName) { result in
            signingIn = false
            switch result {
            case .success(let code): add(code)
            case .failure(let error): message = walletScreenMessage(error, fallback: "Last1 ID could not be reached.")
            }
        }
    }

    private func add(_ text: String) {
        do {
            if let seed = try attempt.add(text) {
                try model.restorePortableBackup(data: data, seed: seed)
                onDone()
            }
            message = nil
        } catch {
            message = walletScreenMessage(error, fallback: "The backup could not be opened.")
        }
    }
}
