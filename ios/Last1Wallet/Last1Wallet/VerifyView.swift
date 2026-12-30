import Last1WalletCore
import SwiftUI

struct VerifyView: View {
    @ObservedObject var model: WalletModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var vct = ""
    @State private var scanning = false
    @State private var assembler = PresentationQRAssembler()
    @State private var result: VerifiedScan?
    @State private var message: String?
    @State private var showCode = false
    @State private var showAdvanced = false

    var body: some View {
        List {
            if let result {
                Section("Status") {
                    Text(scanStatusLabel(result))
                        .font(BrandFont.body)
                        .accessibilityIdentifier("verifier.status")
                    if result.status != "revoked", let binding = result.holderBinding {
                        Text("Signed with: \(binding)")
                            .font(BrandFont.body)
                            .accessibilityIdentifier("verifier.holderBinding")
                    }
                }
                .listRowBackground(BrandColor.card)
                if result.status != "revoked" {
                    Section("Disclosed claims") {
                        if result.disclosed.isEmpty {
                            Text("No optional claims were disclosed.")
                                .font(BrandFont.body)
                                .accessibilityIdentifier("verifier.claims.empty")
                        } else {
                            ForEach(result.disclosed, id: \.name) { claim in
                                Text("\(identityClaimLabel(claim.name)): \(identityClaimValueLabel(name: claim.name, value: claim.value))")
                                    .font(BrandFont.body)
                                    .accessibilityIdentifier("verifier.claim.\(claim.name)")
                            }
                        }
                    }
                    .listRowBackground(BrandColor.card)
                }
            } else {
                Section {
                    requestBody
                        .listRowInsets(EdgeInsets(top: BrandSpace.md, leading: BrandSpace.md, bottom: BrandSpace.md, trailing: BrandSpace.md))
                        .listRowBackground(BrandColor.background)
                        .listRowSeparator(.hidden)
                } header: {
                    Text("Check someone's Last1 proof")
                }
                Section {
                    Button(scanning ? "Stop scanning" : "Scan their proof") {
                        scanning.toggle()
                        if scanning { message = nil }
                    }
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("verifier.scan")
                } footer: {
                    Text("After they scan your code, their wallet shows a QR code. Scan that one.")
                        .font(BrandFont.footnote)
                }
                .listRowBackground(BrandColor.card)
                if scanning {
                    Section {
                        QRScanner(onFrame: accept, onUnavailable: cameraUnavailable)
                            .frame(height: 240)
                            .accessibilityIdentifier("verifier.camera")
                    }
                    .listRowBackground(BrandColor.card)
                }
                if QRDebugFeed.showsPasteField {
                    Section {
                        QRDebugPasteField(identifier: "verifier.pasteQR", onSubmit: accept)
                    }
                    .listRowBackground(BrandColor.card)
                }
                Section {
                    Button(showAdvanced ? "Hide advanced" : "Advanced") { showAdvanced.toggle() }
                        .frame(minHeight: BrandSpace.tap)
                        .accessibilityIdentifier("verifier.advanced")
                    if showAdvanced {
                        TextField(identityVct, text: $vct)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(BrandFont.body)
                            .frame(minHeight: BrandSpace.tap)
                            .accessibilityIdentifier("verifier.vct")
                        Text("Credential type. Leave it empty to check a Last1 ID credential.")
                            .font(BrandFont.footnote)
                            .accessibilityIdentifier("verifier.vct.help")
                        Button("Refresh status lists") { Task { await refresh() } }
                            .frame(minHeight: BrandSpace.tap)
                            .accessibilityIdentifier("verifier.refresh")
                    }
                    #if DEBUG
                    if ProcessInfo.processInfo.arguments.contains("-ui-test-scan") {
                        Button("Inject test presentation") { inject() }
                            .frame(minHeight: BrandSpace.tap)
                            .accessibilityIdentifier("verifier.inject")
                    }
                    #endif
                }
                .listRowBackground(BrandColor.card)
            }
            if let message {
                Section {
                    Text(message)
                        .accessibilityIdentifier("verifier.message")
                }
                .listRowBackground(BrandColor.card)
            }
        }
        .listStyle(.insetGrouped)
        .brandList()
        .navigationTitle("Verify")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("verifier.root")
        .onAppear {
            issue()
            if let payload = QRDebugFeed.payloadFromProcess() {
                accept(payload)
            }
        }
        .task(id: model.verifierRequestExpiresAt) {
            await renewWhenExpired()
        }
        .overlay {
            if coversSensitiveScreen(sceneIsActive: scenePhase == .active) {
                ZStack {
                    BrandColor.background
                    Text("Hidden while Last1 Wallet is not on screen.")
                        .accessibilityIdentifier("verifier.inactive")
                }
            }
        }
    }

    private func issue() {
        do {
            try model.renewRequestIfNeeded()
        } catch {
            message = walletScreenMessage(error, fallback: "The request could not be created.")
        }
    }

    private func renew() {
        do {
            _ = try model.issueRequest()
            message = nil
        } catch {
            message = walletScreenMessage(error, fallback: "The request could not be created.")
        }
    }

    private func renewWhenExpired() async {
        if BrandAppearance.holdExpiredRequest { return }
        guard let expires = model.verifierRequestExpiresAt else { return }
        let delay = expires.timeIntervalSinceNow
        if delay > 0 {
            try? await Task.sleep(nanoseconds: UInt64((delay + 0.05) * 1_000_000_000))
        }
        guard !Task.isCancelled else { return }
        do {
            try model.renewRequestIfNeeded()
        } catch {
            message = walletScreenMessage(error, fallback: "The request could not be created.")
        }
    }

    private func refresh() async {
        message = await model.refreshStatusLists()
    }

    private func accept(_ frame: String) {
        switch WalletQR.verify(frame) {
        case .presentationFrame(let text):
            addPresentationFrame(text)
        case .approval(let scan):
            scanning = false
            message = nil
            model.openApproval(scan)
        case .message(let text):
            message = text
        }
    }

    private func addPresentationFrame(_ frame: String) {
        do {
            try assembler.add(frame)
            guard let presentation = try assembler.presentation() else { return }
            scanning = false
            assembler = PresentationQRAssembler()
            Task { await finish(presentation) }
        } catch let error as WalletError where error.code == "malformed" {
            message = "That QR code is not a Last1 proof. Scan the code the other person's Last1 Wallet shows."
        } catch let error as WalletError where error.code == "qr_conflict" {
            assembler = PresentationQRAssembler()
            message = walletScreenMessage(error, fallback: "That QR code is not a Last1 presentation.")
        } catch {
            message = walletScreenMessage(error, fallback: "That QR code is not a Last1 presentation.")
        }
    }

    #if DEBUG
    private func inject() {
        let expected = vct.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !expected.isEmpty else {
            message = "Enter the credential type."
            return
        }
        Task {
            do {
                let frames = try await model.debugScanFrames()
                var local = PresentationQRAssembler()
                for frame in frames {
                    try local.add(frame)
                }
                guard let presentation = try local.presentation() else {
                    message = "The test presentation was incomplete."
                    return
                }
                await finish(presentation)
            } catch {
                message = walletScreenMessage(error, fallback: "The test presentation was rejected.")
            }
        }
    }
    #endif

    private func finish(_ presentation: String) async {
        do {
            let expected = vct.trimmingCharacters(in: .whitespacesAndNewlines)
            result = try await model.verify(presentation: presentation, vct: expected.isEmpty ? identityVct : expected)
            message = nil
        } catch {
            result = nil
            message = walletScreenMessage(error, fallback: "The presentation was rejected.")
        }
    }

    private var identityVct: String { Last1OAuthClient.issuer + "/vct/identity" }

    private func cameraUnavailable() {
        scanning = false
        message = "The camera is not available."
    }

    @ViewBuilder
    private var requestBody: some View {
        VStack(alignment: .center, spacing: BrandSpace.md) {
            Text("Use this screen to check someone else. Ask them to scan this code with their Last1 Wallet. It expires in 2 minutes, and each code works once.")
                .font(BrandFont.body)
                .foregroundStyle(BrandColor.foreground)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity)
            if model.verifierRequestQR.isEmpty {
                Text("The request could not be created.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.danger)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
            } else {
                VStack(spacing: BrandSpace.xs) {
                    Text("Verifier ID")
                        .font(BrandFont.caption)
                        .foregroundStyle(BrandColor.mutedForeground)
                    Text(model.verifierID)
                        .font(BrandFont.mono)
                        .foregroundStyle(BrandColor.foreground)
                        .textSelection(.enabled)
                        .multilineTextAlignment(.center)
                        .accessibilityIdentifier("verifier.audience")
                }
                .frame(maxWidth: .infinity)
                VerifierRequestCard(text: model.verifierRequestQR, expiresAt: model.verifierRequestExpiresAt)
                Button(showCode ? "Hide code" : "Show code") {
                    showCode.toggle()
                }
                .buttonStyle(BrandTextButtonStyle())
                .accessibilityIdentifier("verifier.showCode")
                .accessibilityHint("Shows the code for typing it in, instead of scanning.")
                if showCode {
                    Text(model.verifierRequestCode)
                        .font(BrandFont.mono)
                        .foregroundStyle(BrandColor.foreground)
                        .textSelection(.enabled)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("verifier.requestCode")
                }
            }
            Button("New request") { renew() }
                .buttonStyle(BrandPrimaryButtonStyle())
                .accessibilityIdentifier("verifier.newRequest")
        }
        .frame(maxWidth: .infinity)
    }
}

private struct VerifierRequestCard: View {
    var text: String
    var expiresAt: Date?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = BrandAppearance.holdExpiredRequest ? 0 : remainingSeconds(until: expiresAt, now: context.date)
            VStack(spacing: BrandSpace.sm) {
                Text(countdownText(remaining))
                    .font(BrandFont.headline)
                    .monospacedDigit()
                    .foregroundStyle(remaining == 0 ? BrandColor.danger : BrandColor.foreground)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
                    .accessibilityIdentifier("verifier.countdown")
                    .accessibilityLabel(countdownSpoken(remaining))
                    .accessibilityAddTraits(.updatesFrequently)
                if remaining == 0 {
                    VStack(spacing: BrandSpace.sm) {
                        Text("This request has expired.")
                            .font(BrandFont.headline)
                            .foregroundStyle(BrandColor.danger)
                            .multilineTextAlignment(.center)
                        Text("Use New request to make another code.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.foreground)
                            .multilineTextAlignment(.center)
                    }
                    .padding(BrandSpace.lg)
                    .frame(maxWidth: .infinity, minHeight: 260)
                    .background(BrandColor.card)
                    .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                            .stroke(BrandColor.border, lineWidth: 1)
                    )
                    .accessibilityElement(children: .combine)
                    .accessibilityLabel("This request has expired. Use New request to make another code.")
                } else {
                    QRImage(
                        text: text,
                        identifier: "verifier.request",
                        label: "Verifier request QR code",
                        failureIdentifier: "verifier.message",
                        side: 260
                    )
                    .padding(BrandSpace.md)
                    .background(BrandColor.qrField)
                    .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                            .stroke(BrandColor.border, lineWidth: 1)
                    )
                }
            }
        }
    }
}

private func remainingSeconds(until expires: Date?, now: Date) -> Int {
    guard let expires else { return 0 }
    let seconds = expires.timeIntervalSince(now)
    if seconds <= 0 { return 0 }
    return Int(seconds.rounded(.up))
}

private func countdownText(_ remaining: Int) -> String {
    if remaining <= 0 { return "This request has expired." }
    let minutes = remaining / 60
    let seconds = remaining % 60
    return "Expires in \(minutes):\(String(format: "%02d", seconds))"
}

private func countdownSpoken(_ remaining: Int) -> String {
    if remaining <= 0 { return "This request has expired." }
    let minutes = remaining / 60
    let seconds = remaining % 60
    switch (minutes, seconds) {
    case (0, _):
        return seconds == 1 ? "Expires in 1 second" : "Expires in \(seconds) seconds"
    case (_, 0):
        return minutes == 1 ? "Expires in 1 minute" : "Expires in \(minutes) minutes"
    default:
        let minuteText = minutes == 1 ? "1 minute" : "\(minutes) minutes"
        let secondText = seconds == 1 ? "1 second" : "\(seconds) seconds"
        return "Expires in \(minuteText) \(secondText)"
    }
}

enum ScanDestination: Hashable {
    case present(String)
    case verify
}

/// The app's one scanner. It works out what a code is and opens the right
/// place: the sign-in approval sheet, Choose claims for a request, or a
/// pointer to Verify for someone else's proof.
struct ScanView: View {
    @ObservedObject var model: WalletModel
    var open: (ScanDestination) -> Void
    @State private var scanning = true
    @State private var recoveryPiece: String?
    @State private var message: String?

    var body: some View {
        List {
            Section {
                if scanning {
                    QRScanner(onFrame: accept, onUnavailable: cameraUnavailable)
                        .frame(height: 320)
                        .accessibilityIdentifier("scan.camera")
                } else {
                    Button("Scan again") {
                        message = nil
                        scanning = true
                    }
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("scan.again")
                }
                if QRDebugFeed.showsPasteField {
                    QRDebugPasteField(identifier: "scan.pasteQR", onSubmit: accept)
                }
            } footer: {
                Text("Point the camera at a Sign in with Last1 Wallet code on a computer, or at a request to prove something.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
            if let message {
                Section {
                    Text(message)
                        .font(BrandFont.body)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("scan.message")
                }
                .listRowBackground(BrandColor.card)
            }
            Section {
                Button {
                    open(.verify)
                } label: {
                    Label("Check someone else's proof", systemImage: "checkmark.shield")
                }
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("scan.verify")
            } footer: {
                Text("To check someone's Last1 ID, show them your request code first, then scan the code their wallet makes.")
                    .font(BrandFont.footnote)
            }
            .listRowBackground(BrandColor.card)
        }
        .listStyle(.insetGrouped)
        .brandList()
        .navigationTitle("Scan")
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("scan.root")
        .sheet(isPresented: Binding(get: { recoveryPiece != nil }, set: { if !$0 { recoveryPiece = nil } })) {
            KeepPieceSheet(model: model, code: recoveryPiece) { recoveryPiece = nil }
        }
    }

    private func accept(_ text: String) {
        switch WalletQR.scan(text) {
        case .approval(let scan):
            scanning = false
            message = nil
            model.openApproval(scan)
        case .request(let raw):
            guard model.activeIdentityBatch != nil else {
                message = "Add your Last1 ID first, then scan this request again."
                return
            }
            scanning = false
            message = nil
            open(.present(raw))
        case .proof:
            message = "That is someone's proof. To check it, tap Check someone else's proof and show them your request code first."
        case .pairComputer(let link):
            guard DesktopPairingFeature.isAvailable else {
                message = "This isn't a Last1 code."
                return
            }
            scanning = false
            message = nil
            DesktopCenter.shared.pairLink = link
        case .passkey(let url):
            scanning = false
            message = nil
            Task {
                if await UIApplication.shared.open(url) == false {
                    message = "That is a site's passkey code. Scan it with your iPhone's Camera app, then choose Last1 Wallet."
                }
            }
        case .recoveryPiece(let text):
            scanning = false
            message = nil
            recoveryPiece = text
        case .message(let text):
            message = text
        }
    }

    private func cameraUnavailable() {
        scanning = false
        message = "The camera is not available."
    }
}
