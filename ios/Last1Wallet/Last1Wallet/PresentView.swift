import Last1WalletCore
import SwiftUI
import UIKit

/// What the Present screen signs: a stored credential, or one copy of the Last1 ID batch.
enum PresentSource {
    case stored(StoredCredential)
    case identity
}

struct PresentView: View {
    @ObservedObject var model: WalletModel
    let source: PresentSource
    /// A request already scanned on the Scan screen.
    var initialRequest: String?
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var requestModel = DisclosureRequest()
    @State private var selected: Set<String> = []
    @State private var scanningRequest = false
    @State private var session: HeldPresentation?
    @State private var shownAt = Date()
    @State private var frameClock = Date()

    init(model: WalletModel, source: PresentSource, initialRequest: String? = nil) {
        self._model = ObservedObject(wrappedValue: model)
        self.source = source
        self.initialRequest = initialRequest
    }

    init(model: WalletModel, credential: StoredCredential) {
        self.init(model: model, source: .stored(credential))
    }

    private var claims: [StoredClaim] {
        switch source {
        case .stored(let credential):
            return visibleClaims(credential)
        case .identity:
            return model.identityClaims
        }
    }

    /// Last1 IDs with a credential on this iPhone.
    private var identityChoices: [IdentityCard] {
        model.identityCards.filter { $0.batch != nil }
    }

    /// Start on a Last1 ID that has a credential on this iPhone.
    private func chooseIdentityIfNeeded() {
        guard case .identity = source else { return }
        let choices = identityChoices
        let current = model.selectedIdentityAccount ?? ""
        if !choices.contains(where: { $0.id == current }), let first = choices.first {
            model.selectIdentity(first)
        }
    }

    private func claimLabel(_ name: String) -> String {
        if case .identity = source { return identityClaimLabel(name) }
        return name
    }

    var body: some View {
        Group {
            if let session {
                code(session)
            } else {
                picker
            }
        }
        .padding()
        .navigationTitle(session == nil ? "Choose claims" : "Presentation")
        .toolbar {
            if session == nil {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Show QR") { Task { await show() } }
                        .accessibilityIdentifier("present.show")
                }
            }
        }
        .overlay {
            if coversSensitiveScreen(sceneIsActive: scenePhase == .active) {
                ZStack {
                    BrandColor.background
                    Text("Hidden while Last1 Wallet is not on screen.")
                        .accessibilityIdentifier("present.inactive")
                }
            }
        }
        .onAppear {
            chooseIdentityIfNeeded()
            if let initialRequest, requestModel.text.isEmpty {
                acceptRequest(initialRequest)
            }
            if let payload = QRDebugFeed.payloadFromProcess() {
                acceptRequest(payload)
            }
        }
    }

    private var picker: some View {
        List {
            Section {
                Text("The credential type, issuer, holder binding, and status stay in the presentation. Other claims stay hidden until you turn them on.")
            }
            if case .identity = source, identityChoices.count > 1 {
                Section {
                    Picker("Last1 ID", selection: Binding(
                        get: { model.selectedIdentityAccount ?? "" },
                        set: { chosen in
                            model.selectedIdentityAccount = chosen.isEmpty ? nil : chosen
                            selected = []
                        }
                    )) {
                        ForEach(identityChoices) { card in
                            Text(card.label).tag(card.id)
                        }
                    }
                    .accessibilityIdentifier("present.account")
                } header: {
                    Text("Share from")
                } footer: {
                    Text("Each Last1 ID shares only its own proofs.")
                }
            }
            Section("Claims") {
                if claims.isEmpty {
                    Text("This credential has no optional claims.")
                } else {
                    ForEach(claims) { claim in
                        Toggle(claimLabel(claim.name), isOn: binding(claim.name))
                            .accessibilityIdentifier("present.claim.\(claim.name)")
                    }
                }
            }
            Section("Verifier") {
                Text("Scan the verifier request, or type its code. Check the verifier ID before you show the QR.")
                    .font(.caption)
                Button(scanningRequest ? "Stop scanning" : "Scan request") {
                    scanningRequest.toggle()
                }
                .accessibilityIdentifier("present.scan")
                if scanningRequest {
                    QRScanner(onFrame: acceptRequest, onUnavailable: cameraUnavailable)
                        .frame(height: 180)
                }
                if QRDebugFeed.showsPasteField {
                    QRDebugPasteField(identifier: "present.pasteQR", onSubmit: acceptRequest)
                }
                VStack(alignment: .leading, spacing: 8) {
                    RequestCodeField(text: requestModel.text) { text in
                        requestModel.setText(text)
                    }
                    .frame(minHeight: 36)
                    if let request = requestModel.request {
                        if requestModel.authenticated {
                            Text("Verifier ID")
                                .font(.caption)
                            Text(request.aud)
                                .font(.headline)
                                .accessibilityIdentifier("present.audience.value")
                            Text("Verified verifier.")
                                .font(.footnote)
                                .accessibilityIdentifier("present.verified")
                        } else {
                            Text("Unverified verifier")
                                .font(.headline)
                                .accessibilityIdentifier("present.unverified")
                            Text("claims to be \(request.aud)")
                                .accessibilityIdentifier("present.audience.value")
                            if let warning = requestModel.warning {
                                Text(warning)
                                    .font(.footnote)
                            }
                        }
                    }
                }
                if let message = requestModel.message {
                    Text(message)
                        .accessibilityIdentifier("present.message")
                }
            }
        }
        .accessibilityIdentifier("present.picker")
    }

    private func code(_ session: HeldPresentation) -> some View {
        let expired = frameClock >= session.expiresAt
        let index = session.frames.isEmpty ? 0 : Int(max(0, frameClock.timeIntervalSince(shownAt)) / 0.45) % session.frames.count
        return VStack(alignment: .center, spacing: BrandSpace.md) {
            TimelineView(.periodic(from: shownAt, by: 0.45)) { context in
                Color.clear
                    .frame(width: 0, height: 0)
                    .onAppear { frameClock = context.date }
                    .onChange(of: context.date) { _, date in
                        frameClock = date
                    }
            }
            if expired {
                Text("This code has expired.")
                    .accessibilityIdentifier("present.expired")
            } else if session.frames.isEmpty {
                Text("The QR code could not be built.")
                    .accessibilityIdentifier("present.message")
            } else {
                QRImage(text: session.frames[index])
                    .padding(BrandSpace.md)
                    .background(BrandColor.qrField)
                    .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                            .stroke(BrandColor.border, lineWidth: 1)
                    )
                    .frame(maxWidth: .infinity)
                Text("Part \(index + 1) of \(session.frames.count)")
                    .font(BrandFont.subheadline)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityIdentifier("present.part")
            }
            Text("Verifier ID")
                .font(BrandFont.caption)
                .foregroundStyle(BrandColor.mutedForeground)
            Text(session.audience)
                .font(BrandFont.headline)
                .foregroundStyle(BrandColor.foreground)
                .accessibilityIdentifier("present.audience.value")
            Text("This code expires with the verifier request and is not saved.")
                .font(BrandFont.caption)
                .foregroundStyle(BrandColor.mutedForeground)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity, alignment: .center)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("present.code")
    }

    private func binding(_ name: String) -> Binding<Bool> {
        Binding(
            get: { selected.contains(name) },
            set: { isOn in
                if isOn {
                    selected.insert(name)
                } else {
                    selected.remove(name)
                }
            }
        )
    }

    private func acceptRequest(_ frame: String) {
        switch WalletQR.present(frame) {
        case .useRequest(let raw):
            requestModel.setText(raw)
            scanningRequest = false
        case .approval(let scan):
            scanningRequest = false
            model.openApproval(scan)
        case .message(let text):
            requestModel.message = text
        }
    }

    private func cameraUnavailable() {
        scanningRequest = false
        requestModel.message = "The camera is not available."
    }

    private func show() async {
        guard let request = requestModel.request else {
            requestModel.message = "Scan or type the verifier request."
            return
        }
        requestModel.message = nil
        do {
            let names = claims.map(\.name).filter { selected.contains($0) }
            shownAt = Date()
            switch source {
            case .stored(let credential):
                session = try await model.present(credential: credential, disclose: names, request: request)
            case .identity:
                session = try await model.presentIdentity(disclose: names, request: request)
            }
        } catch {
            requestModel.message = walletScreenMessage(error, fallback: "The presentation could not be created.")
        }
    }
}

/// Publishes the typed code and the parsed verifier ID together, on the main actor,
/// after the text field's view update has finished.
@MainActor
private final class DisclosureRequest: ObservableObject {
    @Published private(set) var text = ""
    @Published private(set) var request: VerifierRequest?
    @Published private(set) var warning: String?
    @Published private(set) var authenticated = false
    @Published var message: String?

    func setText(_ text: String) {
        self.text = text
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let trust = try? VerifierTrust.bundled() else {
            request = nil
            warning = nil
            authenticated = false
            return
        }
        switch WalletQR.present(trimmed) {
        case .useRequest(let raw):
            resolve(raw, trust: trust)
        case .approval:
            request = nil
            warning = nil
            authenticated = false
            message = "That is a Last1 ID sign-in code. Scan it with the camera to approve it."
        case .message(let text):
            switch ScannedQRPayload.parse(trimmed) {
            case .unrecognized:
                resolve(trimmed, trust: trust)
            default:
                request = nil
                warning = nil
                authenticated = false
                message = text
            }
        }
    }

    private func resolve(_ text: String, trust: VerifierTrust) {
        do {
            let resolved = try resolveVerifierRequest(text, trust: trust, now: Int(Date().timeIntervalSince1970))
            request = resolved.request
            warning = resolved.warning
            authenticated = resolved.authenticated
            message = nil
        } catch {
            request = nil
            warning = nil
            authenticated = false
            var compact = text.trimmingCharacters(in: .whitespacesAndNewlines).filter { !$0.isWhitespace }
            if compact.hasPrefix("L1R1.") {
                compact.removeFirst("L1R1.".count)
            }
            if compact.split(separator: ".").count == 3 {
                message = walletScreenMessage(error, fallback: "The verifier request could not be read.")
            }
        }
    }
}

/// A list cell's SwiftUI text field does not publish keyboard input on iOS 18.
private struct RequestCodeField: UIViewRepresentable {
    var text: String
    var onText: @MainActor (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onText: onText)
    }

    func makeUIView(context: Context) -> ReportingTextField {
        let field = ReportingTextField()
        field.placeholder = "Request code"
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.keyboardType = .asciiCapable
        field.accessibilityIdentifier = "present.request"
        field.report = { [weak coordinator = context.coordinator] value in
            coordinator?.schedule(value)
        }
        field.addTarget(context.coordinator, action: #selector(Coordinator.changed(_:)), for: .editingChanged)
        field.delegate = context.coordinator
        return field
    }

    func updateUIView(_ field: ReportingTextField, context: Context) {
        context.coordinator.onText = onText
        // A write while the field is first responder replaces characters that
        // have not been published yet, so the verifier code is truncated.
        guard !field.isFirstResponder, field.text != text else { return }
        field.suppress = true
        field.text = text
        field.suppress = false
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var onText: @MainActor (String) -> Void

        init(onText: @escaping @MainActor (String) -> Void) {
            self.onText = onText
        }

        func schedule(_ value: String) {
            let publish = onText
            DispatchQueue.main.async {
                publish(value)
            }
        }

        @objc func changed(_ field: UITextField) {
            schedule(field.text ?? "")
        }

        func textFieldShouldReturn(_ field: UITextField) -> Bool {
            schedule(field.text ?? "")
            field.resignFirstResponder()
            return true
        }
    }
}

/// Reports text assigned by the keyboard and by accessibility, which does not
/// always send `editingChanged`.
private final class ReportingTextField: UITextField {
    var report: ((String) -> Void)?
    var suppress = false

    override var text: String? {
        get { super.text }
        set {
            let changed = newValue != super.text
            super.text = newValue
            if changed, !suppress {
                report?(newValue ?? "")
            }
        }
    }
}
