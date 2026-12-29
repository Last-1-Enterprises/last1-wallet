import Last1WalletCore
import Photos
import SwiftUI
@preconcurrency import UIKit

func coversRecoveryPhrase(sceneIsActive: Bool, showingPhraseOrConfirmation: Bool) -> Bool {
    !sceneIsActive && showingPhraseOrConfirmation
}

/// The words on one line with single spaces, in order. Drops list numbers and
/// punctuation, so a copied phrase and a numbered list both read the same.
func plainRecoveryPhrase(_ text: String) -> String {
    text.lowercased().split(whereSeparator: { !$0.isLetter }).joined(separator: " ")
}

/// A picture of the numbered words for the person's own Photos. iOS has no way
/// for an app to press the screenshot buttons, so the wallet draws the picture.
enum RecoveryPicture {
    enum SaveResult {
        case saved
        case notAllowed
        case failed
    }

    /// Black on white in both appearances, with every word in the picture
    /// whatever part of the screen is scrolled into view.
    @MainActor
    static func png(words: [String], made: Date = Date()) -> Data {
        let size = CGSize(width: 390, height: 640)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 3
        format.opaque = true
        return UIGraphicsImageRenderer(size: size, format: format).pngData { context in
            UIColor.white.setFill()
            context.fill(CGRect(origin: .zero, size: size))
            func draw(_ text: String, font: UIFont, in rect: CGRect) {
                NSAttributedString(string: text, attributes: [.font: font, .foregroundColor: UIColor.black])
                    .draw(with: rect, options: [.usesLineFragmentOrigin, .usesFontLeading], context: nil)
            }
            let left: CGFloat = 28
            let width = size.width - left * 2
            draw("Last1 Wallet recovery phrase", font: .boldSystemFont(ofSize: 21), in: CGRect(x: left, y: 32, width: width, height: 28))
            draw("Made \(made.formatted(date: .abbreviated, time: .omitted))", font: .systemFont(ofSize: 14), in: CGRect(x: left, y: 62, width: width, height: 20))
            let rows = (words.count + 1) / 2
            for (index, word) in words.enumerated() {
                let origin = CGPoint(
                    x: left + CGFloat(index / rows) * width / 2,
                    y: 104 + CGFloat(index % rows) * 36
                )
                draw("\(index + 1). \(word)", font: .monospacedSystemFont(ofSize: 17, weight: .medium), in: CGRect(origin: origin, size: CGSize(width: width / 2, height: 26)))
            }
            draw("Keep this private. Anyone with these words can restore a backup of this wallet.", font: .systemFont(ofSize: 14), in: CGRect(x: left, y: 560, width: width, height: 48))
        }
    }

    /// Asks for add-only access, so the wallet can never read the library.
    /// Not on the main actor: Photos runs the change block on its own queue.
    nonisolated static func saveToPhotos(_ png: Data) async -> SaveResult {
        let status = await PHPhotoLibrary.requestAuthorization(for: .addOnly)
        guard status == .authorized || status == .limited else { return .notAllowed }
        do {
            try await PHPhotoLibrary.shared().performChanges {
                PHAssetCreationRequest.forAsset().addResource(with: .photo, data: png, options: nil)
            }
            return .saved
        } catch {
            return .failed
        }
    }
}

struct OnboardingView: View {
    @ObservedObject var model: WalletModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var step: Step = .choose
    @State private var phrase = ""
    @State private var positions: [Int] = []
    @State private var answers = ["", "", ""]
    @State private var message: String?
    @State private var isFinishing = false
    @State private var showFaceIDInfo = false
    @State private var copied = false
    @State private var confirmPicture = false
    @State private var isSavingPicture = false
    @State private var pictureSaved = false
    @State private var pictureMessage: String?

    private enum Step {
        case choose
        case showPhrase
        case confirm
    }

    var body: some View {
        NavigationStack {
            Group {
                switch step {
                case .choose:
                    choose
                case .showPhrase:
                    showPhrase
                case .confirm:
                    confirm
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background(BrandColor.background)
            .navigationTitle(screenTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(hidesWelcomeBar ? .hidden : .visible, for: .navigationBar)
            .toolbar {
                if step != .choose {
                    ToolbarItem(placement: .cancellationAction) {
                        Button {
                            goBack()
                        } label: {
                            Label("Back", systemImage: "chevron.backward")
                        }
                        .disabled(isFinishing)
                        .accessibilityIdentifier("setup.back")
                    }
                }
            }
            .overlay {
                if hidesPhrase {
                    ZStack {
                        BrandColor.background
                        Text("Hidden while Last1 Wallet is not on screen.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.foreground)
                            .multilineTextAlignment(.center)
                            .padding(BrandSpace.lg)
                            .accessibilityIdentifier("recovery.inactive")
                    }
                    .accessibilityElement(children: .contain)
                }
            }
            .sheet(isPresented: $showFaceIDInfo) {
                faceIDInfo
            }
        }
        .accessibilityIdentifier("setup.root")
    }

    private var hidesWelcomeBar: Bool {
        step == .choose && message == nil
    }

    private var hidesPhrase: Bool {
        coversRecoveryPhrase(
            sceneIsActive: scenePhase == .active,
            showingPhraseOrConfirmation: step == .showPhrase || step == .confirm
        )
    }

    private var screenTitle: String {
        if message != nil { return "Mismatch" }
        switch step {
        case .choose:
            return "Last1 Wallet"
        case .showPhrase:
            return "Recovery phrase"
        case .confirm:
            return "Confirm"
        }
    }

    private var choose: some View {
        ScrollView {
            VStack(spacing: BrandSpace.md) {
                BrandMark()
                    .padding(.top, BrandSpace.lg)
                Text("Last1 Wallet")
                    .font(BrandFont.largeTitle)
                    .foregroundStyle(BrandColor.foreground)
                    .multilineTextAlignment(.center)
                    .accessibilityAddTraits(.isHeader)
                Text("Your credentials, on your device, offline.")
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.foreground)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("welcome.value")
                Text("A recovery phrase creates this wallet. It is how you get it back if you lose this device. Last1 does not keep a copy.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                ICloudRestoreCard(model: model)
                Button("Create wallet") {
                    startPhrase()
                }
                .buttonStyle(BrandPrimaryButtonStyle())
                .accessibilityIdentifier("setup.phrase")
                .accessibilityHint("Starts the 24-word recovery phrase. The wallet is not created until you confirm those words.")
                BackupActions(model: model)
                Button("About Face ID unlock") {
                    showFaceIDInfo = true
                }
                .buttonStyle(BrandTextButtonStyle())
                .accessibilityIdentifier("setup.faceid")
                if let message {
                    Text(message)
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.danger)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("setup.error")
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.horizontal, BrandSpace.lg)
            .padding(.bottom, BrandSpace.xl)
        }
    }

    private var faceIDInfo: some View {
        NavigationStack {
            ScrollView {
                Text("Face ID is a quick unlock for this iPhone. It does not create this wallet, and it does not replace the 24-word phrase. After the phrase creates the wallet, you can turn on Face ID on the Me tab. Losing this phone means recovering with the 24-word phrase and a backup file. This screen does not turn Face ID on.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(BrandSpace.lg)
                    .accessibilityIdentifier("setup.faceid.info")
            }
            .brandScreen()
            .navigationTitle("Face ID unlock")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        showFaceIDInfo = false
                    }
                    .frame(minHeight: BrandSpace.tap)
                    .accessibilityIdentifier("setup.faceid.dismiss")
                }
            }
        }
        .presentationDragIndicator(.visible)
    }

    private var showPhrase: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                BrandMark(side: 56, decorative: true)
                    .frame(maxWidth: .infinity)
                Text("Save these 24 words, in order. Write them on paper, take a screenshot, or copy them somewhere only you can open. They restore a backup of this wallet. Last1 does not keep a copy. Anyone with these words can restore that backup.")
                    .font(BrandFont.subheadline)
                    .foregroundStyle(BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                Text("Recovery words")
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .accessibilityIdentifier("recovery.phrase")
                Group {
                    if phraseWords.count == 24 {
                        HStack(alignment: .top, spacing: BrandSpace.md) {
                            wordColumn(0..<12)
                            wordColumn(12..<24)
                        }
                        .accessibilityElement(children: .contain)
                    }
                }
                .privacySensitive()
                .modifier(CaptureCover())
                .padding(BrandSpace.md)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(BrandColor.card)
                .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                        .stroke(BrandColor.border, lineWidth: 1)
                )
                Button {
                    confirmPicture = true
                } label: {
                    Label(pictureSaved ? "Saved to Photos" : "Take a screenshot", systemImage: pictureSaved ? "checkmark" : "camera.viewfinder")
                }
                .buttonStyle(BrandSecondaryButtonStyle())
                .accessibilityIdentifier("recovery.screenshot")
                .accessibilityHint("Saves a picture of all 24 words to Photos, after you confirm.")
                .disabled(phraseWords.count != 24 || isSavingPicture)
                .alert("Save the words to Photos?", isPresented: $confirmPicture) {
                    Button("Save to Photos") {
                        savePicture()
                    }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("Anyone who can open your photos can read these words. If iCloud Photos is on, the picture also goes to iCloud, where your wallet backup is kept. Someone who gets into your iCloud could then open that backup. Paper is safer.")
                }
                if let pictureMessage {
                    Text(pictureMessage)
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("recovery.screenshot.result")
                }
                Button {
                    copyPhrase()
                } label: {
                    Label(copied ? "Copied" : "Copy all 24 words", systemImage: copied ? "checkmark" : "doc.on.doc")
                }
                .buttonStyle(BrandSecondaryButtonStyle())
                .accessibilityIdentifier("recovery.copy")
                .disabled(phraseWords.count != 24)
                if copied {
                    Text("Paste the words somewhere safe now. They clear from the clipboard in 5 minutes.")
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("recovery.copied")
                }
            }
            .padding(BrandSpace.lg)
        }
        .safeAreaInset(edge: .bottom) {
            Button("I saved these words") {
                let words = phraseWords
                positions = Array(0..<words.count).shuffled().prefix(3).sorted()
                answers = ["", "", ""]
                message = nil
                prefillConfirmationForUITest()
                step = .confirm
            }
            .buttonStyle(BrandPrimaryButtonStyle())
            .accessibilityIdentifier("recovery.acknowledge")
            .disabled(phraseWords.count != 24 || isFinishing)
            .padding(.horizontal, BrandSpace.lg)
            .padding(.vertical, BrandSpace.sm)
            .background(BrandColor.background)
        }
    }

    private func wordColumn(_ range: Range<Int>) -> some View {
        let words = phraseWords
        return VStack(alignment: .leading, spacing: BrandSpace.xs) {
            ForEach(range, id: \.self) { index in
                Text("\(index + 1). \(words[index])")
                    .font(BrandFont.caption)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityIdentifier("recovery.word.\(index + 1)")
                    .accessibilityLabel("Word \(index + 1), \(words[index])")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var confirm: some View {
        let positionText = positions.map { String($0 + 1) }.joined(separator: ",")
        let spokenPositions = spokenConfirmation(positions)
        return ScrollView {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                Text("Type the requested words. To see the phrase again, go back.")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("recovery.confirm")
                    .privacySensitive()
                Text(spokenPositions)
                    .font(BrandFont.headline)
                    .foregroundStyle(BrandColor.foreground)
                    .accessibilityElement(children: .ignore)
                    .accessibilityIdentifier("recovery.confirm.positions")
                    .accessibilityLabel(spokenPositions)
                    .accessibilityValue(positionText)
                Button(isFinishing ? "Creating the wallet" : "Confirm recovery phrase") {
                    submitConfirmation()
                }
                .buttonStyle(BrandPrimaryButtonStyle())
                .accessibilityIdentifier("recovery.confirm.submit")
                .disabled(isFinishing)
                if positions.count == 3 {
                    wordField(0, text: $answers[0])
                    wordField(1, text: $answers[1])
                    wordField(2, text: $answers[2])
                }
                if let message {
                    Text(message)
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("setup.error")
                }
            }
            .padding(BrandSpace.lg)
        }
        .privacySensitive()
        .modifier(CaptureCover())
    }

    private func spokenConfirmation(_ positions: [Int]) -> String {
        let numbers = positions.map { String($0 + 1) }
        switch numbers.count {
        case 0:
            return "Confirm words"
        case 1:
            return "Confirm word \(numbers[0])"
        case 2:
            return "Confirm words \(numbers[0]) and \(numbers[1])"
        default:
            let head = numbers.dropLast().joined(separator: ", ")
            return "Confirm words \(head) and \(numbers[numbers.count - 1])"
        }
    }

    private func wordField(_ index: Int, text: Binding<String>) -> some View {
        TextField("Word \(positions[index] + 1)", text: text)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .keyboardType(.asciiCapable)
            .textFieldStyle(.roundedBorder)
            .font(BrandFont.body)
            .frame(minHeight: BrandSpace.tap)
            .privacySensitive()
            .modifier(CaptureCover())
            .accessibilityIdentifier("recovery.confirm.field.\(index)")
            .accessibilityLabel("Word \(positions[index] + 1)")
    }

    private var phraseWords: [String] {
        phrase.split(whereSeparator: { $0.isWhitespace }).map(String.init)
    }

    private func startPhrase() {
        do {
            phrase = try generateRecoveryPhrase()
            message = nil
            copied = false
            clearPictureState()
            step = .showPhrase
        } catch {
            phrase = ""
            message = "Could not create a recovery phrase."
            step = .choose
        }
    }

    /// Confirm returns to the same words. Leaving the words discards them, and
    /// the next "Create wallet" makes a new phrase.
    private func goBack() {
        guard !isFinishing else { return }
        message = nil
        answers = ["", "", ""]
        positions = []
        copied = false
        clearPictureState()
        switch step {
        case .confirm:
            step = .showPhrase
        case .showPhrase, .choose:
            phrase = ""
            step = .choose
        }
    }

    /// This device only, so the words don't reach other devices through
    /// Universal Clipboard, and cleared after 5 minutes.
    private func copyPhrase() {
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: plainRecoveryPhrase(phrase)]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(300)]
        )
        copied = true
        UIAccessibility.post(notification: .announcement, argument: "Recovery words copied")
    }

    private func clearPictureState() {
        confirmPicture = false
        pictureSaved = false
        pictureMessage = nil
    }

    private func savePicture() {
        let words = phraseWords
        guard words.count == 24, !isSavingPicture else { return }
        isSavingPicture = true
        pictureMessage = nil
        let saving = phrase
        Task {
            let result = await RecoveryPicture.saveToPhotos(RecoveryPicture.png(words: words))
            isSavingPicture = false
            // The person may have gone back, which makes a new phrase.
            guard phrase == saving else { return }
            pictureSaved = result == .saved
            let text: String
            switch result {
            case .saved:
                text = "The picture is in Photos. To keep it more private, open it there and choose Hide."
            case .notAllowed:
                // No link to Settings: changing Photos access there restarts
                // the app, and these words would be replaced by new ones.
                text = "Last1 Wallet is not allowed to add to Photos. Use the iPhone's screenshot buttons, or write the words down."
            case .failed:
                text = "The picture could not be saved. Try again, or write the words down."
            }
            pictureMessage = text
            UIAccessibility.post(notification: .announcement, argument: text)
        }
    }

    private func prefillConfirmationForUITest() {
        #if DEBUG
        guard ProcessInfo.processInfo.arguments.contains("-ui-test-accept-confirmation") else { return }
        let words = phraseWords
        guard positions.count == answers.count else { return }
        answers = positions.map { index in
            words.indices.contains(index) ? words[index] : ""
        }
        #endif
    }

    private func submitConfirmation() {
        let words = phraseWords
        let expected = positions.map { words.indices.contains($0) ? words[$0] : "" }
        let given = answers.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        guard expected == given, words.count == 24 else {
            message = "Those words do not match."
            return
        }
        isFinishing = true
        message = nil
        let captured = phrase
        do {
            try model.completeRecovery(phrase: captured)
            phrase = ""
            answers = ["", "", ""]
        } catch {
            message = walletScreenMessage(error, fallback: "The wallet could not be created.")
            isFinishing = false
        }
    }
}

/// Covers a secret while the screen is recorded or mirrored.
struct CaptureCover: ViewModifier {
    @State private var captured = false

    func body(content: Content) -> some View {
        content
            .privacySensitive()
            .overlay {
                if captured {
                    ZStack {
                        BrandColor.background
                        Text("Hidden while the screen is being recorded.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.foreground)
                            .multilineTextAlignment(.center)
                            .padding(BrandSpace.md)
                            .accessibilityIdentifier("recovery.hidden")
                    }
                }
            }
            .background {
                CaptureProbe(captured: $captured)
            }
    }
}

private struct CaptureProbe: UIViewRepresentable {
    @Binding var captured: Bool

    func makeUIView(context: Context) -> CaptureProbeView {
        let view = CaptureProbeView()
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        view.onCaptured = { captured = $0 }
        return view
    }

    func updateUIView(_ uiView: CaptureProbeView, context: Context) {
        uiView.onCaptured = { value in
            Task { @MainActor in
                if captured != value {
                    captured = value
                }
            }
        }
    }
}

private final class CaptureProbeView: UIView {
    var onCaptured: (Bool) -> Void = { _ in }

    override init(frame: CGRect) {
        super.init(frame: frame)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(screenCaptureChanged),
            name: UIScreen.capturedDidChangeNotification,
            object: nil
        )
    }

    required init?(coder: NSCoder) {
        nil
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        Task { @MainActor in
            refresh()
        }
    }

    @objc private func screenCaptureChanged() {
        refresh()
    }

    func refresh() {
        onCaptured(window?.windowScene?.screen.isCaptured ?? false)
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }
}
