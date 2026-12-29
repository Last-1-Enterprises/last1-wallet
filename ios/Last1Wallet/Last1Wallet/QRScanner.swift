@preconcurrency import AVFoundation
import SwiftUI
import UIKit

/// Camera preview that reports QR payloads. VisionKit `DataScannerViewController` is not
/// used: `isSupported` is false on the simulator, and this view sits in a List row.
/// AVCaptureMetadataOutput only honors `metadataObjectTypes` after the output is on the
/// session and `commitConfiguration()` has run. Setting types inside begin/commit leaves
/// the type list empty, so the camera preview works and QR codes are never recognized.
struct QRScanner: UIViewControllerRepresentable {
    var onFrame: (String) -> Void
    var onUnavailable: () -> Void

    func makeUIViewController(context: Context) -> QRScannerController {
        let controller = QRScannerController()
        controller.sink.onFrame = onFrame
        controller.sink.onUnavailable = onUnavailable
        return controller
    }

    func updateUIViewController(_ controller: QRScannerController, context: Context) {
        controller.sink.onFrame = onFrame
        controller.sink.onUnavailable = onUnavailable
    }
}

final class FrameSink: @unchecked Sendable {
    var onFrame: ((String) -> Void)?
    var onUnavailable: (() -> Void)?
}

/// AVCaptureMetadataOutput keeps its delegate weakly. This object is retained by
/// `QRScannerController` and is not MainActor-isolated, so the ObjC callback runs.
final class QRMetadataDelegate: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    let sink: FrameSink

    init(sink: FrameSink) {
        self.sink = sink
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject], from connection: AVCaptureConnection) {
        let values = metadataObjects.compactMap { object -> String? in
            guard let code = object as? AVMetadataMachineReadableCodeObject, code.type == .qr else { return nil }
            let value = code.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let value, !value.isEmpty else { return nil }
            return value
        }
        guard !values.isEmpty else { return }
        DispatchQueue.main.async { [sink] in
            for value in values {
                sink.onFrame?(value)
            }
        }
    }
}

final class QRScannerController: UIViewController {
    let sink = FrameSink()
    nonisolated(unsafe) private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "app.last1.wallet.qr.session")
    private let metadataDelegate: QRMetadataDelegate
    private var preview: AVCaptureVideoPreviewLayer?
    nonisolated(unsafe) private var metadataOutput: AVCaptureMetadataOutput?
    private var configured = false
    private var device: AVCaptureDevice?
    private let focusHint = UILabel()
    private let focusRing = UIView(frame: CGRect(x: 0, y: 0, width: 72, height: 72))

    init() {
        metadataDelegate = QRMetadataDelegate(sink: sink)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        view.clipsToBounds = true
        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)
        self.preview = preview

        focusRing.layer.borderColor = UIColor.white.cgColor
        focusRing.layer.borderWidth = 2
        focusRing.layer.cornerRadius = 12
        focusRing.alpha = 0
        focusRing.isUserInteractionEnabled = false
        view.addSubview(focusRing)

        focusHint.text = "Tap to focus"
        focusHint.font = .preferredFont(forTextStyle: .footnote)
        focusHint.textColor = .white
        focusHint.layer.shadowOpacity = 0.8
        focusHint.layer.shadowRadius = 3
        focusHint.layer.shadowOffset = .zero
        focusHint.isHidden = true
        focusHint.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(focusHint)
        NSLayoutConstraint.activate([
            focusHint.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            focusHint.bottomAnchor.constraint(equalTo: view.bottomAnchor, constant: -12),
        ])
        view.addGestureRecognizer(UITapGestureRecognizer(target: self, action: #selector(focusTapped)))
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
        // rectOfInterest stays the default full frame (0,0,1,1). A view-space crop
        // mapped incorrectly is a common reason QR codes in the preview are ignored.
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        start()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = session
        sessionQueue.async {
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    func deliver(_ text: String) {
        sink.onFrame?(text)
    }

    @objc private func focusTapped(_ tap: UITapGestureRecognizer) {
        guard let device, let preview else { return }
        let point = tap.location(in: view)
        guard focus(device, at: preview.captureDevicePointConverted(fromLayerPoint: point)) else { return }
        focusHint.isHidden = true
        focusRing.layer.removeAllAnimations()
        focusRing.center = point
        focusRing.alpha = 1
        UIView.animate(withDuration: 0.3, delay: 0.7) { self.focusRing.alpha = 0 }
    }

    /// Focuses and exposes for a point, and keeps refocusing there, so the
    /// picture stays sharp when the iPhone moves. False when the camera has no
    /// focus point to set.
    private func focus(_ device: AVCaptureDevice, at point: CGPoint) -> Bool {
        guard device.isFocusPointOfInterestSupported, (try? device.lockForConfiguration()) != nil else { return false }
        defer { device.unlockForConfiguration() }
        // The point only takes effect when the mode is set after it.
        device.focusPointOfInterest = point
        if device.isFocusModeSupported(.continuousAutoFocus) {
            device.focusMode = .continuousAutoFocus
        } else if device.isFocusModeSupported(.autoFocus) {
            device.focusMode = .autoFocus
        }
        if device.isExposurePointOfInterestSupported, device.isExposureModeSupported(.continuousAutoExposure) {
            device.exposurePointOfInterest = point
            device.exposureMode = .continuousAutoExposure
        }
        return true
    }

    /// Recent iPhones' main camera can't focus closer than about 15 to 25 cm.
    /// The combined cameras switch to the ultra wide one up close, as the
    /// Camera app does. Others fall back to the default camera.
    private static func camera() -> AVCaptureDevice? {
        AVCaptureDevice.default(.builtInTripleCamera, for: .video, position: .back)
            ?? AVCaptureDevice.default(.builtInDualWideCamera, for: .video, position: .back)
            ?? AVCaptureDevice.default(for: .video)
    }

    /// A combined camera starts at the ultra wide view, where a code looks
    /// small. This starts it at the main camera's view and focuses the middle.
    private func prepare(_ device: AVCaptureDevice) {
        if let main = device.virtualDeviceSwitchOverVideoZoomFactors.first,
           (try? device.lockForConfiguration()) != nil {
            device.videoZoomFactor = min(CGFloat(truncating: main), device.maxAvailableVideoZoomFactor)
            device.unlockForConfiguration()
        }
        focusHint.isHidden = !focus(device, at: CGPoint(x: 0.5, y: 0.5))
    }

    private func start() {
        guard AVCaptureDevice.default(for: .video) != nil else {
            sink.onUnavailable?()
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureAndRun()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] allowed in
                DispatchQueue.main.async {
                    guard let self else { return }
                    if allowed {
                        self.configureAndRun()
                    } else {
                        self.sink.onUnavailable?()
                    }
                }
            }
        default:
            sink.onUnavailable?()
        }
    }

    private func configureAndRun() {
        configure()
        let session = session
        sessionQueue.async { [weak self] in
            if !session.isRunning {
                session.startRunning()
            }
            self?.applyQRMetadataTypeIfNeeded()
        }
    }

    private func configure() {
        guard !configured else { return }
        guard let device = Self.camera(),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            sink.onUnavailable?()
            return
        }
        session.beginConfiguration()
        session.sessionPreset = .high
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            session.commitConfiguration()
            sink.onUnavailable?()
            return
        }
        session.addOutput(output)
        session.commitConfiguration()
        output.setMetadataObjectsDelegate(metadataDelegate, queue: sessionQueue)
        metadataOutput = output
        applyQRMetadataTypeIfNeeded()
        configured = true
        self.device = device
        prepare(device)
    }

    /// `availableMetadataObjectTypes` is empty until the output is on a committed session.
    /// Some devices only fill it after `startRunning`.
    nonisolated private func applyQRMetadataTypeIfNeeded() {
        guard let output = metadataOutput else { return }
        if output.metadataObjectTypes.contains(.qr) { return }
        if output.availableMetadataObjectTypes.contains(.qr) {
            output.metadataObjectTypes = [.qr]
        }
    }
}

enum QRDebugFeed {
    static var showsPasteField: Bool {
        if ProcessInfo.processInfo.arguments.contains("-ui-screenshots") {
            return false
        }
        #if DEBUG
        return true
        #else
        return ProcessInfo.processInfo.arguments.contains("-qr-debug-field")
        #endif
    }

    static func payloadFromProcess() -> String? {
        let args = ProcessInfo.processInfo.arguments
        if let index = args.firstIndex(of: "-qr-payload") {
            let next = args.index(after: index)
            if next < args.endIndex {
                let value = args[next]
                if !value.isEmpty, !value.hasPrefix("-") {
                    return value
                }
            }
        }
        let environment = ProcessInfo.processInfo.environment["LAST1_QR_PAYLOAD"]?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let environment, !environment.isEmpty {
            return environment
        }
        return nil
    }
}

struct QRDebugPasteField: View {
    var identifier: String
    var onSubmit: (String) -> Void
    @State private var text = ""

    var body: some View {
        VStack(alignment: .leading, spacing: BrandSpace.sm) {
            TextField("Paste QR text", text: $text, axis: .vertical)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(BrandFont.mono)
                .lineLimit(3...6)
                .accessibilityIdentifier(identifier)
            Button("Use pasted QR") {
                let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return }
                onSubmit(trimmed)
            }
            .accessibilityIdentifier("\(identifier).submit")
        }
    }
}
