@preconcurrency import AVFoundation
import SwiftUI
import UIKit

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

final class QRScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    let sink = FrameSink()
    nonisolated(unsafe) private let session = AVCaptureSession()
    private var configured = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard AVCaptureDevice.default(for: .video) != nil else {
            sink.onUnavailable?()
            return
        }
        AVCaptureDevice.requestAccess(for: .video) { [weak self] allowed in
            Task { @MainActor in
                guard let self else { return }
                guard allowed else {
                    self.sink.onUnavailable?()
                    return
                }
                self.configure()
                let session = self.session
                DispatchQueue.global(qos: .userInitiated).async {
                    if !session.isRunning {
                        session.startRunning()
                    }
                }
            }
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = session
        DispatchQueue.global(qos: .userInitiated).async {
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    nonisolated func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject], from connection: AVCaptureConnection) {
        let values = metadataObjects.compactMap { object -> String? in
            guard let code = object as? AVMetadataMachineReadableCodeObject, code.type == .qr else { return nil }
            return code.stringValue
        }
        let sink = sink
        DispatchQueue.main.async {
            for value in values {
                sink.onFrame?(value)
            }
        }
    }

    private func configure() {
        guard !configured else { return }
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            sink.onUnavailable?()
            return
        }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            sink.onUnavailable?()
            return
        }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        output.metadataObjectTypes = [.qr]
        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.frame = view.bounds
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)
        configured = true
    }
}
