import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

struct QRImage: View {
    var text: String
    var identifier: String = "present.qr"
    var label: String = "Presentation QR code"
    var failureIdentifier: String = "present.message"
    var side: CGFloat = 280

    var body: some View {
        if let image = qrImage(text) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(width: side, height: side)
                .accessibilityLabel(label)
                .accessibilityIdentifier(identifier)
        } else {
            Text("The QR code could not be drawn.")
                .accessibilityIdentifier(failureIdentifier)
        }
    }
}

private func qrImage(_ text: String) -> UIImage? {
    let filter = CIFilter.qrCodeGenerator()
    filter.message = Data(text.utf8)
    filter.correctionLevel = "M"
    guard let output = filter.outputImage else { return nil }
    let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
    let extent = scaled.extent.integral
    // The default context uses Metal. A headless simulator often returns no image from it.
    let attempts: [[CIContextOption: Any]] = [
        [.useSoftwareRenderer: true, .cacheIntermediates: false],
        [.cacheIntermediates: false],
    ]
    for options in attempts {
        let context = CIContext(options: options)
        if let rendered = context.createCGImage(scaled, from: extent) {
            return UIImage(cgImage: rendered)
        }
        if let bitmap = renderBitmap(scaled, extent: extent, context: context) {
            return bitmap
        }
    }
    return UIImage(ciImage: scaled)
}

private func renderBitmap(_ image: CIImage, extent: CGRect, context: CIContext) -> UIImage? {
    let width = Int(extent.width)
    let height = Int(extent.height)
    guard width > 0, height > 0 else { return nil }
    let bytesPerRow = width * 4
    var pixels = [UInt8](repeating: 0, count: height * bytesPerRow)
    context.render(
        image,
        toBitmap: &pixels,
        rowBytes: bytesPerRow,
        bounds: extent,
        format: .RGBA8,
        colorSpace: CGColorSpaceCreateDeviceRGB()
    )
    guard let provider = CGDataProvider(data: Data(pixels) as CFData) else { return nil }
    guard let rendered = CGImage(
        width: width,
        height: height,
        bitsPerComponent: 8,
        bitsPerPixel: 32,
        bytesPerRow: bytesPerRow,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
        provider: provider,
        decode: nil,
        shouldInterpolate: false,
        intent: .defaultIntent
    ) else { return nil }
    return UIImage(cgImage: rendered)
}
