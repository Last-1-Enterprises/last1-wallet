import SwiftUI
import UIKit

/// Last1 Wallet visual tokens.
///
/// Color and type come from the existing brand, not a new palette:
/// - App icon: `Assets.xcassets/AppIcon.appiconset` (the Last1 ID mark). `Last1Mark` is that same image so screens can show it.
/// - Last1 ID brand tokens: `--primary` 220 100% 68%, `--accent` 253 100% 71%, `--background` 216 19% 5%, `--foreground` 216 23% 97%, `--card` 215 22% 11%, `--muted` 216 23% 11%, `--muted-foreground` 217 12% 67%, `--border` 216 21% 16%, `--success` 142 71% 45%, `--warning` 38 92% 50%, `--error` 0 84% 60%.
/// - The Last1 ID web theme maps `primary`, `accent`, `card`, and `background` onto those variables. `darkMode` is `class`, and `:root` and `.dark` use the same dark values. The web face is Inter.
///
/// The web theme is dark only. Light mode uses the same hues: the light background is the brand foreground, the light text is the brand background, and small text on that light surface uses primary at a lower lightness so it stays readable. Buttons use the bright primary fill with the brand background as the label.
/// iOS text uses system text styles (Dynamic Type). Inter is the web sans; this target does not embed a second face.
enum BrandAppearance {
    /// Screenshot runs pass one of these. A normal launch follows the system appearance.
    static var screenshotOverride: ColorScheme? {
        #if DEBUG
        let args = ProcessInfo.processInfo.arguments
        if args.contains("-ui-appearance-dark") { return .dark }
        if args.contains("-ui-appearance-light") { return .light }
        #endif
        return nil
    }

    /// Screenshot runs hold the expired request card on screen. A normal launch renews it.
    static var holdExpiredRequest: Bool {
        #if DEBUG
        return ProcessInfo.processInfo.arguments.contains("-ui-screenshot-expired")
        #else
        return false
        #endif
    }
}

/// The appearance chosen in Settings. System follows the iPhone setting.
enum AppAppearance: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    static let storageKey = "appearance"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }

    var symbol: String {
        switch self {
        case .system: return "iphone"
        case .light: return "sun.max.fill"
        case .dark: return "moon.fill"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

enum BrandColor {
    static let background = adaptive(light: (246, 247, 249), dark: (10, 12, 15))
    static let foreground = adaptive(light: (10, 12, 15), dark: (246, 247, 249))
    static let card = adaptive(light: (255, 255, 255), dark: (22, 27, 34))
    static let muted = adaptive(light: (233, 236, 241), dark: (22, 27, 35))
    /// Dark value is `--muted-foreground`. Light value is that same hue, darker, for text on the light background.
    static let mutedForeground = adaptive(light: (72, 80, 91), dark: (161, 168, 181))
    static let border = adaptive(light: (214, 218, 225), dark: (32, 39, 49))
    /// `--primary` hsl(220 100% 68%) → #5C92FF. The web glow uses the nearby 91, 140, 255.
    static let primary = rgb(92, 146, 255)
    /// Same hue and saturation as `--primary`, lightness 42%, for text and strokes on the light background.
    static let primaryText = adaptive(light: (0, 71, 214), dark: (92, 146, 255))
    /// Label on a primary fill. This is `--background`, which stays readable on #5C92FF.
    static let onPrimary = rgb(10, 12, 15)
    /// `--accent` hsl(253 100% 71%) → #8B6BFF. The web glow uses the nearby 139, 108, 255.
    static let accent = rgb(139, 107, 255)
    static let success = rgb(33, 196, 93)
    static let warning = rgb(245, 159, 10)
    static let danger = rgb(239, 67, 67)
    /// QR modules need a white field in both appearances.
    static let qrField = Color.white

    private static func rgb(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat) -> Color {
        Color(red: red / 255, green: green / 255, blue: blue / 255)
    }

    private static func adaptive(light: (CGFloat, CGFloat, CGFloat), dark: (CGFloat, CGFloat, CGFloat)) -> Color {
        Color(uiColor: UIColor { traits in
            let channel = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: channel.0 / 255, green: channel.1 / 255, blue: channel.2 / 255, alpha: 1)
        })
    }
}

enum BrandFont {
    static let largeTitle = Font.system(.largeTitle, design: .default).weight(.semibold)
    static let title = Font.system(.title2, design: .default).weight(.semibold)
    static let headline = Font.system(.headline, design: .default)
    static let body = Font.system(.body, design: .default)
    static let subheadline = Font.system(.subheadline, design: .default)
    static let footnote = Font.system(.footnote, design: .default)
    static let caption = Font.system(.caption, design: .default)
    static let mono = Font.system(.caption, design: .monospaced)
}

enum BrandSpace {
    static let xs: CGFloat = 4
    static let sm: CGFloat = 8
    static let md: CGFloat = 16
    static let lg: CGFloat = 24
    static let xl: CGFloat = 32
    static let tap: CGFloat = 44
}

enum BrandRadius {
    /// Tailwind `rounded-2xl` on the web trust cards.
    static let card: CGFloat = 16
    static let control: CGFloat = 12
    /// iOS app-icon continuous corner, as a fraction of the mark tile.
    static let mark: CGFloat = 0.22
}

struct BrandMark: View {
    var decorative: Bool = false
    @ScaledMetric(relativeTo: .largeTitle) private var scaled: CGFloat = 96

    init(side: CGFloat = 96, decorative: Bool = false) {
        self.decorative = decorative
        _scaled = ScaledMetric(wrappedValue: side, relativeTo: .largeTitle)
    }

    var body: some View {
        Image("Last1Mark")
            .renderingMode(.original)
            .resizable()
            .scaledToFit()
            .frame(width: scaled, height: scaled)
            .clipShape(RoundedRectangle(cornerRadius: scaled * BrandRadius.mark, style: .continuous))
            .accessibilityLabel("Last1 Wallet")
            .accessibilityHidden(decorative)
    }
}

struct BrandCard: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(BrandSpace.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(BrandColor.card)
            .clipShape(RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: BrandRadius.card, style: .continuous)
                    .stroke(BrandColor.border, lineWidth: 1)
            )
    }
}

extension View {
    func brandCard() -> some View {
        modifier(BrandCard())
    }

    func brandScreen() -> some View {
        frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background(BrandColor.background.ignoresSafeArea())
    }
}

struct BrandPrimaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        BrandButtonLabel(configuration: configuration, kind: .primary)
    }
}

struct BrandSecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        BrandButtonLabel(configuration: configuration, kind: .secondary)
    }
}

struct BrandTextButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        BrandButtonLabel(configuration: configuration, kind: .text)
    }
}

private struct BrandButtonLabel: View {
    enum Kind {
        case primary
        case secondary
        case text
    }

    let configuration: ButtonStyle.Configuration
    let kind: Kind
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        configuration.label
            .font(kind == .text ? BrandFont.body : BrandFont.headline)
            .multilineTextAlignment(.center)
            .foregroundStyle(foreground)
            .frame(maxWidth: .infinity, minHeight: BrandSpace.tap)
            .padding(.horizontal, BrandSpace.md)
            .padding(.vertical, kind == .text ? 0 : BrandSpace.sm)
            .background(background)
            .clipShape(RoundedRectangle(cornerRadius: BrandRadius.control, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: BrandRadius.control, style: .continuous)
                    .stroke(stroke, lineWidth: kind == .secondary ? 1.5 : 0)
            )
            .contentShape(RoundedRectangle(cornerRadius: BrandRadius.control, style: .continuous))
            .opacity(isEnabled ? 1 : 0.55)
    }

    private var foreground: Color {
        switch kind {
        case .primary:
            return BrandColor.onPrimary
        case .secondary, .text:
            return BrandColor.primaryText
        }
    }

    private var background: Color {
        switch kind {
        case .primary:
            return BrandColor.primary.opacity(configuration.isPressed ? 0.82 : 1)
        case .secondary:
            return BrandColor.card.opacity(configuration.isPressed ? 0.7 : 1)
        case .text:
            return Color.clear
        }
    }

    private var stroke: Color {
        kind == .secondary ? BrandColor.primaryText : Color.clear
    }
}
