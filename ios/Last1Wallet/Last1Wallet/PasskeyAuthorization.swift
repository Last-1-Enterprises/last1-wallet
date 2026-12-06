import AuthenticationServices
import UIKit

/// Window AuthenticationServices should present onto.
/// iOS 26 deprecates `UIWindow()` / `ASPresentationAnchor()`. Prefer the
/// foreground scene's key window; otherwise mint `UIWindow(windowScene:)`.
@MainActor
func appPresentationAnchor() -> ASPresentationAnchor {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    let scene = scenes.first { $0.activationState == .foregroundActive }
        ?? scenes.first { $0.activationState == .foregroundInactive }
        ?? scenes.first
        ?? UIApplication.shared.openSessions.compactMap { $0.scene as? UIWindowScene }.first
    if let scene {
        if let window = scene.keyWindow ?? scene.windows.first(where: { $0.isKeyWindow }) {
            return window
        }
        return UIWindow(windowScene: scene)
    }
    // No scene is connected. A scene-less UIWindow() is deprecated in iOS 26,
    // and this method is only invoked while presenting, which requires a scene.
    preconditionFailure("AuthenticationServices needs a UIWindowScene")
}

func appPresentationAnchorOnMain() -> ASPresentationAnchor {
    if Thread.isMainThread {
        return MainActor.assumeIsolated { appPresentationAnchor() }
    }
    return DispatchQueue.main.sync {
        MainActor.assumeIsolated { appPresentationAnchor() }
    }
}
