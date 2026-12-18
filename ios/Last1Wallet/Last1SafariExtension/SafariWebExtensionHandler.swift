import Foundation
import SafariServices

/// Answers messages from the Safari extension's background script. Each
/// message carries the tab's host, set by the background script from the
/// tab's address, never from the page.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey] as? [String: Any] ?? [:]
        let box = ContextBox(context: context)
        let request = SafariRequest(message: message)
        Task {
            let reply = await SafariBridge.live.handle(request.message)
            let response = NSExtensionItem()
            response.userInfo = [SFExtensionMessageKey: reply]
            box.context.completeRequest(returningItems: [response], completionHandler: nil)
        }
    }
}

/// The extension context and message are used once, from one task.
private struct ContextBox: @unchecked Sendable {
    let context: NSExtensionContext
}

private struct SafariRequest: @unchecked Sendable {
    let message: [String: Any]
}
