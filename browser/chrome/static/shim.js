// The content script is shared with the Safari extension, which uses `browser`.
globalThis.browser = globalThis.browser || chrome;
// The wallet is on the person's iPhone, not in this browser.
globalThis.last1ViaPhone = true;
