// The content script is shared with the Safari extension, which uses `browser`.
globalThis.browser = globalThis.browser || chrome;
