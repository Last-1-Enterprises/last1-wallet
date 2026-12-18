import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: [
    "ts/packages/core/browser/**/*.spec.mjs",
    "ios/Last1Wallet/Last1SafariExtension/tests/**/*.spec.mjs",
    "browser/chrome/test/**/*.spec.mjs",
  ],
  fullyParallel: false,
  forbidOnly: true,
  retries: 0,
  timeout: 30_000,
  webServer: {
    command: "node scripts/static-server.mjs",
    url: "http://127.0.0.1:47321/browser/index.html",
    reuseExistingServer: false,
  },
  use: { baseURL: "http://127.0.0.1:47321" },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
  ],
});
