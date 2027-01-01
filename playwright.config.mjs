import { createServer } from "node:net";
import { defineConfig, devices } from "@playwright/test";

// Two CI jobs can run on one machine, so a fixed port can be taken. The first
// process picks a free one; the server and the test workers get it from PORT.
const { PORT: given } = process.env;
const port = given || await new Promise((resolve, reject) => {
  const probe = createServer().once("error", reject).listen(0, "127.0.0.1", () => {
    const { port } = probe.address();
    probe.close(() => resolve(String(port)));
  });
});
Object.assign(process.env, { PORT: port });
const origin = `http://127.0.0.1:${port}`;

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
    url: `${origin}/browser/index.html`,
    reuseExistingServer: false,
  },
  use: { baseURL: origin },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
  ],
});
