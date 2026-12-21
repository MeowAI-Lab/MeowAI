import { existsSync } from "node:fs";
import { defineConfig, devices } from "@playwright/test";

const SYSTEM_CHROME_MAC = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const useSystemChrome =
  !process.env.CI &&
  !process.env.PLAYWRIGHT_BROWSERS_PATH &&
  existsSync(SYSTEM_CHROME_MAC);

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 30_000,
  retries: 0,
  fullyParallel: false,
  use: {
    baseURL: "http://127.0.0.1:3000",
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        ...(useSystemChrome ? { channel: "chrome" as const } : {}),
      },
    },
  ],
  webServer: [
    {
      command: "node sandbox-proxy/server.mjs",
      url: "http://127.0.0.1:3001/healthz",
      reuseExistingServer: true,
      timeout: 15_000,
    },
    {
      command: "npm run dev",
      url: "http://127.0.0.1:3000/api/ops/health",
      reuseExistingServer: true,
      timeout: 30_000,
    },
  ],
});
