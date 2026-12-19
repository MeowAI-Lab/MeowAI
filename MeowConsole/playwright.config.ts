import { defineConfig, devices } from "@playwright/test";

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
      use: { ...devices["Desktop Chrome"] },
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
      command: "npm run start",
      url: "http://127.0.0.1:3000/api/ops/health",
      reuseExistingServer: true,
      timeout: 30_000,
    },
  ],
});
