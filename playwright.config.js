import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests/system",
  timeout: 40000,
  workers: 4,
  fullyParallel: true,
  reporter: "list",
  use: {
    baseURL: process.env.AMN_URL || "http://localhost:3000",
    headless: true,
  },
});
