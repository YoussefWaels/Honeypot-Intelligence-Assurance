import { defineConfig } from '@playwright/test';

// Started by infrastructure/phase75/verify_web.py, which provides an isolated server and a temporary user.
export default defineConfig({
  testDir: 'e2e',
  testMatch: '*.spec.ts',
  testIgnore: process.env.HIA_TEST_LOOK ? undefined : 'screens.spec.ts',
  workers: 1,
  timeout: 45_000,
  reporter: 'list',
  outputDir: 'test-results',
  use: {
    baseURL: process.env.HIA_TEST_URL,
    channel: process.env.HIA_TEST_BROWSER ?? 'msedge',
    timezoneId: 'Africa/Cairo',
    locale: 'en-GB',
    trace: 'off',
    screenshot: 'off',
  },
});
