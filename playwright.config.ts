import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 60_000,
  retries: 0,
  use: {
    baseURL: 'http://127.0.0.1:3109',
    channel: 'chrome',
    headless: true,
    trace: 'off',
  },
  webServer: {
    command: 'node ../../node_modules/next/dist/bin/next start -p 3109',
    cwd: './apps/web',
    port: 3109,
    reuseExistingServer: false,
    timeout: 60_000,
    env: {
      ...process.env,
      PORT: '3109',
      BETTER_AUTH_URL: 'http://127.0.0.1:3109',
      NEXT_PUBLIC_APP_URL: 'http://127.0.0.1:3109',
    },
  },
});
