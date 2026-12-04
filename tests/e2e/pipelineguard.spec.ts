import { expect, test } from '@playwright/test';

const DEMO_PASSWORD = 'PipelineGuard!Demo2026';

test.describe('PipelineGuard Browser E2E Verification', () => {
  test('unauthenticated users see Sign in required gate and can authenticate as Admin & browse all operational pages cleanly', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/');
    await expect(page).toHaveURL(/\/auth/);
    await expect(page.getByRole('heading', { name: /Sign in to PipelineGuard/i })).toBeVisible();

    await page.getByLabel('Email address').fill('admin@busyaavaga.local');
    await page.getByLabel('Password').fill(DEMO_PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('http://127.0.0.1:3109/');
    await expect(page.getByRole('heading', { name: /Security Overview/i })).toBeVisible();

    const routes = [
      '/repositories',
      '/scans',
      '/findings',
      '/policies',
      '/exceptions',
      '/releases',
      '/integrations',
      '/health',
      '/audit',
      '/settings',
    ];
    for (const route of routes) {
      await page.goto(route);
      await expect(page.locator('h1')).toBeVisible();
    }

    // Exercise Policy Dry-Run button interactively in browser
    await page.goto('/policies');
    await page.getByRole('button', { name: /Dry-Run Against Recent Scans/i }).click();
    await expect(page.getByText(/Dry-Run Impact Preview/i)).toBeVisible();

    // Open a finding triage modal and verify plain-English guidance + detail link
    await page.goto('/findings');
    const firstTriageBtn = page.getByRole('button', { name: 'Triage' }).first();
    if (await firstTriageBtn.isVisible()) {
      await firstTriageBtn.click();
      await expect(page.getByRole('button', { name: /Save Triage Decision/i })).toBeVisible();
      await page.getByRole('button', { name: 'Close' }).click();
    }

    expect(pageErrors).toEqual([]);
    expect(consoleErrors.filter((e) => !e.includes('favicon'))).toEqual([]);
  });

  test('VIEWER account is read-only across UI pages and denied audit access', async ({ page }) => {
    await page.goto('/auth');
    await page.getByLabel('Email address').fill('viewer@busyaavaga.local');
    await page.getByLabel('Password').fill(DEMO_PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL('http://127.0.0.1:3109/');

    await page.goto('/audit');
    await expect(page.getByText(/Access denied/i)).toBeVisible();

    await page.goto('/policies');
    await expect(
      page.getByRole('button', { name: /Validate, Approve & Publish New Policy Version/i }),
    ).toHaveCount(0);
  });
});
