import { expect, test } from '@playwright/test';

test.describe('login page', () => {
  test('renders enterprise login form without pre-filled demo credentials', async ({ page }) => {
    await page.goto('/login');
    await expect(page.getByRole('heading', { name: 'Entrar' })).toBeVisible();
    await expect(page.locator('.hero-3d-stage')).toBeVisible();
    await expect(page.locator('input[name="email"]')).toHaveValue('');
    await expect(page.getByText(/KDF scrypt/i).first()).toBeVisible();
  });

  test('rejects invalid credentials', async ({ page }) => {
    await page.goto('/login');
    await page.locator('input[name="email"]').fill('ciso@wgf.security');
    await page.locator('input[name="password"]').fill('wrong-password');
    await page.getByRole('button', { name: 'Entrar' }).click();
    await expect(page.locator('.login-error')).toContainText(/incorrectos|inválidas/i, {
      timeout: 15000,
    });
    await expect(page).toHaveURL(/\/login/);
  });

  test('signs in with enterprise CISO account and lands on overview', async ({ page }) => {
    await page.goto('/login');
    await page.locator('input[name="email"]').fill('ciso@wgf.security');
    await page.locator('input[name="password"]').fill('WgfSec!2026');
    await page.getByRole('button', { name: 'Entrar' }).click();
    await expect(page).toHaveURL('/', { timeout: 15000 });
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible({ timeout: 15000 });
  });

  test('registers a new Self-Serve SaaS organization and logs in', async ({ page }) => {
    await page.goto('/login');
    await page.getByRole('button', { name: /Criar Empresa \(Self-Serve SaaS\)/i }).click();
    await expect(page.getByRole('heading', { name: /Registar Organização SaaS/i })).toBeVisible();
    const hasOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1
    );
    expect(hasOverflow).toBe(false);
    const panelBox = await page.locator('.login-panel').boundingBox();
    const calloutBox = await page.locator('.login-plan-callout').first().boundingBox();
    expect(panelBox).not.toBeNull();
    expect(calloutBox).not.toBeNull();
    if (panelBox && calloutBox) {
      expect(calloutBox.x + calloutBox.width).toBeLessThanOrEqual(
        panelBox.x + panelBox.width + 1
      );
    }
    const uniqueEmail = `ciso.${Date.now()}@fintech-europa.pt`;
    await page.locator('input[name="fullName"]').fill('Helena Costa (CISO)');
    await page.locator('input[name="organizationName"]').fill('Fintech Europa S.A.');
    await page.locator('input[name="registerEmail"]').fill(uniqueEmail);
    await page.locator('input[name="registerPassword"]').fill('StrongPass!2026');
    await page.getByRole('button', { name: /Criar Empresa & Entrar/i }).click();
    await expect(page).toHaveURL('/', { timeout: 15000 });
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  });
});
