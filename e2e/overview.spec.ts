import { expect, test } from '@playwright/test';

test.describe('AI Forge real-tenant end-to-end governance & cryptographic evidence journey', () => {
  test('fails closed for unauthenticated visitors and removes legacy demo API route', async ({
    page,
    request,
  }) => {
    const demoApiRes = await request.post('/api/demo/run-security-audit', {
      data: { fixture: 'sqli' },
    });
    expect(demoApiRes.status()).toBe(404);

    const overviewApiRes = await request.get('/api/overview');
    expect(overviewApiRes.status()).toBe(401);

    await page.goto('/');
    await expect(page).toHaveURL(/\/login/, { timeout: 15000 });
    await expect(page.getByRole('heading', { name: 'Entrar' })).toBeVisible();
  });

  test('provisions a real SaaS tenant, verifies empty reports, inspects agent/policies/scanner, seals real Gateway evidence, and verifies tamper detection & executive report', async ({
    page,
    request,
  }) => {
    // 1. Register a brand-new Self-Serve SaaS organization (zero demo accounts)
    await page.goto('/login');
    await page.getByRole('button', { name: /Criar Empresa \(Self-Serve SaaS\)/i }).click();
    const uniqueEmail = `nuno.${Date.now()}@nordic-sec.pt`;
    await page.locator('input[name="fullName"]').fill('Nuno Ferreira');
    await page.locator('input[name="organizationName"]').fill('Nordic Cloud Security');
    await page.locator('input[name="registerEmail"]').fill(uniqueEmail);
    await page.locator('input[name="registerPassword"]').fill('RealTenant!2026');
    await page.getByRole('button', { name: /Criar Empresa & Entrar/i }).click();

    await expect(page).toHaveURL('/', { timeout: 15000 });
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible({ timeout: 15000 });
    await expect(page.getByRole('button', { name: /Run Live Security Audit/i })).toBeVisible();
    await expect(
      page.getByRole('heading', { name: /Narrativa de Confiança \(5-Second Verification Chain\)/i })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', {
        name: /Postura de Segurança Integral & Remediação Ativa \(REM-01 a REM-06\)/i,
      })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', {
        name: /Trilha de Auditoria Imutável Encadeada \(SHA-256 Hash Chain · REM-06\)/i,
      })
    ).toBeVisible();

    const overviewText = await page.locator('body').innerText();
    expect(overviewText).not.toContain('WGF Enterprise Security');
    expect(overviewText).not.toContain('org_demo_wgf');

    // 2. Verify /reports starts cleanly empty (zero auto-seeded fake runs)
    await page.goto('/reports');
    await expect(
      page.getByRole('heading', { name: /Executive AI Security & Governance Certificate/i })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { name: /Ainda não existem execuções auditadas neste tenant/i })
    ).toBeVisible({ timeout: 15000 });

    // 3. Navigate to /agents -> open this tenant's real provisioned agent and verify all 8 tabs
    await page.goto('/agents');
    await expect(page.getByRole('heading', { name: 'Agents' })).toBeVisible();
    const agentLink = page.getByRole('link', { name: 'Security PR Auditor' }).first();
    await expect(agentLink).toBeVisible({ timeout: 15000 });
    const agentHref = await agentLink.getAttribute('href');
    expect(agentHref).toBeTruthy();
    expect(agentHref).not.toBe('/agents/agent_security_pr_auditor');
    await agentLink.click();

    await expect(
      page.getByRole('heading', { name: 'Security PR Auditor', exact: true })
    ).toBeVisible({ timeout: 15000 });
    for (const tabName of [
      'Overview',
      'Manifest',
      'Releases',
      'Evals',
      'Capabilities',
      'Policies',
      'Runs',
      'Evidence',
    ]) {
      await expect(page.getByRole('tab', { name: new RegExp(`^${tabName}`, 'i') })).toBeVisible();
    }

    // 4. Open this tenant's real Manifest Editor and test adversarial preset validation
    await page.goto(`${agentHref}/manifest`);
    await expect(page.getByRole('heading', { name: /Manifest editor/i })).toBeVisible();
    await page.getByRole('button', { name: /Load Adversarial Candidate/i }).click();
    await expect(page.getByText(/CRITICAL/i).first()).toBeVisible();

    // 5. Navigate to Policy Center and run 9-rule PEP verification suite
    await page.goto('/policies');
    await expect(page.getByRole('heading', { name: 'Policy Center' })).toBeVisible();
    await page.getByRole('button', { name: /Run 9-Rule Verification Suite/i }).click();
    await expect(page.getByText(/9\/9 PASSED/i)).toBeVisible();

    // 6. Navigate to Approvals and verify HITL gate page
    await page.goto('/approvals');
    await expect(page.getByRole('heading', { name: 'Approvals' })).toBeVisible();

    // 7. Navigate to Live Scanner and verify SSRF protection
    await page.goto('/scanner');
    await expect(
      page.getByRole('heading', { name: /Live Scanner, Search & Safe Browser/i })
    ).toBeVisible();
    await page.getByRole('tab', { name: /Governed SSRF-Protected Browser/i }).click();
    await page.getByRole('button', { name: /Test SSRF Block/i }).click();
    await expect(page.getByText(/ssrf_private_host_blocked/i)).toBeVisible();

    // 8. Navigate to Settings, verify panels & generate a real Gateway API Key
    await page.goto('/settings');
    await expect(
      page.getByRole('heading', {
        name: /SaaS Workspace, BYOK Vault & Universal Agent Gateway/i,
      })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', {
        name: /Stripe Subscription Checkout & Signed Webhook Billing/i,
      })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { name: /Team & RBAC Access Control/i })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { name: /Official SDKs.*GitHub Webhooks/i })
    ).toBeVisible();

    await page.getByRole('button', { name: /Generate API Key/i }).click();
    const rawKeyLocator = page.getByText(/aiforge_live_[A-Za-z0-9_-]+/).first();
    await expect(rawKeyLocator).toBeVisible({ timeout: 15000 });
    const rawKeyText = (await rawKeyLocator.innerText()).match(/aiforge_live_[A-Za-z0-9_-]+/)?.[0];
    expect(rawKeyText).toBeTruthy();

    // 9. Seal a real governed run via Universal Agent Gateway using the tenant's real API key
    const sealRes = await request.post('/api/v1/gateway/evidence', {
      headers: {
        Authorization: `Bearer ${rawKeyText}`,
        'Content-Type': 'application/json',
      },
      data: {
        externalRunId: `ext_e2e_${Date.now()}`,
        status: 'succeeded',
        policyDecisions: [
          {
            action: 'pull-request:read',
            resource: 'nordic-cloud/core-api',
            decision: 'allow',
            reasonCode: 'read_within_contract',
          },
        ],
        toolCalls: [
          {
            capability: 'github-pr-reader',
            action: 'pull-request:read',
            status: 'succeeded',
            latencyMs: 38,
            costUsd: 0.001,
          },
        ],
        cost: { totalUsd: 0.001, inputTokens: 320, outputTokens: 140 },
      },
    });
    expect(sealRes.status()).toBe(200);

    // 10. Verify SHA-256 tamper detection in Evidence Explorer on the real sealed bundle
    await page.goto('/evidence');
    await expect(page.getByRole('heading', { name: 'Evidence Explorer' })).toBeVisible();
    const tamperBtn = page.getByRole('button', { name: /Simulate Tampering/i });
    await expect(tamperBtn).toBeEnabled({ timeout: 15000 });
    await tamperBtn.click();
    await expect(page.getByText(/TAMPERED OR INVALID EVIDENCE BUNDLE/i)).toBeVisible();

    // 11. Verify Executive Audit Report now reflects the tenant's real sealed run
    await page.goto('/reports');
    await expect(page.getByText(/8 \/ 8 Controls Verified/i)).toBeVisible({ timeout: 15000 });
    await expect(page.getByText('Nordic Cloud Security')).toBeVisible();
  });
});
