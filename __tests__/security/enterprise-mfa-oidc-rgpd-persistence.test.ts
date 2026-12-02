import * as fs from 'node:fs';
import * as path from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  buildOtpAuthUri,
  decodeBase32,
  encodeBase32,
  generateTotpCode,
  generateTotpSecret,
  verifyTotpCode,
} from '../../src/lib/auth/totp';
import {
  authenticateRegisteredUser,
  authenticateRegisteredUserAsync,
  beginUserMfaSetup,
  changeUserPassword,
  deleteUserAccountRgpd,
  disableUserMfa,
  exportUserRgpdData,
  inviteOrganizationMember,
  registerOrganizationAndAdminUser,
  resetTenantUserStoreForTests,
  resolveOrProvisionOidcUser,
  verifyAndEnableUserMfa,
} from '../../src/lib/auth/users';
import { buildAuthProviders, isOidcConfigured } from '../../src/lib/auth/config';
import {
  claimWebhookEventAsync,
  resetWebhookEventReplayCacheForTests,
} from '../../src/lib/billing/stripe';
import { resetMemoryStore } from '../../src/lib/store';
import { resetVaultForTests } from '../../src/lib/security/vault';
import { generateExecutiveAuditReportService } from '../../src/lib/services/platform';
import type { AuthContext } from '../../src/lib/auth/rbac';

describe('Enterprise MFA, OIDC SSO, RGPD Account Controls & Persistence Schema', () => {
  beforeEach(() => {
    resetMemoryStore();
    resetTenantUserStoreForTests();
    resetVaultForTests();
    resetWebhookEventReplayCacheForTests();
    delete process.env.OIDC_ISSUER;
    delete process.env.OIDC_CLIENT_ID;
    delete process.env.OIDC_CLIENT_SECRET;
    delete process.env.OIDC_AUTO_PROVISION;
    delete process.env.OIDC_DEFAULT_ORG_ID;
  });

  it('implements RFC 6238 TOTP generation, Base32 round-trip, otpauth URI, and ±1 window verification', () => {
    const raw = Buffer.from('12345678901234567890', 'ascii');
    const b32 = encodeBase32(raw);
    expect(b32).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    expect(decodeBase32(b32).toString('ascii')).toBe('12345678901234567890');

    const secret = generateTotpSecret();
    expect(secret.length).toBeGreaterThanOrEqual(24);
    const uri = buildOtpAuthUri({ secret, email: 'ciso@empresa.pt' });
    expect(uri).toContain('otpauth://totp/AI%20Forge:ciso%40empresa.pt');
    expect(uri).toContain(`secret=${secret}`);

    const nowMs = 1_700_000_000_000;
    const currentCode = generateTotpCode(secret, nowMs);
    const prevStepCode = generateTotpCode(secret, nowMs - 30_000);
    const nextStepCode = generateTotpCode(secret, nowMs + 30_000);
    const farStepCode = generateTotpCode(secret, nowMs + 120_000);

    expect(verifyTotpCode(secret, currentCode, { timestampMs: nowMs })).toBe(true);
    expect(verifyTotpCode(secret, prevStepCode, { timestampMs: nowMs })).toBe(true);
    expect(verifyTotpCode(secret, nextStepCode, { timestampMs: nowMs })).toBe(true);
    expect(verifyTotpCode(secret, farStepCode, { timestampMs: nowMs })).toBe(false);
    expect(verifyTotpCode(secret, '00000x', { timestampMs: nowMs })).toBe(false);
  });

  it('enforces TOTP MFA enrollment, login challenge (mfa_required/invalid_mfa_code), and password+code disable', async () => {
    const reg = await registerOrganizationAndAdminUser({
      name: 'Helena Costa',
      email: 'helena@fintech.pt',
      password: 'InitialPassword!2026',
      organizationName: 'Fintech Portugal S.A.',
    });

    const setup = await beginUserMfaSetup(reg.user.id);
    expect(setup.mfaEnabled).toBe(false);
    expect(setup.otpauthUri).toContain('otpauth://totp/');

    await expect(
      verifyAndEnableUserMfa({ userId: reg.user.id, code: '000000' })
    ).rejects.toThrow('invalid_mfa_code');

    const validCode = generateTotpCode(setup.secret);
    const enabled = await verifyAndEnableUserMfa({ userId: reg.user.id, code: validCode });
    expect(enabled.mfaEnabled).toBe(true);

    // Wrong password returns null rather than leaking MFA state
    expect(authenticateRegisteredUser('helena@fintech.pt', 'wrong-password')).toBeNull();

    // Correct password without TOTP raises mfa_required
    await expect(
      authenticateRegisteredUserAsync('helena@fintech.pt', 'InitialPassword!2026')
    ).rejects.toThrow('mfa_required');

    // Correct password with wrong TOTP raises invalid_mfa_code
    await expect(
      authenticateRegisteredUserAsync('helena@fintech.pt', 'InitialPassword!2026', '999999')
    ).rejects.toThrow('invalid_mfa_code');

    // Correct password + valid TOTP succeeds
    const authed = await authenticateRegisteredUserAsync(
      'helena@fintech.pt',
      'InitialPassword!2026',
      generateTotpCode(setup.secret)
    );
    expect(authed?.email).toBe('helena@fintech.pt');
    expect(authed?.mfaEnabled).toBe(true);

    // Disable requires valid password and code, and rotates tokenVersion
    await expect(
      disableUserMfa({
        userId: reg.user.id,
        currentPassword: 'wrong',
        code: generateTotpCode(setup.secret),
      })
    ).rejects.toThrow('password_current_invalid');

    const disabled = await disableUserMfa({
      userId: reg.user.id,
      currentPassword: 'InitialPassword!2026',
      code: generateTotpCode(setup.secret),
    });
    expect(disabled.mfaEnabled).toBe(false);

    const postDisable = await authenticateRegisteredUserAsync(
      'helena@fintech.pt',
      'InitialPassword!2026'
    );
    expect(postDisable?.tokenVersion).toBeGreaterThanOrEqual(2);
    expect(postDisable?.mfaEnabled).toBe(false);
  });

  it('rotates password with new salt and increments tokenVersion to invalidate older JWTs', async () => {
    const reg = await registerOrganizationAndAdminUser({
      name: 'Joao Silva',
      email: 'joao@banco.pt',
      password: 'OldPassword!2026',
      organizationName: 'Banco Atlântico',
    });

    await expect(
      changeUserPassword({
        userId: reg.user.id,
        currentPassword: 'wrong',
        newPassword: 'NewPassword!2026',
      })
    ).rejects.toThrow('password_current_invalid');

    await expect(
      changeUserPassword({
        userId: reg.user.id,
        currentPassword: 'OldPassword!2026',
        newPassword: 'OldPassword!2026',
      })
    ).rejects.toThrow('new_password_must_differ');

    const res = await changeUserPassword({
      userId: reg.user.id,
      currentPassword: 'OldPassword!2026',
      newPassword: 'RotatedPassword!2026',
    });
    expect(res.tokenVersion).toBe(2);
    expect(authenticateRegisteredUser('joao@banco.pt', 'OldPassword!2026')).toBeNull();
    const ok = authenticateRegisteredUser('joao@banco.pt', 'RotatedPassword!2026');
    expect(ok?.tokenVersion).toBe(2);
  });

  it('configures real OIDC SSO provider when OIDC_* vars exist and resolves/provisions OIDC identities safely', async () => {
    expect(isOidcConfigured()).toBe(false);
    expect(buildAuthProviders().length).toBe(1);

    process.env.OIDC_ISSUER = 'https://login.example.com';
    process.env.OIDC_CLIENT_ID = 'client-123';
    process.env.OIDC_CLIENT_SECRET = 'secret-456';
    expect(isOidcConfigured()).toBe(true);
    const providers = buildAuthProviders();
    expect(providers.length).toBe(2);
    expect(providers[1].id).toBe('oidc');

    // Reject unknown OIDC user when OIDC_AUTO_PROVISION != 1 (fail-closed)
    const denied = await resolveOrProvisionOidcUser({
      email: 'stranger@corp.pt',
      name: 'Stranger',
      oidcSubject: 'sub-001',
    });
    expect(denied).toBeNull();

    // Auto-provision without explicit OIDC_DEFAULT_ORG_ID fails closed (no demo org fallback)
    process.env.OIDC_AUTO_PROVISION = '1';
    const noOrgDenied = await resolveOrProvisionOidcUser({
      email: 'sso.user@corp.pt',
      name: 'SSO User',
      oidcSubject: 'sub-002',
    });
    expect(noOrgDenied).toBeNull();

    // Auto-provision when explicitly enabled with OIDC_DEFAULT_ORG_ID, always as least-privilege viewer
    process.env.OIDC_DEFAULT_ORG_ID = 'org_demo_wgf';
    const provisioned = await resolveOrProvisionOidcUser({
      email: 'sso.user@corp.pt',
      name: 'SSO User',
      oidcSubject: 'sub-002',
    });
    expect(provisioned?.role).toBe('viewer');
    expect(provisioned?.oidcSubject).toBe('sub-002');
  });

  it('exports sanitized RGPD personal data and enforces last-admin + org deletion safeguards', async () => {
    const reg = await registerOrganizationAndAdminUser({
      name: 'Maria Santos',
      email: 'maria@rgpd.pt',
      password: 'AdminPass!2026',
      organizationName: 'RGPD Cloud Org',
    });

    const member = await inviteOrganizationMember({
      organizationId: reg.organization.id,
      organizationName: reg.organization.name,
      invitedByUserId: reg.user.id,
      email: 'analyst@rgpd.pt',
      name: 'Analyst User',
      role: 'operator',
      temporaryPassword: 'AnalystPass!2026',
    });

    const adminCtx: AuthContext = {
      userId: reg.user.id,
      email: reg.user.email,
      organizationId: reg.organization.id,
      workspaceIds: [reg.workspaceId],
      role: 'admin',
    };
    const memberCtx: AuthContext = {
      userId: member.id,
      email: member.email,
      organizationId: reg.organization.id,
      workspaceIds: [reg.workspaceId],
      role: 'operator',
    };

    const exportJson = await exportUserRgpdData(adminCtx);
    const serialized = JSON.stringify(exportJson);
    expect(exportJson.organization?.id).toBe(reg.organization.id);
    expect(exportJson.workspaces.length).toBeGreaterThanOrEqual(1);
    expect(serialized).not.toContain('passwordHashHex');
    expect(serialized).not.toContain('saltHex');
    expect(serialized).not.toContain('mfaSecretEncrypted');

    // Non-admin member cannot delete entire org
    await expect(
      deleteUserAccountRgpd({
        ctx: memberCtx,
        currentPassword: 'AnalystPass!2026',
        deleteOrganization: true,
      })
    ).rejects.toThrow('Forbidden');

    // Member self-erasure succeeds
    const memberDeleted = await deleteUserAccountRgpd({
      ctx: memberCtx,
      currentPassword: 'AnalystPass!2026',
    });
    expect(memberDeleted).toEqual({ deleted: true, organizationDeleted: false });
    expect(authenticateRegisteredUser('analyst@rgpd.pt', 'AnalystPass!2026')).toBeNull();

    // Sole admin cannot erase own account without explicit deleteOrganization: true
    await expect(
      deleteUserAccountRgpd({
        ctx: adminCtx,
        currentPassword: 'AdminPass!2026',
        deleteOrganization: false,
      })
    ).rejects.toThrow('cannot_delete_sole_admin_without_org_deletion');

    // Full organization deletion cleans up user + tenant
    const orgDeleted = await deleteUserAccountRgpd({
      ctx: adminCtx,
      currentPassword: 'AdminPass!2026',
      deleteOrganization: true,
    });
    expect(orgDeleted).toEqual({ deleted: true, organizationDeleted: true });
    expect(authenticateRegisteredUser('maria@rgpd.pt', 'AdminPass!2026')).toBeNull();
  });

  it('deduplicates Stripe and GitHub webhooks atomically via claimWebhookEventAsync', async () => {
    expect(await claimWebhookEventAsync('stripe', 'evt_test_1', 'org_demo_wgf')).toBe(true);
    expect(await claimWebhookEventAsync('stripe', 'evt_test_1', 'org_demo_wgf')).toBe(false);
    expect(await claimWebhookEventAsync('github', 'deliv_1', 'org_demo_wgf')).toBe(true);
    expect(await claimWebhookEventAsync('github', 'deliv_1', 'org_demo_wgf')).toBe(false);
  });

  it('verifies PostgreSQL schema models, RLS SQL policies, and active PrismaStore RLS wiring', () => {
    const schema = fs.readFileSync(
      path.join(process.cwd(), 'prisma', 'schema.prisma'),
      'utf8'
    );
    for (const modelName of [
      'TenantUser',
      'TenantVaultConfig',
      'GatewayApiKey',
      'ProcessedWebhookEvent',
      'RateLimitEntry',
    ]) {
      expect(schema).toContain(`model ${modelName}`);
    }

    const rlsSql = fs.readFileSync(
      path.join(
        process.cwd(),
        'prisma',
        'migrations',
        '20261130_saas_auth_vault_persistence',
        'migration.sql'
      ),
      'utf8'
    );
    expect(rlsSql).toContain('ALTER TABLE "TenantUser" FORCE ROW LEVEL SECURITY');
    expect(rlsSql).toContain('ALTER TABLE "TenantVaultConfig" FORCE ROW LEVEL SECURITY');
    expect(rlsSql).toContain('ALTER TABLE "GatewayApiKey" FORCE ROW LEVEL SECURITY');
    expect(rlsSql).toContain('ALTER TABLE "ProcessedWebhookEvent" FORCE ROW LEVEL SECURITY');

    const prismaStoreSrc = fs.readFileSync(
      path.join(process.cwd(), 'src', 'lib', 'store', 'prisma-store.ts'),
      'utf8'
    );
    expect(prismaStoreSrc).toContain('withTenantRls');
    expect(prismaStoreSrc).toContain('withSystemAuthRls');
  });

  it('eliminates demo users, demo API endpoint, and fake auto-seeded reports from production code', async () => {
    const reg = await registerOrganizationAndAdminUser({
      name: 'Sofia Almeida',
      email: 'sofia@clean-tenant.pt',
      password: 'CleanTenant!2026',
      organizationName: 'Clean Tenant Lda',
    });

    const tenantCtx: AuthContext = {
      userId: reg.user.id,
      email: reg.user.email,
      organizationId: reg.organization.id,
      workspaceIds: [reg.workspaceId],
      role: 'admin',
    };

    const reportRes = await generateExecutiveAuditReportService(tenantCtx, 'latest');
    expect(reportRes.report).toBeNull();
    expect(reportRes.availableRuns).toEqual([]);
    expect(reportRes.empty).toBe(true);

    const demoRoutePath = path.join(
      process.cwd(),
      'src',
      'app',
      'api',
      'demo',
      'run-security-audit',
      'route.ts'
    );
    expect(fs.existsSync(demoRoutePath)).toBe(false);

    const authConfigSrc = fs.readFileSync(
      path.join(process.cwd(), 'src', 'lib', 'auth', 'config.ts'),
      'utf8'
    );
    expect(authConfigSrc).not.toContain('DEMO_USERS');
    expect(authConfigSrc).not.toContain('@demo.local');
  });
});
