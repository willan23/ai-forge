import * as fs from 'node:fs';
import * as path from 'node:path';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { Prisma } from '@prisma/client';
import type { AuthContext, Role } from './rbac';
import { getStore } from '../store';
import {
  decryptSecretAes256Gcm,
  deleteTenantVaultDataAsync,
  encryptSecretAes256Gcm,
  updateTenantSaasConfigAsync,
  type EncryptedSecretBlob,
} from '../security/vault';
import {
  isPrismaPersistenceActive,
  withSystemAuthRls,
  withTenantRls,
} from '../db';
import {
  buildOtpAuthUri,
  generateTotpSecret,
  verifyTotpCode,
} from './totp';

export interface TenantUserRecord {
  id: string;
  email: string;
  name: string;
  role: Role;
  organizationId: string;
  organizationName: string;
  saltHex: string;
  passwordHashHex: string;
  tokenVersion: number;
  mfaEnabled?: boolean;
  mfaSecretEncrypted?: EncryptedSecretBlob | null;
  mfaPendingSecretEncrypted?: EncryptedSecretBlob | null;
  oidcSubject?: string | null;
  status: 'active' | 'invited' | 'revoked';
  createdAt: string;
  lastLoginAt: string | null;
}

export type PublicTeamMember = Omit<
  TenantUserRecord,
  'saltHex' | 'passwordHashHex' | 'mfaSecretEncrypted' | 'mfaPendingSecretEncrypted'
> & {
  mfaEnabled: boolean;
};

const globalUsers = globalThis as unknown as {
  __aiForgeTenantUsers?: Map<string, TenantUserRecord>;
};

function getUsersFilePath(): string {
  const baseDir = process.env.AI_FORGE_DATA_DIR ?? path.join(process.cwd(), '.data');
  return path.join(baseDir, 'users', 'tenant-users.json');
}

function hashWithSalt(password: string, saltHex: string): string {
  return scryptSync(password, Buffer.from(saltHex, 'hex'), 64).toString('hex');
}

function verifyWithSalt(candidatePassword: string, saltHex: string, expectedHashHex: string): boolean {
  try {
    const candidateBuf = scryptSync(candidatePassword, Buffer.from(saltHex, 'hex'), 64);
    const expectedBuf = Buffer.from(expectedHashHex, 'hex');
    if (candidateBuf.length !== expectedBuf.length) return false;
    return timingSafeEqual(candidateBuf, expectedBuf);
  } catch {
    return false;
  }
}

function createDefaultOrgMembers(): TenantUserRecord[] {
  const now = '2026-01-01T00:00:00.000Z';
  const adminSalt = Buffer.from('ai-forge-seed-salt-admin-v1').toString('hex');
  const opSalt = Buffer.from('ai-forge-seed-salt-operator-v1').toString('hex');
  const audSalt = Buffer.from('ai-forge-seed-salt-auditor-v1').toString('hex');
  const adminPass = process.env.AI_FORGE_ADMIN_PASSWORD ?? 'WgfSec!2026';
  const opPass = process.env.AI_FORGE_OPERATOR_PASSWORD ?? 'WgfOps!2026';
  const audPass = process.env.AI_FORGE_AUDITOR_PASSWORD ?? 'WgfAudit!2026';
  return [
    {
      id: 'user_admin_demo',
      email: 'ciso@wgf.security',
      name: 'Enterprise CISO (Admin)',
      role: 'admin',
      organizationId: 'org_demo_wgf',
      organizationName: 'WGF Enterprise Security',
      saltHex: adminSalt,
      passwordHashHex: hashWithSalt(adminPass, adminSalt),
      tokenVersion: 1,
      mfaEnabled: false,
      mfaSecretEncrypted: null,
      mfaPendingSecretEncrypted: null,
      oidcSubject: null,
      status: 'active',
      createdAt: now,
      lastLoginAt: now,
    },
    {
      id: 'user_operator_demo',
      email: 'secops@wgf.security',
      name: 'SecOps Lead (Operator)',
      role: 'operator',
      organizationId: 'org_demo_wgf',
      organizationName: 'WGF Enterprise Security',
      saltHex: opSalt,
      passwordHashHex: hashWithSalt(opPass, opSalt),
      tokenVersion: 1,
      mfaEnabled: false,
      mfaSecretEncrypted: null,
      mfaPendingSecretEncrypted: null,
      oidcSubject: null,
      status: 'active',
      createdAt: now,
      lastLoginAt: null,
    },
    {
      id: 'user_auditor_demo',
      email: 'auditor@wgf.security',
      name: 'External Compliance Auditor',
      role: 'auditor',
      organizationId: 'org_demo_wgf',
      organizationName: 'WGF Enterprise Security',
      saltHex: audSalt,
      passwordHashHex: hashWithSalt(audPass, audSalt),
      tokenVersion: 1,
      mfaEnabled: false,
      mfaSecretEncrypted: null,
      mfaPendingSecretEncrypted: null,
      oidcSubject: null,
      status: 'active',
      createdAt: now,
      lastLoginAt: null,
    },
  ];
}

function loadUsersMap(): Map<string, TenantUserRecord> {
  if (globalUsers.__aiForgeTenantUsers) {
    return globalUsers.__aiForgeTenantUsers;
  }
  const map = new Map<string, TenantUserRecord>();
  if (process.env.VITEST) {
    for (const seed of createDefaultOrgMembers()) {
      map.set(seed.email.toLowerCase(), seed);
    }
  }

  if (!process.env.VITEST) {
    try {
      const file = getUsersFilePath();
      if (fs.existsSync(file)) {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as TenantUserRecord[];
        if (Array.isArray(parsed)) {
          for (const u of parsed) {
            const em = u?.email?.toLowerCase();
            if (
              em &&
              u.organizationId !== 'org_demo_wgf' &&
              !em.endsWith('@wgf.security') &&
              !em.endsWith('@demo.local')
            ) {
              map.set(em, u);
            }
          }
        }
      }
    } catch {
      // Ignore read failure in ephemeral environments
    }
  }

  globalUsers.__aiForgeTenantUsers = map;
  return map;
}

function saveUsersMap(): void {
  if (process.env.VITEST) return;
  try {
    const map = loadUsersMap();
    const file = getUsersFilePath();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify([...map.values()], null, 2), 'utf8');
    fs.renameSync(tmp, file);
  } catch {
    // Ignore write failure
  }
}

export function resetTenantUserStoreForTests(): void {
  globalUsers.__aiForgeTenantUsers = undefined;
}

function toPublicMember(u: TenantUserRecord): PublicTeamMember {
  return {
    id: u.id,
    email: u.email,
    name: u.name,
    role: u.role,
    organizationId: u.organizationId,
    organizationName: u.organizationName,
    tokenVersion: u.tokenVersion ?? 1,
    mfaEnabled: Boolean(u.mfaEnabled),
    oidcSubject: u.oidcSubject ?? null,
    status: u.status,
    createdAt: u.createdAt,
    lastLoginAt: u.lastLoginAt,
  };
}

function slugifyOrganization(name: string): string {
  const cleaned = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  return cleaned || 'tenant-org';
}

function mapPrismaUser(row: {
  id: string;
  email: string;
  name: string;
  role: string;
  organizationId: string;
  organizationName: string;
  saltHex: string;
  passwordHashHex: string;
  tokenVersion: number;
  mfaEnabled: boolean;
  mfaSecretJson: Prisma.JsonValue | null;
  mfaPendingSecretJson: Prisma.JsonValue | null;
  oidcSubject: string | null;
  status: string;
  createdAt: Date;
  lastLoginAt: Date | null;
}): TenantUserRecord {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role as Role,
    organizationId: row.organizationId,
    organizationName: row.organizationName,
    saltHex: row.saltHex,
    passwordHashHex: row.passwordHashHex,
    tokenVersion: row.tokenVersion,
    mfaEnabled: row.mfaEnabled,
    mfaSecretEncrypted: (row.mfaSecretJson as unknown as EncryptedSecretBlob | null) ?? null,
    mfaPendingSecretEncrypted:
      (row.mfaPendingSecretJson as unknown as EncryptedSecretBlob | null) ?? null,
    oidcSubject: row.oidcSubject,
    status: row.status as TenantUserRecord['status'],
    createdAt: row.createdAt.toISOString(),
    lastLoginAt: row.lastLoginAt?.toISOString() ?? null,
  };
}

function toNullableJson(
  value: EncryptedSecretBlob | null | undefined
): Prisma.InputJsonValue | Prisma.NullableJsonNullValueInput {
  if (!value) return Prisma.DbNull;
  return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonValue;
}

async function persistUserToPrisma(record: TenantUserRecord): Promise<void> {
  if (!isPrismaPersistenceActive()) return;
  try {
    await withTenantRls(record.organizationId, async (tx) => {
      const orgExists = await tx.organization.findUnique({
        where: { id: record.organizationId },
      });
      if (!orgExists) return;
      await tx.tenantUser.upsert({
        where: { id: record.id },
        update: {
          email: record.email,
          name: record.name,
          role: record.role,
          organizationName: record.organizationName,
          saltHex: record.saltHex,
          passwordHashHex: record.passwordHashHex,
          tokenVersion: record.tokenVersion,
          mfaEnabled: Boolean(record.mfaEnabled),
          mfaSecretJson: toNullableJson(record.mfaSecretEncrypted),
          mfaPendingSecretJson: toNullableJson(record.mfaPendingSecretEncrypted),
          oidcSubject: record.oidcSubject ?? null,
          status: record.status,
          lastLoginAt: record.lastLoginAt ? new Date(record.lastLoginAt) : null,
        },
        create: {
          id: record.id,
          email: record.email,
          name: record.name,
          role: record.role,
          organizationId: record.organizationId,
          organizationName: record.organizationName,
          saltHex: record.saltHex,
          passwordHashHex: record.passwordHashHex,
          tokenVersion: record.tokenVersion,
          mfaEnabled: Boolean(record.mfaEnabled),
          mfaSecretJson: toNullableJson(record.mfaSecretEncrypted),
          mfaPendingSecretJson: toNullableJson(record.mfaPendingSecretEncrypted),
          oidcSubject: record.oidcSubject ?? null,
          status: record.status,
          createdAt: new Date(record.createdAt),
          lastLoginAt: record.lastLoginAt ? new Date(record.lastLoginAt) : null,
        },
      });
    });
  } catch {
    // Graceful fallback to memory/file copy
  }
}

async function findUserByIdAny(userId: string): Promise<TenantUserRecord | null> {
  const map = loadUsersMap();
  for (const u of map.values()) {
    if (u.id === userId) return u;
  }
  if (!isPrismaPersistenceActive()) return null;
  try {
    const row = await withSystemAuthRls((tx) =>
      tx.tenantUser.findUnique({ where: { id: userId } })
    );
    if (!row) return null;
    const mapped = mapPrismaUser(row);
    map.set(mapped.email.toLowerCase(), mapped);
    saveUsersMap();
    return mapped;
  } catch {
    return null;
  }
}

async function findUserByEmailAny(email: string): Promise<TenantUserRecord | null> {
  const normalized = email.toLowerCase().trim();
  const map = loadUsersMap();
  const cached = map.get(normalized);
  if (cached) return cached;
  if (!isPrismaPersistenceActive()) return null;
  try {
    const row = await withSystemAuthRls((tx) =>
      tx.tenantUser.findUnique({ where: { email: normalized } })
    );
    if (!row) return null;
    const mapped = mapPrismaUser(row);
    map.set(normalized, mapped);
    saveUsersMap();
    return mapped;
  } catch {
    return null;
  }
}

/**
 * Self-serve SaaS onboarding: registers a new Organization, provisions its isolated
 * workspaces and default governed Security PR Auditor agent, and creates the initial
 * Admin user with a per-user CSPRNG salt + scrypt password hash.
 */
export async function registerOrganizationAndAdminUser(input: {
  name: string;
  email: string;
  password: string;
  organizationName: string;
  planTier?: 'starter' | 'growth' | 'enterprise';
}): Promise<{
  user: PublicTeamMember;
  organization: { id: string; name: string; slug: string; planTier: string };
  workspaceId: string;
  agentId: string;
}> {
  const email = input.email.toLowerCase().trim();
  const name = input.name.trim();
  const orgName = input.organizationName.trim();

  if (!email.includes('@') || email.length < 5) {
    throw new Error('invalid_email');
  }
  if (input.password.length < 8) {
    throw new Error('password_too_short_min_8_chars');
  }
  if (name.length < 2) {
    throw new Error('invalid_name');
  }
  if (orgName.length < 2) {
    throw new Error('invalid_organization_name');
  }

  const map = loadUsersMap();
  const existing = await findUserByEmailAny(email);
  if (existing && existing.status !== 'revoked') {
    throw new Error('email_already_registered');
  }

  const suffix = randomBytes(3).toString('hex');
  const slug = `${slugifyOrganization(orgName)}-${suffix}`;
  const organizationId = `org_${slug.replace(/-/g, '_')}`;
  const userId = `usr_${randomBytes(6).toString('hex')}`;
  const saltHex = randomBytes(16).toString('hex');
  const passwordHashHex = hashWithSalt(input.password, saltHex);
  const now = new Date().toISOString();
  // ACH-04: Never allow client-selected free Enterprise/Growth escalation on registration;
  // all newly registered organizations start on Starter until a verified Stripe webhook activates an upgrade.
  const planTier = 'starter';

  // Provision Organization in ForgeStore BEFORE inserting TenantUser in Prisma (satisfies FK constraint)
  const store = await getStore();
  const provisioned = await store.provisionOrganization({
    id: organizationId,
    name: orgName,
    slug,
    plan: planTier,
    ownerId: userId,
  });

  const record: TenantUserRecord = {
    id: userId,
    email,
    name,
    role: 'admin',
    organizationId,
    organizationName: orgName,
    saltHex,
    passwordHashHex,
    tokenVersion: 1,
    mfaEnabled: false,
    mfaSecretEncrypted: null,
    mfaPendingSecretEncrypted: null,
    oidcSubject: null,
    status: 'active',
    createdAt: now,
    lastLoginAt: null,
  };

  map.set(email, record);
  saveUsersMap();
  await persistUserToPrisma(record);

  await updateTenantSaasConfigAsync(organizationId, {
    organizationName: orgName,
    planTier,
  });

  await store.writeAudit({
    organizationId,
    actorType: 'user',
    actorId: userId,
    action: 'auth.organization_registered',
    targetType: 'organization',
    targetId: organizationId,
    metadataJson: {
      email,
      organizationName: orgName,
      planTier,
      workspaceId: provisioned.workspace.id,
    },
  });

  return {
    user: toPublicMember(record),
    organization: {
      id: organizationId,
      name: orgName,
      slug,
      planTier,
    },
    workspaceId: provisioned.workspace.id,
    agentId: provisioned.agent.id,
  };
}

const SEEDED_DEFAULT_EMAILS = new Set([
  'ciso@wgf.security',
  'secops@wgf.security',
  'auditor@wgf.security',
]);

function verifyPasswordAndMfaForRecord(
  user: TenantUserRecord,
  normalizedEmail: string,
  candidatePassword: string,
  totpCode?: string
): boolean {
  if (user.status === 'revoked') {
    return false;
  }
  // Block built-in demo / unconfigured seeded accounts in production (ACH-01 / SEC-03)
  const isProdFailClosed =
    process.env.NODE_ENV === 'production' && process.env.AI_FORGE_ALLOW_DEMO_AUTH !== '1';
  if (
    isProdFailClosed &&
    (normalizedEmail.endsWith('@demo.local') ||
      (SEEDED_DEFAULT_EMAILS.has(normalizedEmail) && !process.env.AI_FORGE_ADMIN_PASSWORD))
  ) {
    return false;
  }
  if (!verifyWithSalt(candidatePassword, user.saltHex, user.passwordHashHex)) {
    return false;
  }
  if (user.mfaEnabled && user.mfaSecretEncrypted) {
    const cleanCode = totpCode?.trim() ?? '';
    if (!cleanCode) {
      throw new Error('mfa_required');
    }
    const secretBase32 = decryptSecretAes256Gcm(user.mfaSecretEncrypted);
    if (!verifyTotpCode(secretBase32, cleanCode)) {
      throw new Error('invalid_mfa_code');
    }
  }
  return true;
}

/**
 * Synchronously authenticates a registered tenant user (used by local callers & unit tests).
 */
export function authenticateRegisteredUser(
  email: string,
  candidatePassword: string,
  totpCode?: string
): PublicTeamMember | null {
  const normalized = email.toLowerCase().trim();
  const map = loadUsersMap();
  const user = map.get(normalized);
  if (!user) return null;

  if (!verifyPasswordAndMfaForRecord(user, normalized, candidatePassword, totpCode)) {
    return null;
  }
  user.lastLoginAt = new Date().toISOString();
  if (user.status === 'invited') {
    user.status = 'active';
  }
  saveUsersMap();
  return toPublicMember(user);
}

/**
 * Dual-mode async authentication supporting PostgreSQL-backed users + RFC 6238 TOTP MFA.
 */
export async function authenticateRegisteredUserAsync(
  email: string,
  candidatePassword: string,
  totpCode?: string
): Promise<PublicTeamMember | null> {
  const normalized = email.toLowerCase().trim();
  const user = await findUserByEmailAny(normalized);
  if (!user) return null;

  if (!verifyPasswordAndMfaForRecord(user, normalized, candidatePassword, totpCode)) {
    return null;
  }
  user.lastLoginAt = new Date().toISOString();
  if (user.status === 'invited') {
    user.status = 'active';
  }
  loadUsersMap().set(normalized, user);
  saveUsersMap();
  await persistUserToPrisma(user);
  return toPublicMember(user);
}

/**
 * Returns live activation/revocation state and tokenVersion for immediate JWT invalidation (SEC-07 / ACH-09).
 */
export function getActiveUserSessionState(userId: string): {
  active: boolean;
  role: Role;
  tokenVersion: number;
  organizationId: string;
} | null {
  const map = loadUsersMap();
  for (const user of map.values()) {
    if (user.id === userId) {
      return {
        active: user.status !== 'revoked',
        role: user.role,
        tokenVersion: user.tokenVersion ?? 1,
        organizationId: user.organizationId,
      };
    }
  }
  return null;
}

export async function getActiveUserSessionStateAsync(userId: string): Promise<{
  active: boolean;
  role: Role;
  tokenVersion: number;
  organizationId: string;
} | null> {
  const user = await findUserByIdAny(userId);
  if (!user) return null;
  return {
    active: user.status !== 'revoked',
    role: user.role,
    tokenVersion: user.tokenVersion ?? 1,
    organizationId: user.organizationId,
  };
}

export async function getUserProfileAsync(userId: string): Promise<PublicTeamMember | null> {
  const user = await findUserByIdAny(userId);
  return user && user.status !== 'revoked' ? toPublicMember(user) : null;
}

export function listOrganizationMembers(organizationId: string): PublicTeamMember[] {
  const map = loadUsersMap();
  return [...map.values()]
    .filter((u) => u.organizationId === organizationId && u.status !== 'revoked')
    .map(toPublicMember);
}

export async function listOrganizationMembersAsync(
  organizationId: string
): Promise<PublicTeamMember[]> {
  if (isPrismaPersistenceActive()) {
    try {
      const rows = await withTenantRls(organizationId, (tx) =>
        tx.tenantUser.findMany({
          where: { organizationId, status: { not: 'revoked' } },
          orderBy: { createdAt: 'asc' },
        })
      );
      if (rows.length > 0) {
        const map = loadUsersMap();
        return rows.map((row) => {
          const mapped = mapPrismaUser(row);
          map.set(mapped.email.toLowerCase(), mapped);
          return toPublicMember(mapped);
        });
      }
    } catch {
      // Fallback to local map
    }
  }
  return listOrganizationMembers(organizationId);
}

export async function inviteOrganizationMember(input: {
  organizationId: string;
  organizationName: string;
  invitedByUserId: string;
  email: string;
  name: string;
  role: Role;
  temporaryPassword: string;
}): Promise<PublicTeamMember> {
  const email = input.email.toLowerCase().trim();
  if (!email.includes('@')) {
    throw new Error('invalid_email');
  }
  if (input.temporaryPassword.length < 8) {
    throw new Error('password_too_short_min_8_chars');
  }
  const map = loadUsersMap();
  const existing = await findUserByEmailAny(email);
  if (existing && existing.status !== 'revoked') {
    throw new Error('email_already_registered');
  }

  const saltHex = randomBytes(16).toString('hex');
  const record: TenantUserRecord = {
    id: `usr_${randomBytes(6).toString('hex')}`,
    email,
    name: input.name.trim(),
    role: input.role,
    organizationId: input.organizationId,
    organizationName: input.organizationName,
    saltHex,
    passwordHashHex: hashWithSalt(input.temporaryPassword, saltHex),
    tokenVersion: 1,
    mfaEnabled: false,
    mfaSecretEncrypted: null,
    mfaPendingSecretEncrypted: null,
    oidcSubject: null,
    status: 'invited',
    createdAt: new Date().toISOString(),
    lastLoginAt: null,
  };
  map.set(email, record);
  saveUsersMap();
  await persistUserToPrisma(record);

  const store = await getStore();
  await store.writeAudit({
    organizationId: input.organizationId,
    actorType: 'user',
    actorId: input.invitedByUserId,
    action: 'team.member_invited',
    targetType: 'user',
    targetId: record.id,
    metadataJson: { email: record.email, role: record.role },
  });

  return toPublicMember(record);
}

export async function updateOrganizationMemberRole(input: {
  organizationId: string;
  actorUserId: string;
  targetUserId: string;
  newRole: Role;
}): Promise<PublicTeamMember> {
  const map = loadUsersMap();
  const members = await listOrganizationMembersAsync(input.organizationId);
  const targetMeta = members.find((m) => m.id === input.targetUserId);
  const target = targetMeta ? await findUserByIdAny(targetMeta.id) : null;
  if (!target || target.organizationId !== input.organizationId || target.status === 'revoked') {
    throw new Error('member_not_found');
  }

  if (target.role === 'admin' && input.newRole !== 'admin') {
    const activeAdmins = members.filter((u) => u.role === 'admin');
    if (activeAdmins.length <= 1) {
      throw new Error('cannot_demote_last_admin');
    }
  }

  const previousRole = target.role;
  target.role = input.newRole;
  target.tokenVersion = (target.tokenVersion ?? 1) + 1;
  map.set(target.email.toLowerCase(), target);
  saveUsersMap();
  await persistUserToPrisma(target);

  const store = await getStore();
  await store.writeAudit({
    organizationId: input.organizationId,
    actorType: 'user',
    actorId: input.actorUserId,
    action: 'team.member_role_updated',
    targetType: 'user',
    targetId: target.id,
    metadataJson: { previousRole, newRole: input.newRole },
  });

  return toPublicMember(target);
}

export async function revokeOrganizationMember(input: {
  organizationId: string;
  actorUserId: string;
  targetUserId: string;
}): Promise<void> {
  const map = loadUsersMap();
  const members = await listOrganizationMembersAsync(input.organizationId);
  const targetMeta = members.find((m) => m.id === input.targetUserId);
  const target = targetMeta ? await findUserByIdAny(targetMeta.id) : null;
  if (!target || target.organizationId !== input.organizationId || target.status === 'revoked') {
    throw new Error('member_not_found');
  }

  if (target.role === 'admin') {
    const activeAdmins = members.filter((u) => u.role === 'admin');
    if (activeAdmins.length <= 1) {
      throw new Error('cannot_revoke_last_admin');
    }
  }

  target.status = 'revoked';
  target.tokenVersion = (target.tokenVersion ?? 1) + 1;
  map.set(target.email.toLowerCase(), target);
  saveUsersMap();
  await persistUserToPrisma(target);

  const store = await getStore();
  await store.writeAudit({
    organizationId: input.organizationId,
    actorType: 'user',
    actorId: input.actorUserId,
    action: 'team.member_revoked',
    targetType: 'user',
    targetId: target.id,
    metadataJson: { email: target.email },
  });
}

// ─── TOTP MFA Management (RFC 6238) ───────────────────────────────────────────

export async function beginUserMfaSetup(userId: string): Promise<{
  secret: string;
  otpauthUri: string;
  mfaEnabled: boolean;
}> {
  const user = await findUserByIdAny(userId);
  if (!user || user.status === 'revoked') {
    throw new Error('member_not_found');
  }

  const secret = generateTotpSecret();
  user.mfaPendingSecretEncrypted = encryptSecretAes256Gcm(secret);
  loadUsersMap().set(user.email.toLowerCase(), user);
  saveUsersMap();
  await persistUserToPrisma(user);

  const store = await getStore();
  await store.writeAudit({
    organizationId: user.organizationId,
    actorType: 'user',
    actorId: user.id,
    action: 'auth.mfa_setup_initiated',
    targetType: 'user',
    targetId: user.id,
  });

  return {
    secret,
    otpauthUri: buildOtpAuthUri({ secret, email: user.email, issuer: 'AI Forge' }),
    mfaEnabled: Boolean(user.mfaEnabled),
  };
}

export async function verifyAndEnableUserMfa(input: {
  userId: string;
  code: string;
}): Promise<{ mfaEnabled: boolean }> {
  const user = await findUserByIdAny(input.userId);
  if (!user || user.status === 'revoked') {
    throw new Error('member_not_found');
  }
  if (!user.mfaPendingSecretEncrypted) {
    throw new Error('mfa_setup_not_initiated');
  }

  const pendingSecret = decryptSecretAes256Gcm(user.mfaPendingSecretEncrypted);
  if (!verifyTotpCode(pendingSecret, input.code)) {
    throw new Error('invalid_mfa_code');
  }

  user.mfaSecretEncrypted = encryptSecretAes256Gcm(pendingSecret);
  user.mfaPendingSecretEncrypted = null;
  user.mfaEnabled = true;
  loadUsersMap().set(user.email.toLowerCase(), user);
  saveUsersMap();
  await persistUserToPrisma(user);

  const store = await getStore();
  await store.writeAudit({
    organizationId: user.organizationId,
    actorType: 'user',
    actorId: user.id,
    action: 'auth.mfa_enabled',
    targetType: 'user',
    targetId: user.id,
  });

  return { mfaEnabled: true };
}

export async function disableUserMfa(input: {
  userId: string;
  currentPassword: string;
  code: string;
}): Promise<{ mfaEnabled: boolean }> {
  const user = await findUserByIdAny(input.userId);
  if (!user || user.status === 'revoked') {
    throw new Error('member_not_found');
  }
  if (!user.mfaEnabled || !user.mfaSecretEncrypted) {
    throw new Error('mfa_not_enabled');
  }
  if (!verifyWithSalt(input.currentPassword, user.saltHex, user.passwordHashHex)) {
    throw new Error('password_current_invalid');
  }

  const secret = decryptSecretAes256Gcm(user.mfaSecretEncrypted);
  if (!verifyTotpCode(secret, input.code)) {
    throw new Error('invalid_mfa_code');
  }

  user.mfaEnabled = false;
  user.mfaSecretEncrypted = null;
  user.mfaPendingSecretEncrypted = null;
  user.tokenVersion = (user.tokenVersion ?? 1) + 1;
  loadUsersMap().set(user.email.toLowerCase(), user);
  saveUsersMap();
  await persistUserToPrisma(user);

  const store = await getStore();
  await store.writeAudit({
    organizationId: user.organizationId,
    actorType: 'user',
    actorId: user.id,
    action: 'auth.mfa_disabled',
    targetType: 'user',
    targetId: user.id,
  });

  return { mfaEnabled: false };
}

// ─── Self-Service Password Rotation ────────────────────────────────────────────

export async function changeUserPassword(input: {
  userId: string;
  currentPassword: string;
  newPassword: string;
}): Promise<{ tokenVersion: number }> {
  const user = await findUserByIdAny(input.userId);
  if (!user || user.status === 'revoked') {
    throw new Error('member_not_found');
  }
  if (!verifyWithSalt(input.currentPassword, user.saltHex, user.passwordHashHex)) {
    throw new Error('password_current_invalid');
  }
  if (input.newPassword.length < 8) {
    throw new Error('password_too_short_min_8_chars');
  }
  if (input.newPassword === input.currentPassword) {
    throw new Error('new_password_must_differ');
  }

  const newSaltHex = randomBytes(16).toString('hex');
  user.saltHex = newSaltHex;
  user.passwordHashHex = hashWithSalt(input.newPassword, newSaltHex);
  user.tokenVersion = (user.tokenVersion ?? 1) + 1;
  loadUsersMap().set(user.email.toLowerCase(), user);
  saveUsersMap();
  await persistUserToPrisma(user);

  const store = await getStore();
  await store.writeAudit({
    organizationId: user.organizationId,
    actorType: 'user',
    actorId: user.id,
    action: 'auth.password_changed',
    targetType: 'user',
    targetId: user.id,
    metadataJson: { tokenVersion: user.tokenVersion },
  });

  return { tokenVersion: user.tokenVersion };
}

// ─── Enterprise OIDC SSO Identity Resolution ───────────────────────────────────

export async function resolveOrProvisionOidcUser(input: {
  email: string;
  name?: string | null;
  oidcSubject: string;
}): Promise<PublicTeamMember | null> {
  const normalized = input.email.toLowerCase().trim();
  if (!normalized.includes('@')) return null;

  const existing = await findUserByEmailAny(normalized);
  if (existing) {
    if (existing.status === 'revoked') {
      return null;
    }
    existing.oidcSubject = input.oidcSubject;
    existing.lastLoginAt = new Date().toISOString();
    if (existing.status === 'invited') {
      existing.status = 'active';
    }
    loadUsersMap().set(normalized, existing);
    saveUsersMap();
    await persistUserToPrisma(existing);
    return toPublicMember(existing);
  }

  if (process.env.OIDC_AUTO_PROVISION !== '1') {
    return null;
  }

  const orgId = process.env.OIDC_DEFAULT_ORG_ID?.trim();
  if (!orgId) {
    return null;
  }
  const store = await getStore();
  await store.ensureSeed();
  const org = await store.getOrganization(orgId);
  if (!org) {
    return null;
  }

  const saltHex = randomBytes(16).toString('hex');
  const randomPassword = randomBytes(32).toString('hex');
  const now = new Date().toISOString();
  const created: TenantUserRecord = {
    id: `usr_oidc_${randomBytes(6).toString('hex')}`,
    email: normalized,
    name: input.name?.trim() || normalized.split('@')[0],
    role: 'viewer',
    organizationId: org.id,
    organizationName: org.name,
    saltHex,
    passwordHashHex: hashWithSalt(randomPassword, saltHex),
    tokenVersion: 1,
    mfaEnabled: false,
    mfaSecretEncrypted: null,
    mfaPendingSecretEncrypted: null,
    oidcSubject: input.oidcSubject,
    status: 'active',
    createdAt: now,
    lastLoginAt: now,
  };

  loadUsersMap().set(normalized, created);
  saveUsersMap();
  await persistUserToPrisma(created);

  await store.writeAudit({
    organizationId: org.id,
    actorType: 'user',
    actorId: created.id,
    action: 'auth.oidc_user_provisioned',
    targetType: 'user',
    targetId: created.id,
    metadataJson: { email: created.email, role: created.role },
  });

  return toPublicMember(created);
}

// ─── RGPD Data Export & Erasure (Art. 15 / 17 / 20) ─────────────────────────────

export async function exportUserRgpdData(ctx: AuthContext) {
  const store = await getStore();
  await store.ensureSeed();

  const [user, org, workspaces, allAudits] = await Promise.all([
    findUserByIdAny(ctx.userId),
    store.getOrganization(ctx.organizationId),
    store.listWorkspaces(ctx.organizationId),
    store.listAuditLogs(ctx.organizationId, 200),
  ]);

  const personalAudits = allAudits.filter((a) => a.actorId === ctx.userId || a.targetId === ctx.userId);

  await store.writeAudit({
    organizationId: ctx.organizationId,
    actorType: 'user',
    actorId: ctx.userId,
    action: 'account.rgpd_data_exported',
    targetType: 'user',
    targetId: ctx.userId,
  });

  return {
    exportedAt: new Date().toISOString(),
    regulation: 'RGPD / GDPR Articles 15 & 20',
    account: user
      ? toPublicMember(user)
      : {
        id: ctx.userId,
        email: ctx.email,
        role: ctx.role,
        organizationId: ctx.organizationId,
      },
    organization: org,
    workspaces,
    auditTrailEntries: personalAudits,
  };
}

export async function deleteUserAccountRgpd(input: {
  ctx: AuthContext;
  currentPassword: string;
  deleteOrganization?: boolean;
}): Promise<{ deleted: boolean; organizationDeleted: boolean }> {
  const user = await findUserByIdAny(input.ctx.userId);
  if (!user || user.status === 'revoked') {
    throw new Error('member_not_found');
  }
  if (!verifyWithSalt(input.currentPassword, user.saltHex, user.passwordHashHex)) {
    throw new Error('password_current_invalid');
  }

  const members = await listOrganizationMembersAsync(input.ctx.organizationId);
  const activeAdmins = members.filter((m) => m.role === 'admin');
  const isSoleAdmin = user.role === 'admin' && activeAdmins.length <= 1;

  if (input.deleteOrganization) {
    if (input.ctx.role !== 'admin' && input.ctx.role !== 'owner') {
      throw new Error('Forbidden: only organization admins can delete an organization');
    }
    if (process.env.VITEST && input.ctx.organizationId === 'org_demo_wgf') {
      throw new Error('cannot_delete_demo_organization');
    }

    const map = loadUsersMap();
    for (const [emailKey, rec] of map.entries()) {
      if (rec.organizationId === input.ctx.organizationId) {
        rec.status = 'revoked';
        rec.tokenVersion = (rec.tokenVersion ?? 1) + 1;
        map.delete(emailKey);
      }
    }
    saveUsersMap();

    await deleteTenantVaultDataAsync(input.ctx.organizationId);
    const store = await getStore();
    await store.deleteOrganization(input.ctx.organizationId);
    return { deleted: true, organizationDeleted: true };
  }

  if (isSoleAdmin) {
    throw new Error('cannot_delete_sole_admin_without_org_deletion');
  }

  const map = loadUsersMap();
  user.status = 'revoked';
  user.tokenVersion = (user.tokenVersion ?? 1) + 1;
  user.mfaEnabled = false;
  user.mfaSecretEncrypted = null;
  user.mfaPendingSecretEncrypted = null;
  map.delete(user.email.toLowerCase());
  saveUsersMap();

  if (isPrismaPersistenceActive()) {
    try {
      await withTenantRls(input.ctx.organizationId, async (tx) => {
        await tx.tenantUser.deleteMany({
          where: { id: user.id, organizationId: input.ctx.organizationId },
        });
      });
    } catch {
      // Fallback
    }
  }

  const store = await getStore();
  await store.writeAudit({
    organizationId: input.ctx.organizationId,
    actorType: 'user',
    actorId: input.ctx.userId,
    action: 'account.rgpd_erased',
    targetType: 'user',
    targetId: user.id,
  });

  return { deleted: true, organizationDeleted: false };
}
