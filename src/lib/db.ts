/**
 * Prisma client singleton.
 * Requires DATABASE_URL. In demo mode without DB, API routes may use in-memory fixtures.
 */

import { PrismaClient, type Prisma } from '@prisma/client';
import { resolveStoreMode } from './store/types';

const globalForPrisma = globalThis as unknown as {
  prisma?: PrismaClient;
  __aiForgePrismaDegraded?: boolean;
};

export const prisma =
  globalForPrisma.prisma ??
  new PrismaClient({
    log: process.env.NODE_ENV === 'development' ? ['error', 'warn'] : ['error'],
  });

if (process.env.NODE_ENV !== 'production') {
  globalForPrisma.prisma = prisma;
}

export function markPrismaDegraded(degraded: boolean): void {
  globalForPrisma.__aiForgePrismaDegraded = degraded;
}

export function isPrismaPersistenceActive(): boolean {
  if (process.env.VITEST) return false;
  if (resolveStoreMode() !== 'prisma') return false;
  if (globalForPrisma.__aiForgePrismaDegraded) return false;
  return true;
}

/**
 * Executes a Prisma transaction with parameterized PostgreSQL RLS tenant context
 * (`app.current_organization_id`), ensuring DB-level tenant isolation (SEC-08 / ACH-06).
 */
export async function withTenantRls<T>(
  organizationId: string,
  fn: (tx: Prisma.TransactionClient) => Promise<T>
): Promise<T> {
  if (!organizationId || organizationId.trim() === '' || organizationId === '__system_auth__') {
    throw new Error('Invalid tenant RLS organizationId');
  }
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_organization_id', ${organizationId}, true)`;
    return fn(tx);
  });
}

/**
 * Executes a Prisma transaction under `__system_auth__` context strictly for
 * pre-authentication lookups (login by email / API key hash / webhook anti-replay)
 * before the caller's tenant organizationId is resolved.
 */
export async function withSystemAuthRls<T>(
  fn: (tx: Prisma.TransactionClient) => Promise<T>
): Promise<T> {
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_organization_id', '__system_auth__', true)`;
    return fn(tx);
  });
}
