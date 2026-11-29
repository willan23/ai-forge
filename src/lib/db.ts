/**
 * Prisma client singleton.
 * Requires DATABASE_URL. In demo mode without DB, API routes may use in-memory fixtures.
 */

import { PrismaClient, type Prisma } from '@prisma/client';

const globalForPrisma = globalThis as unknown as { prisma?: PrismaClient };

export const prisma =
  globalForPrisma.prisma ??
  new PrismaClient({
    log: process.env.NODE_ENV === 'development' ? ['error', 'warn'] : ['error'],
  });

if (process.env.NODE_ENV !== 'production') {
  globalForPrisma.prisma = prisma;
}

/**
 * Executes a Prisma transaction with parameterized PostgreSQL RLS tenant context
 * (`app.current_organization_id`), ensuring DB-level tenant isolation (SEC-08 / ACH-06).
 */
export async function withTenantRls<T>(
  organizationId: string,
  fn: (tx: Prisma.TransactionClient) => Promise<T>
): Promise<T> {
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_organization_id', ${organizationId}, true)`;
    return fn(tx);
  });
}
