import { getServerSession } from 'next-auth';
import { authOptions } from './config';
import type { AuthContext } from './rbac';
import { DEMO_ORG, DEMO_WORKSPACE } from '../../fixtures/demo-agents';
import { getStore } from '../store';
import { getActiveUserSessionStateAsync } from './users';

export type { AuthContext };

export function demoAuthContext(): AuthContext {
  return {
    userId: 'user_admin_demo',
    email: 'ciso@wgf.security',
    organizationId: DEMO_ORG.id,
    workspaceIds: [DEMO_WORKSPACE.id],
    role: 'admin',
  };
}

/**
 * Resolve auth context from NextAuth session.
 * Dynamically loads the authenticated user's tenant workspaces so newly registered
 * Self-Serve SaaS organizations operate in their own isolated tenant context.
 */
export async function getAuthContext(): Promise<AuthContext> {
  try {
    const session = await getServerSession(authOptions);
    if (session?.user) {
      const user = session.user as {
        id?: string;
        email?: string | null;
        name?: string | null;
        role?: string;
        organizationId?: string;
        tokenVersion?: number;
        revoked?: boolean;
      };
      if (user.revoked) {
        throw new Error('Unauthorized: session revoked');
      }
      let effectiveRole = (user.role as AuthContext['role']) ?? 'viewer';
      if (user.id) {
        const liveState = await getActiveUserSessionStateAsync(user.id);
        if (liveState) {
          if (
            !liveState.active ||
            (typeof user.tokenVersion === 'number' && liveState.tokenVersion !== user.tokenVersion)
          ) {
            throw new Error('Unauthorized: session revoked');
          }
          effectiveRole = liveState.role;
        }
      }
      const orgId = user.organizationId ?? DEMO_ORG.id;
      let workspaceIds = [DEMO_WORKSPACE.id];
      try {
        const store = await getStore();
        await store.ensureSeed();
        let workspaces = await store.listWorkspaces(orgId);
        if (workspaces.length === 0 && orgId !== DEMO_ORG.id) {
          await store.provisionOrganization({
            id: orgId,
            name: user.name ?? 'Enterprise Organization',
            slug: orgId.replace(/^org_/, '').replace(/_/g, '-'),
            plan: 'starter',
            ownerId: user.id ?? 'user_admin',
          });
          workspaces = await store.listWorkspaces(orgId);
        }
        if (workspaces.length > 0) {
          workspaceIds = workspaces.map((w) => w.id);
        }
      } catch {
        // Fallback if store is initializing
      }

      return {
        userId: user.id ?? 'session-user',
        email: user.email ?? 'unknown@local',
        organizationId: orgId,
        workspaceIds,
        role: effectiveRole,
      };
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Unauthorized: session revoked')) {
      throw err;
    }
    // next-auth may fail without NEXTAUTH_URL in unit tests — fall through to environment check
  }

  const isProd = process.env.NODE_ENV === 'production';
  const requireAuth = process.env.AI_FORGE_REQUIRE_AUTH === '1';
  const allowDemoInProd = process.env.AI_FORGE_ALLOW_DEMO_AUTH === '1';

  if (requireAuth || (isProd && !allowDemoInProd)) {
    throw new Error('Unauthorized: valid session required');
  }

  return demoAuthContext();
}
