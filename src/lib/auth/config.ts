import type { NextAuthOptions } from 'next-auth';
import CredentialsProvider from 'next-auth/providers/credentials';
import type { OAuthConfig } from 'next-auth/providers/oauth';
import { scryptSync, timingSafeEqual } from 'node:crypto';
import { getStore } from '../store';
import {
  authenticateRegisteredUserAsync,
  getActiveUserSessionStateAsync,
  resolveOrProvisionOidcUser,
} from './users';

const PASSWORD_KDF_SALT = 'ai-forge-scrypt-auth-salt-v1';

export function hashPasswordScrypt(password: string, salt = PASSWORD_KDF_SALT): string {
  return scryptSync(password, salt, 64).toString('hex');
}

export function verifyPasswordScrypt(
  candidatePassword: string,
  expectedHashHex: string,
  salt = PASSWORD_KDF_SALT
): boolean {
  try {
    const candidateBuf = scryptSync(candidatePassword, salt, 64);
    const expectedBuf = Buffer.from(expectedHashHex, 'hex');
    if (candidateBuf.length !== expectedBuf.length) return false;
    return timingSafeEqual(candidateBuf, expectedBuf);
  } catch {
    return false;
  }
}

export function resolveAuthSecret(): string {
  const configured = process.env.AUTH_SECRET ?? process.env.NEXTAUTH_SECRET;
  if (
    process.env.NODE_ENV === 'production' &&
    process.env.AI_FORGE_ALLOW_DEMO_AUTH !== '1' &&
    (!configured || configured === 'dev-only-change-me' || configured.length < 16)
  ) {
    throw new Error(
      'Missing or insecure AUTH_SECRET in production environment (SEC-05 / A23).'
    );
  }
  return configured ?? 'dev-only-change-me-local-development-secret';
}

const DEMO_USERS: Record<
  string,
  {
    passwordHashHex: string;
    id: string;
    name: string;
    role: string;
    organizationId: string;
  }
> = {
  'ciso@wgf.security': {
    passwordHashHex: hashPasswordScrypt('WgfSec!2026'),
    id: 'user_admin_demo',
    name: 'Enterprise CISO (Admin)',
    role: 'admin',
    organizationId: 'org_demo_wgf',
  },
  'secops@wgf.security': {
    passwordHashHex: hashPasswordScrypt('WgfOps!2026'),
    id: 'user_operator_demo',
    name: 'SecOps Lead (Operator)',
    role: 'operator',
    organizationId: 'org_demo_wgf',
  },
  'admin@demo.local': {
    passwordHashHex: hashPasswordScrypt('demo-admin'),
    id: 'user_admin_demo',
    name: 'Enterprise CISO (Admin)',
    role: 'admin',
    organizationId: 'org_demo_wgf',
  },
  'operator@demo.local': {
    passwordHashHex: hashPasswordScrypt('demo-operator'),
    id: 'user_operator_demo',
    name: 'SecOps Lead (Operator)',
    role: 'operator',
    organizationId: 'org_demo_wgf',
  },
};

export function buildAuthProviders(): NextAuthOptions['providers'] {
  const providers: NextAuthOptions['providers'] = [
    CredentialsProvider({
      name: 'Enterprise Credentials',
      credentials: {
        email: { label: 'Email', type: 'email' },
        password: { label: 'Password', type: 'password' },
        totpCode: { label: 'TOTP Code', type: 'text' },
      },
      async authorize(credentials) {
        if (!credentials?.email || !credentials.password) return null;

        const normalizedEmail = credentials.email.toLowerCase().trim();

        // 1. Check real registered / invited tenant users first (works in all environments)
        let registered = null;
        try {
          registered = await authenticateRegisteredUserAsync(
            normalizedEmail,
            credentials.password,
            credentials.totpCode
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : '';
          if (msg === 'mfa_required' || msg === 'invalid_mfa_code') {
            if (msg === 'invalid_mfa_code') {
              try {
                const store = await getStore();
                await store.writeAudit({
                  organizationId: 'org_demo_wgf',
                  actorType: 'user',
                  actorId: normalizedEmail.slice(0, 64),
                  action: 'auth.mfa_failed',
                  targetType: 'session',
                  metadataJson: { reason: 'invalid_mfa_code' },
                });
              } catch {
                // Ignore audit failure
              }
            }
            throw new Error(msg);
          }
          throw err;
        }

        if (registered) {
          try {
            const store = await getStore();
            await store.writeAudit({
              organizationId: registered.organizationId,
              actorType: 'user',
              actorId: registered.id,
              action: 'auth.login_succeeded',
              targetType: 'session',
              metadataJson: { role: registered.role, mfaEnabled: registered.mfaEnabled },
            });
          } catch {
            // Ignore audit failure
          }
          return {
            id: registered.id,
            email: registered.email,
            name: registered.name,
            role: registered.role,
            organizationId: registered.organizationId,
            tokenVersion: registered.tokenVersion ?? 1,
          };
        }

        // 2. Block fallback demo credentials in production unless explicitly permitted for sandbox
        if (
          process.env.NODE_ENV === 'production' &&
          process.env.AI_FORGE_ALLOW_DEMO_AUTH !== '1'
        ) {
          return null;
        }

        const user = DEMO_USERS[normalizedEmail];
        if (!user || !verifyPasswordScrypt(credentials.password, user.passwordHashHex)) {
          try {
            const store = await getStore();
            await store.writeAudit({
              organizationId: 'org_demo_wgf',
              actorType: 'user',
              actorId: normalizedEmail.slice(0, 64),
              action: 'auth.login_failed',
              targetType: 'session',
              metadataJson: { reason: 'invalid_credentials' },
            });
          } catch {
            // Ignore audit failure during auth
          }
          return null;
        }

        try {
          const store = await getStore();
          await store.writeAudit({
            organizationId: user.organizationId,
            actorType: 'user',
            actorId: user.id,
            action: 'auth.login_succeeded',
            targetType: 'session',
            metadataJson: { role: user.role },
          });
        } catch {
          // Ignore audit failure
        }

        return {
          id: user.id,
          email: normalizedEmail,
          name: user.name,
          role: user.role,
          organizationId: user.organizationId,
        };
      },
    }),
  ];

  if (isOidcConfigured()) {
    const issuer = process.env.OIDC_ISSUER!.replace(/\/+$/, '');
    const oidcProvider: OAuthConfig<Record<string, unknown>> = {
      id: 'oidc',
      name: process.env.OIDC_PROVIDER_NAME?.trim() || 'Enterprise SSO (OIDC)',
      type: 'oauth',
      wellKnown: `${issuer}/.well-known/openid-configuration`,
      authorization: { params: { scope: 'openid email profile' } },
      idToken: true,
      checks: ['pkce', 'state', 'nonce'],
      clientId: process.env.OIDC_CLIENT_ID!,
      clientSecret: process.env.OIDC_CLIENT_SECRET!,
      profile(profile) {
        return {
          id: String(profile.sub ?? profile.email ?? ''),
          name:
            (typeof profile.name === 'string' && profile.name) ||
            (typeof profile.email === 'string' ? profile.email : 'OIDC User'),
          email: typeof profile.email === 'string' ? profile.email : null,
        };
      },
    };
    providers.push(oidcProvider);
  }

  return providers;
}

export const authOptions: NextAuthOptions = {
  providers: buildAuthProviders(),
  session: {
    strategy: 'jwt',
    maxAge: 8 * 60 * 60, // 8 hours absolute session TTL (SEC-07)
    updateAge: 60 * 60,
  },
  cookies: {
    sessionToken: {
      name:
        process.env.NODE_ENV === 'production'
          ? '__Secure-next-auth.session-token'
          : 'next-auth.session-token',
      options: {
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        secure: process.env.NODE_ENV === 'production',
      },
    },
  },
  pages: {
    signIn: '/login',
  },
  callbacks: {
    async signIn({ user, account, profile }) {
      if (account?.provider === 'oidc') {
        const oidcProfile = (profile ?? {}) as Record<string, unknown>;
        const email =
          (typeof oidcProfile.email === 'string' ? oidcProfile.email : user.email) ?? '';
        if (!email || oidcProfile.email_verified === false) {
          return false;
        }
        const resolved = await resolveOrProvisionOidcUser({
          email,
          name: typeof oidcProfile.name === 'string' ? oidcProfile.name : user.name,
          oidcSubject: String(oidcProfile.sub ?? account.providerAccountId ?? email),
        });
        if (!resolved) {
          return false;
        }
        const enriched = user as unknown as {
          id?: string;
          role?: string;
          organizationId?: string;
          tokenVersion?: number;
        };
        enriched.id = resolved.id;
        enriched.role = resolved.role;
        enriched.organizationId = resolved.organizationId;
        enriched.tokenVersion = resolved.tokenVersion;
        try {
          const store = await getStore();
          await store.writeAudit({
            organizationId: resolved.organizationId,
            actorType: 'user',
            actorId: resolved.id,
            action: 'auth.oidc_login_succeeded',
            targetType: 'session',
            metadataJson: { role: resolved.role },
          });
        } catch {
          // Ignore audit failure
        }
        return true;
      }
      return true;
    },
    async jwt({ token, user }) {
      if (user) {
        const u = user as { role?: string; organizationId?: string; tokenVersion?: number };
        token.role = u.role;
        token.organizationId = u.organizationId;
        token.tokenVersion = u.tokenVersion ?? 1;
        token.revoked = false;
        token.sub = user.id;
      } else if (token.sub) {
        const state = await getActiveUserSessionStateAsync(token.sub);
        if (state) {
          const tokenVer = typeof token.tokenVersion === 'number' ? token.tokenVersion : 1;
          if (!state.active || state.tokenVersion !== tokenVer) {
            token.revoked = true;
          } else {
            token.role = state.role;
            token.organizationId = state.organizationId;
          }
        }
      }
      return token;
    },
    async session({ session, token }) {
      if (session.user) {
        const s = session.user as {
          id?: string;
          role?: string;
          organizationId?: string;
          tokenVersion?: number;
          revoked?: boolean;
        };
        s.id = token.sub;
        s.role = token.role as string;
        s.organizationId = token.organizationId as string;
        s.tokenVersion = typeof token.tokenVersion === 'number' ? token.tokenVersion : undefined;
        s.revoked = Boolean(token.revoked);
      }
      return session;
    },
  },
  secret: resolveAuthSecret(),
};

/** True when enterprise OIDC env vars are present (ready to wire a provider). */
export function isOidcConfigured(): boolean {
  return Boolean(
    process.env.OIDC_ISSUER && process.env.OIDC_CLIENT_ID && process.env.OIDC_CLIENT_SECRET
  );
}
