import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../lib/auth/session';
import { isOidcConfigured } from '../../../../lib/auth/config';
import {
  beginUserMfaSetup,
  disableUserMfa,
  getUserProfileAsync,
  verifyAndEnableUserMfa,
} from '../../../../lib/auth/users';
import { checkRateLimitAsync } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const MfaActionSchema = z
  .object({
    action: z.enum(['setup', 'verify_enable', 'disable']),
    code: z.string().min(6).max(12).optional(),
    currentPassword: z.string().min(1).max(128).optional(),
  })
  .strict();

export async function GET() {
  try {
    const ctx = await getAuthContext();
    const rl = await checkRateLimitAsync(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'GET:/api/account/mfa',
      },
      { windowMs: 60_000, maxRequests: 60 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
    }

    const profile = await getUserProfileAsync(ctx.userId);
    const mfaEnabled = profile?.mfaEnabled ?? false;
    const mfaRecommendedForRole = ctx.role === 'admin' || ctx.role === 'owner';

    return NextResponse.json({
      userId: ctx.userId,
      email: profile?.email ?? ctx.email,
      role: ctx.role,
      mfaEnabled,
      mfaRecommendedForRole,
      oidcConfigured: isOidcConfigured(),
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to read MFA status') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}

export async function POST(request: Request) {
  try {
    assertCsrfOrigin(request);
    const ctx = await getAuthContext();
    const rl = await checkRateLimitAsync(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'POST:/api/account/mfa',
      },
      { windowMs: 60_000, maxRequests: 20 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
    }

    const rawBody = await request.json().catch(() => ({}));
    const parsed = MfaActionSchema.safeParse(rawBody);
    if (!parsed.success) {
      return NextResponse.json(
        {
          error: `Invalid request schema: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`,
        },
        { status: 400 }
      );
    }

    const body = parsed.data;
    if (body.action === 'setup') {
      const setup = await beginUserMfaSetup(ctx.userId);
      return NextResponse.json(setup);
    }

    if (body.action === 'verify_enable') {
      if (!body.code) {
        return NextResponse.json({ error: 'mfa_code_required' }, { status: 400 });
      }
      const res = await verifyAndEnableUserMfa({
        userId: ctx.userId,
        code: body.code,
      });
      return NextResponse.json(res);
    }

    if (body.action === 'disable') {
      if (!body.currentPassword || !body.code) {
        return NextResponse.json(
          { error: 'mfa_disable_requires_password_and_code' },
          { status: 400 }
        );
      }
      const res = await disableUserMfa({
        userId: ctx.userId,
        currentPassword: body.currentPassword,
        code: body.code,
      });
      return NextResponse.json(res);
    }

    return NextResponse.json({ error: 'invalid_action' }, { status: 400 });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'MFA operation failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
