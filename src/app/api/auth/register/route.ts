import { NextResponse } from 'next/server';
import { z } from 'zod';
import { registerOrganizationAndAdminUser } from '../../../../lib/auth/users';
import { checkRateLimitAsync } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  getTrustedClientIp,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const RegisterSchema = z
  .object({
    name: z.string().min(2).max(120),
    email: z.string().email().max(180),
    password: z.string().min(8).max(128),
    organizationName: z.string().min(2).max(120),
  })
  .strict();

export async function POST(request: Request) {
  try {
    assertCsrfOrigin(request);
    const clientIp = getTrustedClientIp(request);
    const rl = await checkRateLimitAsync(
      {
        userId: clientIp,
        organizationId: 'public_registration',
        endpoint: 'POST:/api/auth/register',
      },
      { maxRequests: 10, windowMs: 60_000 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = RegisterSchema.parse(await request.json());
    const result = await registerOrganizationAndAdminUser({
      ...body,
      planTier: 'starter',
    });

    return NextResponse.json(result, { status: 201 });
  } catch (e) {
    if (e instanceof Error && e.message === 'email_already_registered') {
      return NextResponse.json(
        { error: 'Unable to complete registration with provided details' },
        { status: 400 }
      );
    }
    const msg = sanitizeApiError(e, 'registration_failed');
    const status = msg.startsWith('Forbidden') ? 403 : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
