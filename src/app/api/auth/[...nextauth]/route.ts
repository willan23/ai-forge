import NextAuth from 'next-auth';
import { NextResponse } from 'next/server';
import { authOptions } from '../../../../lib/auth/config';
import { checkRateLimitAsync } from '../../../../lib/security/rate-limit';
import { getTrustedClientIp } from '../../../../lib/security/http-guards';

const handler = NextAuth(authOptions);

export async function GET(request: Request, context: unknown) {
  return handler(request, context);
}

export async function POST(request: Request, context: unknown) {
  const clientIp = getTrustedClientIp(request);
  const rl = await checkRateLimitAsync(
    {
      userId: clientIp,
      organizationId: 'auth_login',
      endpoint: 'POST:/api/auth/nextauth',
    },
    { maxRequests: 20, windowMs: 60_000 }
  );
  if (!rl.allowed) {
    return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
  }
  return handler(request, context);
}
