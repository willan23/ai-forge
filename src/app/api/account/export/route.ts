import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../../lib/auth/session';
import { exportUserRgpdData } from '../../../../lib/auth/users';
import { checkRateLimitAsync } from '../../../../lib/security/rate-limit';
import {
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

export async function GET() {
  try {
    const ctx = await getAuthContext();
    const rl = await checkRateLimitAsync(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'GET:/api/account/export',
      },
      { windowMs: 60_000, maxRequests: 15 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
    }

    const payload = await exportUserRgpdData(ctx);
    const safeUserId = ctx.userId.replace(/[^a-zA-Z0-9_-]/g, '');

    return new NextResponse(JSON.stringify(payload, null, 2), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="aiforge-rgpd-export-${safeUserId || 'account'}.json"`,
        'Cache-Control': 'no-store',
      },
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'RGPD export failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
