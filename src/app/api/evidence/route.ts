import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../lib/auth/session';
import { searchEvidenceBundlesService } from '../../../lib/services/platform';
import { checkRateLimit } from '../../../lib/security/rate-limit';
import {
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../lib/security/http-guards';

export async function GET(request: Request) {
  try {
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/evidence',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const { searchParams } = new URL(request.url);
    const query = searchParams.get('query') ?? undefined;
    const decision = searchParams.get('decision') ?? undefined;
    const status = searchParams.get('status') ?? undefined;

    const items = await searchEvidenceBundlesService(ctx, { query, decision, status });
    return NextResponse.json({ items });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to list evidence bundles') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
