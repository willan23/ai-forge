import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../lib/auth/session';
import { executeLiveIntelligenceSearchService } from '../../../../lib/services/platform';
import { checkRateLimit } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const LiveIntelligenceSchema = z
  .object({
    mode: z.enum(['search', 'browse', 'osv']).optional(),
    query: z.string().max(256).optional(),
    url: z.string().max(1024).optional(),
    package: z.string().max(160).optional(),
    version: z.string().max(64).optional(),
    ecosystem: z.string().max(40).optional(),
  })
  .strict();

export async function POST(request: Request) {
  try {
    assertCsrfOrigin(request);
    const ctx = await getAuthContext();
    const rl = checkRateLimit(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'POST /api/live/intelligence',
      },
      { windowMs: 60_000, maxRequests: 60 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
    }

    const rawBody = await request.json().catch(() => ({}));
    const body = LiveIntelligenceSchema.parse(rawBody);

    const result = await executeLiveIntelligenceSearchService(ctx, {
      mode: body.mode ?? 'search',
      query: body.query,
      url: body.url,
      package: body.package,
      version: body.version,
      ecosystem: body.ecosystem,
    });

    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Live intelligence search failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
