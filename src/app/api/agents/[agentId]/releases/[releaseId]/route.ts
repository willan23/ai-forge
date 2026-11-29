import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../../../../lib/auth/session';
import { getReleaseService } from '../../../../../../lib/services/platform';
import { checkRateLimit } from '../../../../../../lib/security/rate-limit';
import {
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../../lib/security/http-guards';

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ agentId: string; releaseId: string }> }
) {
  try {
    const { agentId, releaseId } = await params;
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/agents/[agentId]/releases/[releaseId]',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const release = await getReleaseService(ctx, agentId, releaseId);
    if (!release) return NextResponse.json({ error: 'Not found' }, { status: 404 });
    return NextResponse.json({ release });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to load release') },
      { status: resolveApiErrorStatus(e, 403) }
    );
  }
}
