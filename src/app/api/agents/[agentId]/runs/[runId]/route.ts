import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../../../../lib/auth/session';
import { getRunDetailService } from '../../../../../../lib/services/platform';
import { checkRateLimit } from '../../../../../../lib/security/rate-limit';
import {
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../../lib/security/http-guards';

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ agentId: string; runId: string }> }
) {
  try {
    const { agentId, runId } = await params;
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/agents/[agentId]/runs/[runId]',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const detail = await getRunDetailService(ctx, agentId, runId);
    if (!detail) return NextResponse.json({ error: 'Not found' }, { status: 404 });
    return NextResponse.json(detail);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to load run details') },
      { status: resolveApiErrorStatus(e, 403) }
    );
  }
}
