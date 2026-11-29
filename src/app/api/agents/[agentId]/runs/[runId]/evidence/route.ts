import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../../../../../lib/auth/session';
import { exportEvidenceService } from '../../../../../../../lib/services/platform';
import { checkRateLimit } from '../../../../../../../lib/security/rate-limit';
import {
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../../../lib/security/http-guards';

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ agentId: string; runId: string }> }
) {
  try {
    const { agentId, runId } = await params;
    const ctx = await getAuthContext();
    const rl = checkRateLimit(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'GET:/api/agents/[agentId]/runs/[runId]/evidence',
      },
      { windowMs: 60_000, maxRequests: 60 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const evidence = await exportEvidenceService(ctx, agentId, runId);
    if (!evidence) return NextResponse.json({ error: 'Not found' }, { status: 404 });

    const safeFilenameId = runId.replace(/[^a-zA-Z0-9_-]/g, '');
    return new NextResponse(evidence.json, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Content-Disposition': `attachment; filename="evidence-${safeFilenameId}.json"`,
      },
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to export evidence') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
