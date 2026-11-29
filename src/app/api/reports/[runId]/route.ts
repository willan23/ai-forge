import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../../lib/auth/session';
import { generateExecutiveAuditReportService } from '../../../../lib/services/platform';
import { checkRateLimit } from '../../../../lib/security/rate-limit';
import {
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

export async function GET(
  _request: Request,
  context: { params: Promise<{ runId: string }> }
) {
  try {
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/reports/[runId]',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const { runId } = await context.params;
    const data = await generateExecutiveAuditReportService(ctx, runId);
    return NextResponse.json(data);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to generate Executive Audit Report') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
