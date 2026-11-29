import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../lib/auth/session';
import { listApprovalsService } from '../../../lib/services/platform';
import { checkRateLimit } from '../../../lib/security/rate-limit';
import {
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../lib/security/http-guards';

export async function GET() {
  try {
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/approvals',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const approvals = await listApprovalsService(ctx);
    return NextResponse.json({ approvals });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to list approvals') },
      { status: resolveApiErrorStatus(e, 403) }
    );
  }
}
