import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../lib/auth/session';
import { decideApprovalService } from '../../../../lib/services/platform';
import { getStore } from '../../../../lib/store';
import { checkRateLimit } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const DecideApprovalBodySchema = z
  .object({
    decision: z.enum(['approved', 'denied']),
    reason: z.string().min(5).max(2000),
  })
  .strict();

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ approvalId: string }> }
) {
  try {
    const { approvalId } = await params;
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/approvals/[approvalId]',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const store = await getStore();
    const approval = await store.getApproval(approvalId);
    if (!approval || approval.organizationId !== ctx.organizationId) {
      return NextResponse.json({ error: 'Not found' }, { status: 404 });
    }
    return NextResponse.json({ approval });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to load approval') },
      { status: resolveApiErrorStatus(e, 403) }
    );
  }
}

export async function PATCH(
  request: Request,
  { params }: { params: Promise<{ approvalId: string }> }
) {
  try {
    assertCsrfOrigin(request);
    const { approvalId } = await params;
    const ctx = await getAuthContext();
    const rl = checkRateLimit(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'PATCH:/api/approvals/[approvalId]',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = DecideApprovalBodySchema.parse(await request.json());
    const approval = await decideApprovalService(ctx, approvalId, {
      decision: body.decision,
      reason: body.reason,
    });
    return NextResponse.json({ approval });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Approval decision failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
