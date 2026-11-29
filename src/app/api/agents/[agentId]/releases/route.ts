import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../../lib/auth/session';
import { createReleaseService, listReleasesService } from '../../../../../lib/services/platform';
import { checkRateLimit } from '../../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../lib/security/http-guards';

const CreateReleaseSchema = z
  .object({
    commitId: z.string().min(1).max(128),
    runEvals: z.boolean().optional(),
  })
  .strict();

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ agentId: string }> }
) {
  try {
    const { agentId } = await params;
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/agents/[agentId]/releases',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const releases = await listReleasesService(ctx, agentId);
    return NextResponse.json({ releases });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to list releases') },
      { status: resolveApiErrorStatus(e, 403) }
    );
  }
}

export async function POST(
  request: Request,
  { params }: { params: Promise<{ agentId: string }> }
) {
  try {
    assertCsrfOrigin(request);
    const { agentId } = await params;
    const ctx = await getAuthContext();
    const rl = checkRateLimit(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'POST:/api/agents/[agentId]/releases',
      },
      { windowMs: 60_000, maxRequests: 20 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = CreateReleaseSchema.parse(await request.json());
    const result = await createReleaseService(ctx, agentId, {
      commitId: body.commitId,
      runEvals: body.runEvals,
    });
    if (!result.ok) {
      return NextResponse.json(result, { status: 422 });
    }
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to create release') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
