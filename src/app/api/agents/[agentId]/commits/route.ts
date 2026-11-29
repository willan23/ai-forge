import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../../lib/auth/session';
import { createCommitService, listCommitsService } from '../../../../../lib/services/platform';
import { checkRateLimit } from '../../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../lib/security/http-guards';

const CreateCommitSchema = z
  .object({
    manifest: z.unknown(),
    message: z.string().min(1).max(240).optional(),
    branchName: z.string().min(1).max(80).optional(),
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
      endpoint: 'GET:/api/agents/[agentId]/commits',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const commits = await listCommitsService(ctx, agentId);
    return NextResponse.json({ commits });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to list commits') },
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
        endpoint: 'POST:/api/agents/[agentId]/commits',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = CreateCommitSchema.parse(await request.json());
    const result = await createCommitService(ctx, agentId, {
      manifest: body.manifest,
      message: body.message ?? 'Update manifest',
      branchName: body.branchName,
    });
    if (!result.ok) {
      return NextResponse.json(result, { status: 400 });
    }
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to create commit') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
