import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../../lib/auth/session';
import {
  createChangeProposalService,
  decideChangeProposalService,
  listChangeProposalsService,
} from '../../../../../lib/services/platform';
import { checkRateLimit } from '../../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../lib/security/http-guards';

const CreateProposalSchema = z
  .object({
    manifest: z.unknown(),
    message: z.string().min(1).max(240).optional(),
    branchName: z.string().min(1).max(80).optional(),
  })
  .strict();

const DecideProposalSchema = z
  .object({
    proposalId: z.string().min(1).max(128),
    status: z.enum(['approved', 'rejected', 'merged']),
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
      endpoint: 'GET:/api/agents/[agentId]/proposals',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const proposals = await listChangeProposalsService(ctx, agentId);
    return NextResponse.json({ proposals });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to list change proposals') },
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
        endpoint: 'POST:/api/agents/[agentId]/proposals',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = CreateProposalSchema.parse(await request.json());
    const result = await createChangeProposalService(ctx, agentId, {
      manifest: body.manifest,
      message: body.message ?? 'Change proposal',
      branchName: body.branchName,
    });
    if (!result.ok) {
      return NextResponse.json(result, { status: 400 });
    }
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to create change proposal') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}

export async function PATCH(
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
        endpoint: 'PATCH:/api/agents/[agentId]/proposals',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = DecideProposalSchema.parse(await request.json());
    const proposal = await decideChangeProposalService(
      ctx,
      agentId,
      body.proposalId,
      body.status
    );
    return NextResponse.json({ proposal });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to update proposal') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
