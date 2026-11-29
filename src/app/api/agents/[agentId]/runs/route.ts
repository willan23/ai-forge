import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../../lib/auth/session';
import { getAgentService, startRunService } from '../../../../../lib/services/platform';
import { getStore } from '../../../../../lib/store';
import { checkRateLimit } from '../../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../lib/security/http-guards';

const StartRunSchema = z
  .object({
    releaseId: z.string().min(1).max(128).optional(),
    releaseDigest: z.string().min(1).max(128).optional(),
    resource: z.string().min(1).max(256).optional(),
    fixture: z
      .enum([
        'sqli',
        'injection',
        'out-of-scope',
        'budget-exceeded',
        'scope-merge',
        'write-approval',
        'safe',
      ])
      .optional(),
    prNumber: z.number().int().positive().max(1_000_000).optional(),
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
      endpoint: 'GET:/api/agents/[agentId]/runs',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    await getAgentService(ctx, agentId);
    const store = await getStore();
    const runs = await store.listRuns(agentId);
    return NextResponse.json({ runs });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to list runs') },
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
        endpoint: 'POST:/api/agents/[agentId]/runs',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const rawBody = await request.json().catch(() => ({}));
    const body = StartRunSchema.parse(rawBody);
    const result = await startRunService(ctx, agentId, {
      releaseId: body.releaseId,
      releaseDigest: body.releaseDigest,
      resource: body.resource,
      fixture: body.fixture,
      prNumber: body.prNumber,
    });
    return NextResponse.json({
      mode: 'governed-sast',
      run: result.run,
      status: result.result.status,
      releaseDigest: result.release.releaseDigest,
      policyDecisions: result.result.policyDecisions,
      toolInvocations: result.result.toolInvocations,
      events: result.result.events,
      approval: result.approval,
      output: result.result.output,
      evidenceBundle: result.result.evidenceBundle,
      evidenceJson: result.evidenceJson,
      inputHash: result.result.inputHash,
      outputHash: result.result.outputHash,
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Run execution failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
