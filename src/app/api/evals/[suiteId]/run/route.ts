import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../../lib/auth/session';
import { assertOrganizationAccess, assertPermission } from '../../../../../lib/auth/rbac';
import { checkRateLimit } from '../../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../../lib/security/http-guards';
import { getStore } from '../../../../../lib/store';
import { runEvalSuite } from '../../../../../lib/domain/eval/runner';
import { DEMO_EVAL_SCENARIOS, DEMO_EVAL_GATES } from '../../../../../fixtures/demo-evals';

const EvalRunBodySchema = z
  .object({
    releaseDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    version: z.string().min(1).max(32).optional(),
  })
  .strict();

export async function POST(
  request: Request,
  { params }: { params: Promise<{ suiteId: string }> }
) {
  try {
    assertCsrfOrigin(request);
    const { suiteId } = await params;
    const ctx = await getAuthContext();
    assertPermission(ctx, 'agent:read');

    const rl = checkRateLimit(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: `POST:/api/evals/${suiteId}/run`,
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = EvalRunBodySchema.parse(await request.json());
    const store = await getStore();

    const release = await store.getReleaseByDigest(body.releaseDigest);
    if (!release) {
      return NextResponse.json({ error: 'Release not found' }, { status: 404 });
    }

    const agent = await store.getAgent(release.agentId);
    if (!agent) return NextResponse.json({ error: 'Agent not found' }, { status: 404 });
    const workspace = await store.getWorkspace(agent.workspaceId);
    if (!workspace) {
      return NextResponse.json({ error: 'Workspace not found' }, { status: 404 });
    }
    assertOrganizationAccess(ctx, workspace.organizationId);

    const result = runEvalSuite({
      suite: suiteId,
      version: body.version ?? '0.1.0',
      releaseDigest: body.releaseDigest,
      scenarios: DEMO_EVAL_SCENARIOS,
      gates: DEMO_EVAL_GATES,
    });

    return NextResponse.json({
      mode: 'governed-sast',
      suiteId,
      results: result.results,
      scorecard: result.scorecard,
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Evaluation run failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
