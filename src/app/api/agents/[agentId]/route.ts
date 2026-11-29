import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../lib/auth/session';
import { getAgentService, setKillSwitchService } from '../../../../lib/services/platform';
import { getStore } from '../../../../lib/store';
import { checkRateLimit } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const PatchAgentSchema = z
  .object({
    killSwitch: z.boolean(),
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
      endpoint: 'GET:/api/agents/[agentId]',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const agent = await getAgentService(ctx, agentId);
    if (!agent) return NextResponse.json({ error: 'Not found' }, { status: 404 });
    const store = await getStore();
    const [commits, releases, runs, caps, policyBundle, proposals, workspace] = await Promise.all([
      store.listCommits(agentId),
      store.listReleases(agentId),
      store.listRuns(agentId),
      store.listCapabilities(agent.workspaceId),
      store.getPolicyBundle(agent.workspaceId),
      store.listChangeProposals(agentId),
      store.getWorkspace(agent.workspaceId),
    ]);
    return NextResponse.json({
      agent,
      workspace,
      commits,
      releases,
      runs,
      capabilities: caps,
      policyBundle,
      proposals,
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to load agent') },
      { status: resolveApiErrorStatus(e, 403) }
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
        endpoint: 'PATCH:/api/agents/[agentId]',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = PatchAgentSchema.parse(await request.json());
    const agent = await setKillSwitchService(ctx, agentId, body.killSwitch);
    return NextResponse.json({ agent });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to update agent') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
