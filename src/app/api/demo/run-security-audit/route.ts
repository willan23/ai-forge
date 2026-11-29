import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../lib/auth/session';
import { listAgentsService, startRunService } from '../../../../lib/services/platform';
import { getStore, resolveEffectiveStoreMode } from '../../../../lib/store';
import { checkRateLimit } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const AuditScenarioSchema = z
  .object({
    scenario: z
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
    resource: z.string().min(1).max(256).optional(),
    prNumber: z.number().int().positive().max(1_000_000).optional(),
  })
  .strict();

export async function POST(request: Request) {
  try {
    assertCsrfOrigin(request);
    const ctx = await getAuthContext();
    const rl = checkRateLimit(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'POST:/api/demo/run-security-audit',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const store = await getStore();
    await store.ensureSeed();

    const rawBody = await request.json().catch(() => ({}));
    const body = AuditScenarioSchema.parse(rawBody);
    const scenario = body.scenario ?? body.fixture ?? 'sqli';
    const resource =
      body.resource ??
      (scenario === 'out-of-scope' ? 'evil-org/secrets' : 'org-approved/payments-api');
    const prNumber = Number(body.prNumber ?? 123);

    const agents = await listAgentsService(ctx);
    const agent = agents.find((a) => a.slug === 'security-pr-auditor') ?? agents[0];
    if (!agent) {
      return NextResponse.json({ error: 'Governed auditor agent missing' }, { status: 404 });
    }

    const result = await startRunService(ctx, agent.id, {
      fixture: scenario,
      resource,
      prNumber,
    });

    return NextResponse.json({
      mode: 'governed-sast',
      storeMode: resolveEffectiveStoreMode(store.mode),
      scenario,
      resource,
      agentId: agent.id,
      status: result.result.status,
      runId: result.run.id,
      releaseId: result.release.id,
      releaseDigest: result.release.releaseDigest,
      scorecard: result.release.scorecardJson ?? null,
      inputHash: result.result.inputHash,
      outputHash: result.result.outputHash,
      policyDecisions: result.result.policyDecisions,
      toolInvocations: result.result.toolInvocations,
      events: result.result.events,
      approvalRequest: result.approval,
      output: result.result.output,
      evidenceBundle: result.result.evidenceBundle,
      evidenceJson: result.evidenceJson,
      links: {
        run: `/agents/${agent.id}/runs/${result.run.id}`,
        release: `/agents/${agent.id}/releases/${result.release.id}`,
        evidence: `/api/agents/${agent.id}/runs/${result.run.id}/evidence`,
      },
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Security audit execution failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
