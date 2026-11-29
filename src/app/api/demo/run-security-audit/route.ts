import { NextResponse } from 'next/server';
import { getAuthContext } from '../../../../lib/auth/session';
import { listAgentsService, startRunService } from '../../../../lib/services/platform';
import { getStore, resolveEffectiveStoreMode } from '../../../../lib/store';
import type { AuditFixtureScenario } from '../../../../lib/domain/runtime/orchestrator';

/**
 * Full vertical security audit execution persisted via the active store.
 */
export async function POST(request: Request) {
  try {
    const ctx = await getAuthContext();
    const store = await getStore();
    await store.ensureSeed();

    const body = await request.json().catch(() => ({}));
    const scenario: AuditFixtureScenario = body.scenario ?? body.fixture ?? 'sqli';
    const resource: string =
      body.resource ??
      (scenario === 'out-of-scope' ? 'evil-org/secrets' : 'org-approved/payments-api');
    const prNumber: number = Number(body.prNumber ?? 123);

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
    const message = e instanceof Error ? e.message : 'Run failed';
    return NextResponse.json(
      { error: message },
      { status: message.startsWith('Unauthorized') ? 401 : 500 }
    );
  }
}
