import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../lib/auth/session';
import {
  createAgentService,
  listAgentsService,
  listWorkspacesService,
} from '../../../lib/services/platform';
import { computeDigest } from '../../../lib/domain/manifest/digest';
import { getStore, resolveEffectiveStoreMode } from '../../../lib/store';
import { checkRateLimit } from '../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../lib/security/http-guards';

const CreateAgentSchema = z
  .object({
    slug: z.string().min(2).max(80).regex(/^[a-z0-9-]+$/),
    name: z.string().min(2).max(120),
    workspaceId: z.string().min(1).max(120).optional(),
    manifest: z.unknown().optional(),
  })
  .strict();

export async function GET(request: Request) {
  try {
    const ctx = await getAuthContext();
    const rl = checkRateLimit({
      userId: ctx.userId,
      organizationId: ctx.organizationId,
      endpoint: 'GET:/api/agents',
    });
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const { searchParams } = new URL(request.url);
    const workspaceId = searchParams.get('workspaceId') ?? undefined;

    const [agents, workspaces] = await Promise.all([
      listAgentsService(ctx, workspaceId),
      listWorkspacesService(ctx),
    ]);
    const wsMap = new Map(workspaces.map((w) => [w.id, w]));
    const store = await getStore();

    const enriched = await Promise.all(
      agents.map(async (a) => {
        const [releases, commits, runs] = await Promise.all([
          store.listReleases(a.id),
          store.listCommits(a.id),
          store.listRuns(a.id),
        ]);
        const last = releases[0];
        const headCommit = commits[0];
        const ws = wsMap.get(a.workspaceId);
        return {
          ...a,
          workspaceName: ws?.name ?? 'Platform Security',
          environment: ws?.environment ?? 'development',
          autonomyLevel: headCommit?.manifestJson?.spec?.autonomy?.level ?? 2,
          approvalPolicy: headCommit?.manifestJson?.spec?.autonomy?.approvalPolicy ?? 'risk-based',
          lastReleaseDigest: last?.releaseDigest ?? null,
          lastReleaseVersion: last?.version ?? null,
          lastReleaseStatus: last?.status ?? null,
          runCount: runs.length,
          storeMode: resolveEffectiveStoreMode(store.mode),
        };
      })
    );
    return NextResponse.json({
      agents: enriched,
      workspaces,
      storeMode: resolveEffectiveStoreMode(store.mode),
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to list agents') },
      { status: resolveApiErrorStatus(e, 403) }
    );
  }
}

export async function POST(request: Request) {
  try {
    assertCsrfOrigin(request);
    const ctx = await getAuthContext();
    const rl = checkRateLimit(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'POST:/api/agents',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'rate_limit_exceeded' }, { status: 429 });
    }

    const body = CreateAgentSchema.parse(await request.json());
    const agent = await createAgentService(ctx, {
      slug: body.slug,
      name: body.name,
      workspaceId: body.workspaceId,
      manifest: body.manifest as Parameters<typeof createAgentService>[1]['manifest'],
    });
    return NextResponse.json({
      agent,
      manifestDigest: body.manifest ? computeDigest(body.manifest) : null,
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Failed to create agent') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
