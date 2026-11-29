import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../lib/auth/session';
import { executeLiveRepositoryAuditService } from '../../../../lib/services/platform';
import { checkRateLimit } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const LiveAuditRepoSchema = z
  .object({
    agentId: z.string().min(1).max(128).optional(),
    repo: z
      .string()
      .min(3)
      .max(201)
      .regex(/^[a-zA-Z0-9._-]{1,100}\/[a-zA-Z0-9._-]{1,100}$/, {
        message: 'Repository must be in strict owner/repo format',
      })
      .refine((v) => !v.includes('..'), { message: 'Path traversal not allowed' })
      .optional(),
    prNumber: z.union([z.number().int().positive(), z.string().regex(/^\d+$/)]).optional(),
    packageToScan: z.string().min(1).max(160).optional(),
    versionToScan: z.string().min(1).max(64).optional(),
    searchQuery: z.string().min(1).max(200).optional(),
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
        endpoint: 'POST /api/live/audit-repo',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
    }

    const rawBody = await request.json().catch(() => ({}));
    const body = LiveAuditRepoSchema.parse(rawBody);
    const repo = (body.repo ?? 'expressjs/express').trim();

    const result = await executeLiveRepositoryAuditService(ctx, {
      agentId: body.agentId,
      repo,
      prNumber: body.prNumber ? Number(body.prNumber) : undefined,
      packageToScan: body.packageToScan,
      versionToScan: body.versionToScan,
      searchQuery: body.searchQuery,
    });

    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Live repository audit failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
