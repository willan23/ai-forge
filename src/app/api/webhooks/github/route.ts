import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '../../../../lib/store';
import type { AuthContext } from '../../../../lib/auth/rbac';
import {
  getDecryptedTenantSecretAsync,
  verifyGitHubWebhookSignature,
} from '../../../../lib/security/vault';
import { claimWebhookEventAsync } from '../../../../lib/billing/stripe';
import { checkRateLimitAsync } from '../../../../lib/security/rate-limit';
import { sanitizeApiError } from '../../../../lib/security/http-guards';
import { executeLiveRepositoryAuditService } from '../../../../lib/services/platform';

const GitHubWebhookPayloadSchema = z
  .object({
    Zen: z.string().optional(),
    zen: z.string().optional(),
    hook_id: z.number().optional(),
    action: z.string().max(64).optional(),
    number: z.number().int().positive().optional(),
    pull_request: z
      .object({
        number: z.number().int().positive().optional(),
      })
      .passthrough()
      .optional(),
    repository: z
      .object({
        full_name: z
          .string()
          .regex(/^[a-zA-Z0-9._-]{1,100}\/[a-zA-Z0-9._-]{1,100}$/)
          .optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

export async function POST(request: Request) {
  try {
    const reqUrl = new URL(request.url);
    const organizationId =
      request.headers.get('x-aiforge-organization-id')?.trim() ||
      reqUrl.searchParams.get('organizationId')?.trim() ||
      '';
    if (!organizationId) {
      return NextResponse.json({ error: 'missing_organization_id' }, { status: 400 });
    }

    const rl = await checkRateLimitAsync(
      {
        userId: 'github-webhook',
        organizationId,
        endpoint: 'POST:/api/webhooks/github',
      },
      { windowMs: 60_000, maxRequests: 30 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
    }

    const rawBody = await request.text();
    if (rawBody.length > 1_048_576) {
      return NextResponse.json({ error: 'Payload too large' }, { status: 413 });
    }

    const eventType = request.headers.get('x-github-event') ?? 'ping';
    const signature = request.headers.get('x-hub-signature-256');
    const deliveryId = request.headers.get('x-github-delivery');

    const secret =
      (await getDecryptedTenantSecretAsync(organizationId, 'githubWebhookSecret')) ??
      process.env.GITHUB_WEBHOOK_SECRET;

    // Fail-closed HMAC verification (ACH-03 / A45): require secret & valid X-Hub-Signature-256
    if (!secret) {
      return NextResponse.json(
        {
          error:
            'Unauthorized: GitHub Webhook secret is not configured in Tenant Vault or GITHUB_WEBHOOK_SECRET',
        },
        { status: 401 }
      );
    }

    const valid = verifyGitHubWebhookSignature(rawBody, signature, secret);
    if (!valid) {
      return NextResponse.json(
        { error: 'Unauthorized: Invalid X-Hub-Signature-256 HMAC signature' },
        { status: 401 }
      );
    }

    // Anti-replay deduplication by X-GitHub-Delivery header scoped per tenant (PostgreSQL + memory)
    const deliveryKey = deliveryId ? `${organizationId}:${deliveryId}` : null;
    if (deliveryKey) {
      const claimed = await claimWebhookEventAsync('github', deliveryKey, organizationId);
      if (!claimed) {
        return NextResponse.json(
          { error: 'Duplicate webhook delivery (replay blocked)' },
          { status: 409 }
        );
      }
    }

    const parsedJson = rawBody ? JSON.parse(rawBody) : {};
    const payload = GitHubWebhookPayloadSchema.parse(parsedJson);

    const store = await getStore();
    await store.ensureSeed();
    const workspaces = await store.listWorkspaces(organizationId);
    const ctx: AuthContext = {
      userId: 'webhook:github',
      email: 'github-webhook@aiforge.local',
      organizationId,
      workspaceIds: workspaces.map((w) => w.id),
      role: 'operator',
    };

    if (eventType === 'ping') {
      return NextResponse.json({
        ok: true,
        event: 'ping',
        message: 'AI Forge GitHub Webhook receiver active and verified.',
      });
    }

    if (
      eventType === 'pull_request' &&
      ['opened', 'synchronize', 'reopened'].includes(payload.action ?? '')
    ) {
      const repo = payload.repository?.full_name ?? 'expressjs/express';
      const prNumber = payload.pull_request?.number ?? payload.number;

      const auditResult = await executeLiveRepositoryAuditService(ctx, {
        repo,
        prNumber,
        packageToScan: 'lodash',
      });

      return NextResponse.json({
        ok: true,
        event: eventType,
        action: payload.action,
        repo,
        prNumber,
        runId: auditResult.run.id,
        bundleDigest: auditResult.evidenceBundle.integrity.bundleDigest,
        approvalId: auditResult.approval.id,
      });
    }

    return NextResponse.json({
      ok: true,
      event: eventType,
      ignored: true,
      reason: 'Event or action does not trigger an automated PR security audit',
    });
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Webhook processing failed') },
      { status: 400 }
    );
  }
}
