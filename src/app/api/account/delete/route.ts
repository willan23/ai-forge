import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getAuthContext } from '../../../../lib/auth/session';
import { deleteUserAccountRgpd } from '../../../../lib/auth/users';
import { checkRateLimitAsync } from '../../../../lib/security/rate-limit';
import {
  assertCsrfOrigin,
  resolveApiErrorStatus,
  sanitizeApiError,
} from '../../../../lib/security/http-guards';

const DeleteAccountSchema = z
  .object({
    currentPassword: z.string().min(1).max(128),
    confirmation: z.literal('DELETE'),
    deleteOrganization: z.boolean().optional(),
  })
  .strict();

export async function DELETE(request: Request) {
  try {
    assertCsrfOrigin(request);
    const ctx = await getAuthContext();
    const rl = await checkRateLimitAsync(
      {
        userId: ctx.userId,
        organizationId: ctx.organizationId,
        endpoint: 'DELETE:/api/account/delete',
      },
      { windowMs: 60_000, maxRequests: 5 }
    );
    if (!rl.allowed) {
      return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 });
    }

    const rawBody = await request.json().catch(() => ({}));
    const parsed = DeleteAccountSchema.safeParse(rawBody);
    if (!parsed.success) {
      return NextResponse.json(
        {
          error: `Invalid request schema: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`,
        },
        { status: 400 }
      );
    }

    const res = await deleteUserAccountRgpd({
      ctx,
      currentPassword: parsed.data.currentPassword,
      deleteOrganization: parsed.data.deleteOrganization,
    });

    return NextResponse.json(res);
  } catch (e) {
    return NextResponse.json(
      { error: sanitizeApiError(e, 'Account deletion failed') },
      { status: resolveApiErrorStatus(e, 400) }
    );
  }
}
