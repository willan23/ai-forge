/**
 * HTTP Security Guards:
 * - CSRF Origin / Host verification for state-changing requests (SEC-13)
 * - Safe relative callback URL validation against Open Redirects (A27)
 * - Error message sanitization to prevent internal path/driver leakage (SEC-16)
 */

export function getTrustedClientIp(request: Request): string {
  const xff = request.headers.get('x-forwarded-for');
  if (xff) {
    const parts = xff
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      // Rightmost entry is appended by the trusted edge proxy (e.g. Google Frontend on Cloud Run)
      return parts[parts.length - 1].slice(0, 64);
    }
  }
  const realIp = request.headers.get('x-real-ip')?.trim();
  if (realIp) return realIp.slice(0, 64);
  return 'local';
}

export function verifyCsrfOrigin(request: Request): { valid: boolean; reason?: string } {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return { valid: true };
  }

  // Block explicit cross-site browser fetches (Fetch Metadata defense-in-depth, SEC-13)
  const fetchSite = request.headers.get('sec-fetch-site')?.toLowerCase();
  if (fetchSite === 'cross-site') {
    return { valid: false, reason: 'csrf_cross_site_blocked' };
  }

  const origin = request.headers.get('origin');
  const referer = request.headers.get('referer');
  let sourceOrigin = origin;

  if (!sourceOrigin && referer) {
    try {
      sourceOrigin = new URL(referer).origin;
    } catch {
      return { valid: false, reason: 'csrf_invalid_referer_header' };
    }
  }

  // Non-browser API clients (e.g., server-to-server SDKs or Vitest) omit Origin/Referer/Sec-Fetch-Mode
  if (!sourceOrigin) {
    return { valid: true };
  }

  try {
    const originUrl = new URL(sourceOrigin);
    const rawHost = request.headers.get('host');
    const forwardedHost = request.headers.get('x-forwarded-host');
    const nextAuthHost = process.env.NEXTAUTH_URL
      ? new URL(process.env.NEXTAUTH_URL).host
      : null;

    const hostHeader =
      rawHost ??
      (forwardedHost && (process.env.AI_FORGE_TRUST_PROXY_HOST === '1' || forwardedHost === nextAuthHost)
        ? forwardedHost
        : new URL(request.url).host);

    const allowedOrigins = (process.env.AI_FORGE_ALLOWED_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    if (allowedOrigins.includes(sourceOrigin)) {
      return { valid: true };
    }

    if (hostHeader && originUrl.host === hostHeader) {
      return { valid: true };
    }

    // Allow localhost <-> 127.0.0.1 equivalence in local development / Playwright
    const isLocalOrigin =
      originUrl.hostname === 'localhost' || originUrl.hostname === '127.0.0.1';
    const isLocalHost =
      hostHeader.startsWith('localhost:') ||
      hostHeader.startsWith('127.0.0.1:') ||
      hostHeader === 'localhost' ||
      hostHeader === '127.0.0.1';

    if (isLocalOrigin && isLocalHost && process.env.NODE_ENV !== 'production') {
      return { valid: true };
    }

    return {
      valid: false,
      reason: `csrf_origin_mismatch: origin ${originUrl.host} does not match host ${hostHeader}`,
    };
  } catch {
    return { valid: false, reason: 'csrf_invalid_origin_header' };
  }
}

export function assertCsrfOrigin(request: Request): void {
  const res = verifyCsrfOrigin(request);
  if (!res.valid) {
    throw new Error(`Forbidden: ${res.reason}`);
  }
}

export function isSafeCallbackPath(rawUrl: string | null | undefined): string {
  if (!rawUrl || typeof rawUrl !== 'string') return '/';
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('/') && !trimmed.startsWith('//') && !trimmed.includes('\\')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
      return `${parsed.pathname}${parsed.search}`;
    }
  } catch {
    // Fall through
  }
  return '/';
}

const SAFE_ERROR_PATTERNS = [
  /^Forbidden/i,
  /^Unauthorized/i,
  /^Rate limit/i,
  /^Invalid/i,
  /^Missing/i,
  /^Approval/i,
  /^Agent/i,
  /^Workspace/i,
  /^Release/i,
  /^Run/i,
  /^Commit/i,
  /^ChangeProposal/i,
  /^kill_switch_active/i,
  /^four_eyes_violation/i,
  /^ssrf_/i,
  /^only_https_allowed/i,
  /^csrf_/i,
  /^quota_exceeded/i,
  /^missing_credential_signature/i,
  /^cannot_/i,
  /^member_not_found/i,
  /^registration_unavailable/i,
  /^mfa_/i,
  /^password_/i,
  /^new_password_/i,
  /^email_/i,
  /^oidc_/i,
  /required/i,
  /not found/i,
];

export function sanitizeApiError(error: unknown, fallback = 'Request failed'): string {
  if (!(error instanceof Error)) return fallback;
  const msg = error.message;
  if (SAFE_ERROR_PATTERNS.some((re) => re.test(msg))) {
    return msg;
  }
  // Mask raw filesystem paths or SQL/Prisma stack snippets
  if (msg.includes('Prisma') || msg.includes('ECONNREFUSED') || /[A-Za-z]:\\|\/app\/\.data/.test(msg)) {
    return fallback;
  }
  return msg.slice(0, 240);
}

/**
 * Maps a sanitized API error message to an appropriate fail-closed HTTP status code.
 */
export function resolveApiErrorStatus(error: unknown, defaultStatus = 400): number {
  const msg = error instanceof Error ? error.message : '';
  if (msg.startsWith('Unauthorized')) return 401;
  if (msg.startsWith('quota_exceeded')) return 402;
  if (msg.startsWith('Forbidden') || msg.startsWith('four_eyes_violation')) return 403;
  if (msg === 'kill_switch_active') return 423;
  if (/not found/i.test(msg)) return 404;
  return defaultStatus;
}

