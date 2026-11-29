'use client';

import { FormEvent, Suspense, useEffect, useState } from 'react';
import { signIn } from 'next-auth/react';
import { useRouter, useSearchParams } from 'next/navigation';
import { isSafeCallbackPath } from '../../lib/security/http-guards';

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const callbackUrl = isSafeCallbackPath(searchParams.get('callbackUrl'));
  const authError = searchParams.get('error');

  const [mode, setMode] = useState<'login' | 'register'>('login');

  // Login state (clean production fields — no pre-filled demo credentials)
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [oidcProviderName, setOidcProviderName] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(
    authError ? 'Credenciais inválidas ou sessão expirada.' : null
  );

  // Self-serve Registration state
  const [regName, setRegName] = useState('');
  const [regOrgName, setRegOrgName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regPassword, setRegPassword] = useState('');
  const [regSuccess, setRegSuccess] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/auth/providers')
      .then((r) => (r.ok ? r.json() : null))
      .then((providers: Record<string, { id?: string; name?: string }> | null) => {
        if (active && providers?.oidc) {
          setOidcProviderName(providers.oidc.name || 'SSO Enterprise (OIDC)');
        }
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const result = await signIn('credentials', {
        email,
        password,
        totpCode: mfaRequired || totpCode.trim() ? totpCode.trim() : undefined,
        redirect: false,
        callbackUrl,
      });
      if (!result || result.error) {
        if (result?.error === 'mfa_required') {
          setMfaRequired(true);
          setError('Autenticação Multifator (MFA) obrigatória. Introduza o código TOTP de 6 dígitos.');
          return;
        }
        if (result?.error === 'invalid_mfa_code') {
          setMfaRequired(true);
          setError('Código MFA inválido ou expirado.');
          return;
        }
        setError('Email ou password incorrectos.');
        return;
      }
      router.push(callbackUrl);
      router.refresh();
    } catch {
      setError('Falha ao autenticar. Tente novamente.');
    } finally {
      setSubmitting(false);
    }
  }

  async function onRegisterSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setRegSuccess(null);
    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: regName,
          organizationName: regOrgName,
          email: regEmail,
          password: regPassword,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Falha ao registar organização.');
        return;
      }
      setRegSuccess(
        `Organização "${data.organization.name}" provisionada com sucesso (${data.organization.id}). A autenticar…`
      );
      const signInRes = await signIn('credentials', {
        email: regEmail,
        password: regPassword,
        redirect: false,
        callbackUrl,
      });
      if (signInRes && !signInRes.error) {
        router.push(callbackUrl);
        router.refresh();
      } else {
        setEmail(regEmail);
        setPassword(regPassword);
        setMode('login');
      }
    } catch {
      setError('Erro de rede ao criar organização.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-page">
      <div className="login-panel panel">
        <div className="brand" style={{ marginBottom: 16 }}>
          <div className="brand-name">AI Forge</div>
          <div className="brand-sub">Trust · Release · Evidence · Multi-Tenant SaaS</div>
        </div>

        <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
          <button
            type="button"
            className={`btn btn-sm ${mode === 'login' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => {
              setMode('login');
              setError(null);
            }}
          >
            Sessão Existente
          </button>
          <button
            type="button"
            className={`btn btn-sm ${mode === 'register' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => {
              setMode('register');
              setError(null);
            }}
          >
            Criar Empresa (Self-Serve SaaS)
          </button>
        </div>

        {mode === 'login' ? (
          <>
            <h1 style={{ margin: '0 0 8px', fontSize: 24, letterSpacing: '-0.03em' }}>Entrar</h1>
            <p style={{ margin: '0 0 20px', color: 'var(--text-secondary)', fontSize: 14 }}>
              Autenticação protegida por KDF scrypt + cookies HttpOnly. Registe a sua própria
              empresa na aba acima ou use uma conta do workspace.
            </p>

            <form className="login-form" onSubmit={onSubmit}>
              <label className="field">
                <span>Email Corporativo</span>
                <input
                  type="email"
                  name="email"
                  autoComplete="username"
                  placeholder="nome@empresa.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </label>
              <label className="field">
                <span>Password</span>
                <input
                  type="password"
                  name="password"
                  autoComplete="current-password"
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </label>

              {mfaRequired ? (
                <label className="field">
                  <span>Código MFA (TOTP · 6 dígitos)</span>
                  <input
                    type="text"
                    name="totpCode"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    placeholder="123456"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    required
                  />
                </label>
              ) : null}

              {error ? (
                <div className="login-error" role="alert">
                  {error}
                </div>
              ) : null}

              <button className="btn btn-primary" type="submit" disabled={submitting}>
                {submitting ? 'A autenticar…' : 'Entrar'}
              </button>

              {oidcProviderName ? (
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={submitting}
                  onClick={() => signIn('oidc', { callbackUrl })}
                >
                  {oidcProviderName}
                </button>
              ) : null}
            </form>

            <div className="login-hints mono" style={{ marginTop: 20 }}>
              <div style={{ color: 'var(--trust)' }}>
                ● KDF scrypt (N=16384) + CSPRNG 16-Byte Salt · MFA TOTP RFC 6238
              </div>
              <div style={{ marginTop: 6, color: 'var(--text-secondary)' }}>
                {oidcProviderName
                  ? `SSO OIDC ativo (${oidcProviderName}) com PKCE/Nonce.`
                  : 'OIDC SSO enterprise ativa-se automaticamente ao configurar OIDC_ISSUER/CLIENT_ID/SECRET.'}
              </div>
            </div>
          </>
        ) : (
          <>
            <h1 style={{ margin: '0 0 8px', fontSize: 24, letterSpacing: '-0.03em' }}>
              Registar Organização SaaS
            </h1>
            <p style={{ margin: '0 0 18px', color: 'var(--text-secondary)', fontSize: 14 }}>
              Cria um Tenant isolado com 3 ambientes (Dev/Staging/Prod), Cofre BYOK AES-256-GCM e
              agente Security PR Auditor pronto a usar.
            </p>

            <form className="login-form" onSubmit={onRegisterSubmit}>
              <label className="field">
                <span>Seu Nome Completo</span>
                <input
                  type="text"
                  name="fullName"
                  placeholder="Ana Silva (CISO)"
                  value={regName}
                  onChange={(e) => setRegName(e.target.value)}
                  required
                />
              </label>
              <label className="field">
                <span>Nome da Empresa / Organização</span>
                <input
                  type="text"
                  name="organizationName"
                  placeholder="Fintech Europeia S.A."
                  value={regOrgName}
                  onChange={(e) => setRegOrgName(e.target.value)}
                  required
                />
              </label>
              <label className="field">
                <span>Email Corporativo</span>
                <input
                  type="email"
                  name="registerEmail"
                  placeholder="ana.silva@fintech.pt"
                  value={regEmail}
                  onChange={(e) => setRegEmail(e.target.value)}
                  required
                />
              </label>
              <label className="field">
                <span>Password (mín. 8 caracteres · KDF scrypt)</span>
                <input
                  type="password"
                  name="registerPassword"
                  placeholder="••••••••••••"
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  minLength={8}
                  required
                />
              </label>
              <div className="field">
                <span>Plano Inicial (Provisionamento Seguro)</span>
                <div className="badge trust" style={{ padding: '10px 12px' }}>
                  Starter ($99/mês · 100 Governed Runs) — Upgrade via Stripe Checkout em Settings
                </div>
              </div>

              {error ? (
                <div className="login-error" role="alert">
                  {error}
                </div>
              ) : null}

              {regSuccess ? (
                <div className="badge trust" style={{ padding: 10 }}>
                  {regSuccess}
                </div>
              ) : null}

              <button className="btn btn-primary" type="submit" disabled={submitting}>
                {submitting ? 'A provisionar Tenant…' : 'Criar Empresa & Entrar'}
              </button>
            </form>
          </>
        )}
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="login-page">
          <div className="login-panel panel">A carregar…</div>
        </div>
      }
    >
      <LoginForm />
    </Suspense>
  );
}
