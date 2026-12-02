'use client';

import { FormEvent, Suspense, useEffect, useState, useSyncExternalStore } from 'react';
import { signIn } from 'next-auth/react';
import { useRouter, useSearchParams } from 'next/navigation';
import { isSafeCallbackPath } from '../../lib/security/http-guards';
import { ThreeBackground } from '../../components/three/ThreeBackground';
import { ThreeDHeroObject } from '../../components/three/ThreeDHeroObject';
import { TiltCard } from '../../components/three/TiltCard';

const emptySubscribe = () => () => {};

function LoginForm() {
  const hydrated = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false
  );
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
          setError(
            'Autenticação Multifator (MFA) obrigatória. Introduza o código TOTP de 6 dígitos.'
          );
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
    <div className="login-stage">
      <ThreeBackground />

      <div className="login-grid">
        <section className="login-hero" aria-label="AI Forge Security Architecture">
          <div className="login-hero-kicker">
            <span className="brand-mark" />
            AI Forge · Multi-Tenant Control Plane
          </div>

          <h2 className="login-hero-title">
            Governança Determinística &amp; Evidência Criptográfica 3D
          </h2>

          <p className="login-hero-sub">
            Orquestre agentes autónomos com Policy Enforcement Point de 9 regras, cofres BYOK
            AES-256-GCM isolados por Tenant, MFA RFC 6238 e atestação assimétrica Ed25519 + SHA-256.
          </p>

          <TiltCard maxTilt={5}>
            <div className="hero-3d-stage">
              <ThreeDHeroObject />
              <div className="hero-3d-caption mono">
                <span>● Núcleo 3D Interativo (Arraste para rodar)</span>
                <span>PEP + Ed25519</span>
              </div>
            </div>
          </TiltCard>

          <div className="login-pillars">
            <TiltCard maxTilt={8}>
              <div className="login-pillar-card">
                <strong>9-Rule PEP Engine</strong>
                <span>Avaliação determinística com aprovação Four-Eyes HITL</span>
              </div>
            </TiltCard>
            <TiltCard maxTilt={8}>
              <div className="login-pillar-card">
                <strong>BYOK AES-256-GCM</strong>
                <span>Segredos cifrados por tenant + PostgreSQL RLS ativo</span>
              </div>
            </TiltCard>
            <TiltCard maxTilt={8}>
              <div className="login-pillar-card">
                <strong>Ed25519 + RGPD</strong>
                <span>Provas imutáveis, MFA TOTP e portabilidade completa</span>
              </div>
            </TiltCard>
          </div>
        </section>

        <div className="login-auth-column">
          <TiltCard maxTilt={3}>
            <div className="login-panel">
              <div className="brand" style={{ marginBottom: 16 }}>
                <div className="brand-name">
                  <span className="brand-mark" />
                  AI Forge
                </div>
                <div className="brand-sub">Trust · Release · Evidence · Multi-Tenant SaaS</div>
              </div>

              <div className="login-tabs">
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
                  <h1 style={{ margin: '0 0 8px', fontSize: 23, letterSpacing: '-0.03em' }}>
                    Entrar
                  </h1>
                  <p style={{ margin: '0 0 18px', color: 'var(--text-secondary)', fontSize: 13.5 }}>
                    Autenticação protegida por KDF scrypt + cookies HttpOnly. Registe a sua própria
                    empresa na aba acima ou use uma conta do workspace.
                  </p>

                  <form className="login-form" method="post" onSubmit={onSubmit}>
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

                    <button
                      className="btn btn-primary"
                      type="submit"
                      disabled={!hydrated || submitting}
                    >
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

                  <div className="login-hints mono" style={{ marginTop: 18 }}>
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
                  <h1 style={{ margin: '0 0 8px', fontSize: 23, letterSpacing: '-0.03em' }}>
                    Registar Organização SaaS
                  </h1>
                  <p style={{ margin: '0 0 16px', color: 'var(--text-secondary)', fontSize: 13.5 }}>
                    Cria um Tenant isolado com 3 ambientes (Dev/Staging/Prod), Cofre BYOK AES-256-GCM
                    e agente Security PR Auditor pronto a usar.
                  </p>

                  <form className="login-form" method="post" onSubmit={onRegisterSubmit}>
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
                      <div className="login-plan-callout">
                        <strong>Starter ($99/mês · 100 Governed Runs)</strong>
                        <span>Upgrade imediato via Stripe Checkout disponível em Settings.</span>
                      </div>
                    </div>

                    {error ? (
                      <div className="login-error" role="alert">
                        {error}
                      </div>
                    ) : null}

                    {regSuccess ? (
                      <div className="login-plan-callout">{regSuccess}</div>
                    ) : null}

                    <button
                      className="btn btn-primary"
                      type="submit"
                      disabled={!hydrated || submitting}
                    >
                      {submitting ? 'A provisionar Tenant…' : 'Criar Empresa & Entrar'}
                    </button>
                  </form>
                </>
              )}
            </div>
          </TiltCard>
        </div>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="login-stage">
          <div className="login-panel" style={{ maxWidth: 440 }}>
            A carregar…
          </div>
        </div>
      }
    >
      <LoginForm />
    </Suspense>
  );
}
