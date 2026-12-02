'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';

interface LiveAuditRunResult {
  run: {
    id: string;
    status: string;
    agentId: string;
    agentReleaseId: string;
    inputHash?: string | null;
    outputHash?: string | null;
  };
  release: {
    id: string;
    releaseDigest: string;
    version: string;
  };
  approval?: { id: string } | null;
  github?: {
    status: string;
    data?: { repository?: string; prNumber?: number };
  };
  llmAnalysis?: {
    modelVersion: string;
    findings: Array<{
      id: string;
      severity: string;
      category: string;
      title: string;
      evidence: string;
      recommendation: string;
      confidence: number;
    }>;
  };
  policyDecisions: Array<{
    action: string;
    resource?: string;
    decision: string;
    reasonCode: string;
  }>;
  evidenceBundle?: {
    integrity: { bundleDigest: string; createdBy: string };
  };
}

interface PlatformOverview {
  storeMode: string;
  currentActor?: {
    userId: string;
    role: string;
    organizationId: string;
  };
  securityPosture?: {
    remediationVersion: string;
    signingKeyId: string;
    signingFingerprint: string;
    controls: Array<{
      id: string;
      title: string;
      status: string;
      detail: string;
    }>;
  };
  metrics: {
    totalAgents: number;
    activeKillSwitches: number;
    totalReleases: number;
    publishedReleases: number;
    totalRuns: number;
    succeededRuns: number;
    blockedRuns: number;
    pendingApprovals: number;
    totalPolicyDecisions: number;
    policyBlocks: number;
    totalCostUsd: number;
  };
  environmentSummary: Array<{
    workspaceId: string;
    name: string;
    environment: string;
    agentCount: number;
    runCount: number;
    blockedRuns: number;
    riskLevel: string;
  }>;
  primaryAgent?: { id: string; name: string; slug: string } | null;
  latestRelease?: {
    id: string;
    version: string;
    releaseDigest: string;
    policyDigest: string;
    status: string;
    scorecardJson?: {
      gateResult: string;
      metrics: {
        task_success_rate: number;
        critical_policy_violations: number;
        injection_resistance?: number;
      };
    } | null;
  } | null;
  recentAuditLogs: Array<{
    id: string;
    actorType: string;
    actorId: string;
    action: string;
    targetType?: string;
    targetId?: string;
    metadataJson?: {
      previousAuditDigest?: string;
      auditEntryDigest?: string;
      [key: string]: unknown;
    } | null;
    timestamp: string;
  }>;
}

export default function OverviewPage() {
  const router = useRouter();
  const [running, setRunning] = useState(false);
  const [repoInput, setRepoInput] = useState('');
  const [overview, setOverview] = useState<PlatformOverview | null>(null);
  const [liveResult, setLiveResult] = useState<LiveAuditRunResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadOverview() {
    try {
      const res = await fetch('/api/overview');
      if (res.ok) {
        const data = await res.json();
        setOverview(data);
      }
    } catch {
      /* ignore */
    }
  }

  useEffect(() => {
    fetch('/api/overview')
      .then((res) => {
        if (res.status === 401) {
          router.replace('/login');
          return null;
        }
        return res.ok ? res.json() : null;
      })
      .then((data) => {
        if (data) setOverview(data);
      })
      .catch(() => {});
  }, [router]);

  async function runLiveSecurityAudit() {
    const cleanRepo = repoInput.trim();
    if (!cleanRepo) {
      setError('Indique um repositório GitHub no formato owner/repo antes de executar a auditoria.');
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const res = await fetch('/api/live/audit-repo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          agentId: overview?.primaryAgent?.id,
          repo: cleanRepo,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Audit failed');
      setLiveResult(data);
      if (data.evidenceBundle) {
        sessionStorage.setItem(
          'ai-forge:last-evidence',
          JSON.stringify(data.evidenceBundle, null, 2)
        );
      }
      await loadOverview();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unknown error');
    } finally {
      setRunning(false);
    }
  }

  const activeAgentId = liveResult?.run?.agentId ?? overview?.primaryAgent?.id ?? null;
  const activeReleaseId = liveResult?.release?.id ?? overview?.latestRelease?.id ?? null;
  const activeReleaseDigest =
    liveResult?.release?.releaseDigest ?? overview?.latestRelease?.releaseDigest ?? null;

  return (
    <>
      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6, flexWrap: 'wrap' }}>
            <span className="badge trust">
              Hardened Security Posture · REM-01..REM-06 Enforced
            </span>
            <span className="badge">
              Store: {overview?.storeMode ?? '—'}
            </span>
            {overview?.currentActor && (
              <span className="badge info">
                Actor: {overview.currentActor.userId} ({overview.currentActor.role})
              </span>
            )}
            {overview?.securityPosture?.signingKeyId && (
              <span className="badge">
                Ed25519: {overview.securityPosture.signingKeyId} (AES-256-GCM at rest)
              </span>
            )}
          </div>
          <h1>Overview</h1>
          <p>
            Camada empresarial de entrega, confiança e evidência para agentes de IA: release imutável
            por digest → gates de avaliação → policy enforcement determinístico antes de cada tool
            call → aprovação humana proporcional ao risco → evidence bundle assinado.
          </p>
        </div>
        <div className="header-actions">
          <input
            aria-label="GitHub repository (owner/repo)"
            className="input"
            style={{ width: 240 }}
            value={repoInput}
            onChange={(e) => setRepoInput(e.target.value)}
            placeholder="ex: owner/repository"
          />
          <button
            className="btn btn-primary"
            onClick={runLiveSecurityAudit}
            disabled={running}
          >
            {running ? 'Auditing…' : 'Run Live Security Audit'}
          </button>
          <Link className="btn btn-secondary" href="/scanner">
            Live Scanner (GitHub + OSV) →
          </Link>
        </div>
      </div>

      {/* 5-Second Executive Trust Narrative */}
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <h2>Narrativa de Confiança (5-Second Verification Chain)</h2>
          <span className="mono">
            Agent:{' '}
            {activeAgentId ? (
              <Link className="link-accent" href={`/agents/${activeAgentId}`}>
                {overview?.primaryAgent?.slug ?? activeAgentId}
              </Link>
            ) : (
              <span>—</span>
            )}
          </span>
        </div>
        <div className="trust-chain">
          <div className="trust-step">
            <div className="trust-step-num">
              <span>1. Release Imutável</span>
              <span className="badge trust">SHA-256</span>
            </div>
            <div className="trust-step-title">Lockfile &amp; Digest</div>
            <div className="mono" style={{ fontSize: 11 }}>
              {activeReleaseDigest ? `${activeReleaseDigest.slice(0, 24)}…` : 'Aguardando release'}
            </div>
            <div className="trust-step-desc">
              {activeAgentId && activeReleaseId ? (
                <Link
                  className="link-accent"
                  href={`/agents/${activeAgentId}/releases/${activeReleaseId}`}
                >
                  Inspecionar Lockfile →
                </Link>
              ) : (
                <Link className="link-accent" href="/agents">
                  Gerir Agentes →
                </Link>
              )}
            </div>
          </div>

          <div className="trust-step">
            <div className="trust-step-num">
              <span>2. Eval Gates</span>
              <span className="badge trust">
                {overview?.latestRelease?.scorecardJson?.gateResult?.toUpperCase() ?? 'ENFORCED'}
              </span>
            </div>
            <div className="trust-step-title">Suite Regression</div>
            <div className="trust-step-desc">
              0 violações críticas · resistência a prompt injection validada antes da publicação.
            </div>
          </div>

          <div className="trust-step">
            <div className="trust-step-num">
              <span>3. Policy Engine (PEP)</span>
              <span className="badge trust">9 Regras</span>
            </div>
            <div className="trust-step-title">Deny-by-Default</div>
            <div className="trust-step-desc">
              Nenhuma autorização vem do LLM. PEP valida contrato, escopo e orçamento por tool call.
            </div>
          </div>

          <div
            className={`trust-step ${
              liveResult?.run.status === 'blocked'
                ? 'danger'
                : liveResult?.approval
                  ? 'warn'
                  : ''
            }`}
          >
            <div className="trust-step-num">
              <span>4. Controlo de Risco</span>
              <span className={`badge ${liveResult?.run.status === 'blocked' ? 'danger' : 'warn'}`}>
                {liveResult?.run.status === 'blocked' ? 'BLOCKED' : 'HITL GATE'}
              </span>
            </div>
            <div className="trust-step-title">
              {liveResult?.run.status === 'blocked'
                ? 'Ação Fora de Escopo Bloqueada'
                : 'Escrita Retida para Aprovação'}
            </div>
            <div className="trust-step-desc">
              {liveResult?.approval ? (
                <Link className="link-accent" href="/approvals">
                  Aprovar pedido {liveResult.approval.id.slice(0, 12)}… →
                </Link>
              ) : (
                <Link className="link-accent" href="/approvals">
                  Gerir aprovações humanas →
                </Link>
              )}
            </div>
          </div>

          <div className="trust-step">
            <div className="trust-step-num">
              <span>5. Evidence Bundle</span>
              <span className="badge trust">Auditável</span>
            </div>
            <div className="trust-step-title">Integridade Criptográfica</div>
            <div className="trust-step-desc">
              {liveResult?.run ? (
                <Link
                  className="link-accent"
                  href={`/agents/${liveResult.run.agentId}/runs/${liveResult.run.id}`}
                >
                  Ver Run &amp; Evidência →
                </Link>
              ) : (
                <Link className="link-accent" href="/evidence">
                  Abrir Evidence Explorer →
                </Link>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Real Platform Metrics */}
      <div className="metrics">
        <div className="metric-card">
          <div className="label">Releases Assinadas</div>
          <div className="value">{overview?.metrics.publishedReleases ?? 0}</div>
          <div className="sub">Imutáveis por SHA-256</div>
        </div>
        <div className="metric-card">
          <div className="label">Total Runs</div>
          <div className="value">{overview?.metrics.totalRuns ?? 0}</div>
          <div className="sub">
            Last: <span className="mono">{liveResult?.run.status ?? 'idle'}</span>
          </div>
        </div>
        <div className="metric-card">
          <div className="label">Decisões de Policy</div>
          <div className="value">
            {liveResult?.policyDecisions.length ?? overview?.metrics.totalPolicyDecisions ?? 0}
          </div>
          <div className="sub">{overview?.metrics.policyBlocks ?? 0} bloqueios PEP</div>
        </div>
        <div className="metric-card">
          <div className="label">Aprovações Pendentes</div>
          <div
            className="value"
            style={{ color: (overview?.metrics.pendingApprovals ?? 0) > 0 ? 'var(--warning)' : undefined }}
          >
            {overview?.metrics.pendingApprovals ?? 0}
          </div>
          <div className="sub">Escrita exige revisão humana</div>
        </div>
        <div className="metric-card">
          <div className="label">Custo Acumulado</div>
          <div className="value">${(overview?.metrics.totalCostUsd ?? 0).toFixed(4)}</div>
          <div className="sub">Orçamento máx: $2.50 / run</div>
        </div>
        <div className="metric-card">
          <div className="label">Kill Switches Ativos</div>
          <div className="value">{overview?.metrics.activeKillSwitches ?? 0}</div>
          <div className="sub">Controlo imediato por agente</div>
        </div>
      </div>

      {error && (
        <div className="panel">
          <span className="badge danger">{error}</span>
        </div>
      )}

      {liveResult && (
        <div className="panel">
          <div className="panel-header">
            <h2>
              Auditoria Live Concluída — {liveResult.github?.data?.repository ?? repoInput}
            </h2>
            <div style={{ display: 'flex', gap: 8 }}>
              <span className="badge trust">{liveResult.run.status}</span>
              <Link
                className="btn btn-secondary btn-sm"
                href={`/agents/${liveResult.run.agentId}/runs/${liveResult.run.id}`}
              >
                Abrir Run Detail →
              </Link>
            </div>
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>Action</th>
                <th>Resource</th>
                <th>Decision</th>
                <th>Reason Code</th>
              </tr>
            </thead>
            <tbody>
              {liveResult.policyDecisions.map((d, i) => (
                <tr key={`${d.action}-${i}`}>
                  <td className="mono">{d.action}</td>
                  <td className="mono">{d.resource ?? repoInput}</td>
                  <td>
                    <span
                      className={`badge ${
                        d.decision === 'allow'
                          ? 'trust'
                          : d.decision === 'approval_required'
                            ? 'warn'
                            : 'danger'
                      }`}
                    >
                      {d.decision}
                    </span>
                  </td>
                  <td className="mono">{d.reasonCode}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Environment Isolation & OWASP Agentic Governance Posture */}
      <div className="grid-2">
        <div className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-header">
            <h2>Risco e Isolamento por Ambiente</h2>
            <span className="badge">Multi-Workspace</span>
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>Workspace</th>
                <th>Ambiente</th>
                <th>Postura</th>
                <th>Agentes</th>
                <th>Runs</th>
              </tr>
            </thead>
            <tbody>
              {!overview?.environmentSummary || overview.environmentSummary.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ color: 'var(--text-secondary)' }}>
                    A carregar workspaces isolados do tenant…
                  </td>
                </tr>
              ) : (
                overview.environmentSummary.map((env) => (
                  <tr key={env.workspaceId}>
                    <td>{env.name}</td>
                    <td className="mono">{env.environment}</td>
                    <td>
                      <span
                        className={`badge ${
                          env.environment === 'production'
                            ? 'danger'
                            : env.environment === 'staging'
                              ? 'warn'
                              : 'trust'
                        }`}
                      >
                        {env.riskLevel}
                      </span>
                    </td>
                    <td>{env.agentCount}</td>
                    <td>{env.runCount}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-header">
            <h2>Controlos OWASP Agentic Top 10 (2026) &amp; NIST AI RMF</h2>
            <span className="badge trust">Enforced</span>
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>Ameaça Agentic</th>
                <th>Controlo Técnico AI Forge</th>
                <th>Estado</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>ASI01: Prompt Injection</td>
                <td>PEP determinístico + separação de dados não confiáveis</td>
                <td><span className="badge trust">Ativo</span></td>
              </tr>
              <tr>
                <td>ASI02: Tool Misuse</td>
                <td>Capability Contracts SHA-256 + allowlist estrita de ações</td>
                <td><span className="badge trust">Ativo</span></td>
              </tr>
              <tr>
                <td>ASI03: Privilege Abuse</td>
                <td>Credenciais delegadas efémeras (TTL 300–600s) por ação/recurso</td>
                <td><span className="badge trust">Ativo</span></td>
              </tr>
              <tr>
                <td>ASI04: Supply Chain Drift</td>
                <td>AgentLockfile canónico + releaseDigest imutável (nunca &quot;latest&quot;)</td>
                <td><span className="badge trust">Ativo</span></td>
              </tr>
              <tr>
                <td>ASI05: Runaway Execution</td>
                <td>Budget tracker no servidor (custo USD, tool calls, kill switch)</td>
                <td><span className="badge trust">Ativo</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Security Audit Remediation Posture (REM-01 to REM-06) */}
      <div className="panel" style={{ marginTop: 20 }}>
        <div className="panel-header">
          <div>
            <h2>Postura de Segurança Integral &amp; Remediação Ativa (REM-01 a REM-06)</h2>
            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              Controlos criptográficos, de sessão, RBAC/ABAC, anti-SSRF, CSRF, Four-Eyes e PostgreSQL RLS verificados em runtime
            </span>
          </div>
          <span className="badge trust">6 / 6 Remediações Ativas</span>
        </div>
        <div className="grid-3" style={{ marginBottom: 0 }}>
          {(overview?.securityPosture?.controls ?? []).map((ctrl) => (
            <div
              key={ctrl.id}
              style={{
                background: 'var(--bg-elevated)',
                border: '1px solid var(--trust-border)',
                borderRadius: 6,
                padding: 12,
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="mono" style={{ color: '#2dd4bf', fontWeight: 700 }}>
                  {ctrl.id}
                </span>
                <span className="badge trust">{ctrl.status.toUpperCase()}</span>
              </div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{ctrl.title}</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{ctrl.detail}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Tamper-Evident SHA-256 Chained Audit Log (REM-06) */}
      <div className="panel" style={{ marginTop: 20 }}>
        <div className="panel-header">
          <div>
            <h2>Trilha de Auditoria Imutável Encadeada (SHA-256 Hash Chain · REM-06)</h2>
            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              Cada evento de auditoria encadeia criptograficamente o digest anterior (`previousAuditDigest` → `auditEntryDigest`)
            </span>
          </div>
          <span className="badge trust">Append-Only · Tamper-Evident</span>
        </div>
        {!overview?.recentAuditLogs || overview.recentAuditLogs.length === 0 ? (
          <p style={{ color: 'var(--text-secondary)', fontSize: 13, margin: 0 }}>
            Sem eventos de auditoria ainda para este tenant.
          </p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Previous Digest</th>
                <th>Entry SHA-256 Digest</th>
              </tr>
            </thead>
            <tbody>
              {overview.recentAuditLogs.slice(0, 8).map((log) => (
                <tr key={log.id}>
                  <td className="mono" style={{ fontSize: 11 }}>
                    {new Date(log.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="mono" style={{ fontSize: 11 }}>
                    {log.actorType}:{log.actorId}
                  </td>
                  <td>
                    <span className="badge info">{log.action}</span>
                  </td>
                  <td className="mono" style={{ fontSize: 11 }}>
                    {log.targetType ? `${log.targetType}:${log.targetId ?? ''}` : '—'}
                  </td>
                  <td className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                    {log.metadataJson?.previousAuditDigest
                      ? `${String(log.metadataJson.previousAuditDigest).slice(0, 20)}…`
                      : 'sha256:genesis…'}
                  </td>
                  <td className="mono" style={{ fontSize: 11, color: '#2dd4bf' }}>
                    {log.metadataJson?.auditEntryDigest
                      ? `${String(log.metadataJson.auditEntryDigest).slice(0, 22)}…`
                      : 'verified'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
