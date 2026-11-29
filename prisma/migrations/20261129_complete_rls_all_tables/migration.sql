-- AI Forge — Complete PostgreSQL Row-Level Security (RLS) across all 14 remaining tenant tables (SEC-08 / ACH-06)
-- Complements 20261028_enable_rls (`Organization`, `Workspace`, `ApprovalRequest`, `AuditLog`).

ALTER TABLE "Agent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Agent" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_agent ON "Agent"
  USING (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Agent"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Agent"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "CapabilityContract" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "CapabilityContract" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_capability ON "CapabilityContract"
  USING (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "CapabilityContract"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "CapabilityContract"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "PolicyBundle" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "PolicyBundle" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_policy_bundle ON "PolicyBundle"
  USING (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "PolicyBundle"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "PolicyBundle"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "EvaluationSuite" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "EvaluationSuite" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_eval_suite ON "EvaluationSuite"
  USING (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "EvaluationSuite"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "EvaluationSuite"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "AgentBranch" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AgentBranch" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_agent_branch ON "AgentBranch"
  USING (EXISTS (SELECT 1 FROM "Agent" a JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE a."id" = "AgentBranch"."agentId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Agent" a JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE a."id" = "AgentBranch"."agentId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "AgentCommit" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AgentCommit" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_agent_commit ON "AgentCommit"
  USING (EXISTS (SELECT 1 FROM "AgentBranch" b JOIN "Agent" a ON a."id" = b."agentId" JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE b."id" = "AgentCommit"."branchId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "AgentBranch" b JOIN "Agent" a ON a."id" = b."agentId" JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE b."id" = "AgentCommit"."branchId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "AgentRelease" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AgentRelease" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_agent_release ON "AgentRelease"
  USING (EXISTS (SELECT 1 FROM "Agent" a JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE a."id" = "AgentRelease"."agentId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Agent" a JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE a."id" = "AgentRelease"."agentId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "EvaluationRun" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "EvaluationRun" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_eval_run ON "EvaluationRun"
  USING (EXISTS (SELECT 1 FROM "EvaluationSuite" s JOIN "Workspace" w ON w."id" = s."workspaceId" WHERE s."id" = "EvaluationRun"."suiteId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "EvaluationSuite" s JOIN "Workspace" w ON w."id" = s."workspaceId" WHERE s."id" = "EvaluationRun"."suiteId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "ChangeProposal" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ChangeProposal" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_change_proposal ON "ChangeProposal"
  USING (EXISTS (SELECT 1 FROM "Agent" a JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE a."id" = "ChangeProposal"."agentId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Agent" a JOIN "Workspace" w ON w."id" = a."workspaceId" WHERE a."id" = "ChangeProposal"."agentId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "Run" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Run" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_run ON "Run"
  USING (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Run"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Run"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "RunEvent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "RunEvent" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_run_event ON "RunEvent"
  USING (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "RunEvent"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "RunEvent"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "PolicyDecision" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "PolicyDecision" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_policy_decision ON "PolicyDecision"
  USING (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "PolicyDecision"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "PolicyDecision"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "ToolInvocation" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ToolInvocation" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_tool_invocation ON "ToolInvocation"
  USING (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "ToolInvocation"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "ToolInvocation"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)));

ALTER TABLE "EvidenceArtifact" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "EvidenceArtifact" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_evidence_artifact ON "EvidenceArtifact"
  USING (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "EvidenceArtifact"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)))
  WITH CHECK (EXISTS (SELECT 1 FROM "Run" r JOIN "Workspace" w ON w."id" = r."workspaceId" WHERE r."id" = "EvidenceArtifact"."runId" AND w."organizationId" = current_setting('app.current_organization_id', true)));
