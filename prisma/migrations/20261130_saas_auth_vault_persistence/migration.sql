-- AI Forge — Multi-Tenant SaaS Auth, BYOK Vault, Gateway API Keys, Webhook Anti-Replay & Distributed Rate Limiting
-- Includes PostgreSQL Row-Level Security (RLS) policies on all tenant-scoped tables.

CREATE TABLE "TenantUser" (
  "id" TEXT NOT NULL,
  "email" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "role" TEXT NOT NULL DEFAULT 'viewer',
  "organizationId" TEXT NOT NULL,
  "organizationName" TEXT NOT NULL,
  "saltHex" TEXT NOT NULL,
  "passwordHashHex" TEXT NOT NULL,
  "tokenVersion" INTEGER NOT NULL DEFAULT 1,
  "mfaEnabled" BOOLEAN NOT NULL DEFAULT false,
  "mfaSecretJson" JSONB,
  "mfaPendingSecretJson" JSONB,
  "oidcSubject" TEXT,
  "status" TEXT NOT NULL DEFAULT 'active',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastLoginAt" TIMESTAMP(3),
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "TenantUser_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "TenantUser_email_key" ON "TenantUser"("email");
CREATE INDEX "TenantUser_organizationId_status_idx" ON "TenantUser"("organizationId", "status");
CREATE INDEX "TenantUser_oidcSubject_idx" ON "TenantUser"("oidcSubject");
ALTER TABLE "TenantUser" ADD CONSTRAINT "TenantUser_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "TenantVaultConfig" (
  "organizationId" TEXT NOT NULL,
  "organizationName" TEXT NOT NULL,
  "planTier" TEXT NOT NULL DEFAULT 'starter',
  "monthlyRunQuota" INTEGER NOT NULL DEFAULT 100,
  "secretsJson" JSONB NOT NULL,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "TenantVaultConfig_pkey" PRIMARY KEY ("organizationId")
);

ALTER TABLE "TenantVaultConfig" ADD CONSTRAINT "TenantVaultConfig_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "GatewayApiKey" (
  "id" TEXT NOT NULL,
  "organizationId" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "prefix" TEXT NOT NULL,
  "keyHashSha256" TEXT NOT NULL,
  "scopesJson" JSONB NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastUsedAt" TIMESTAMP(3),
  "revoked" BOOLEAN NOT NULL DEFAULT false,
  CONSTRAINT "GatewayApiKey_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "GatewayApiKey_keyHashSha256_key" ON "GatewayApiKey"("keyHashSha256");
CREATE INDEX "GatewayApiKey_organizationId_revoked_idx" ON "GatewayApiKey"("organizationId", "revoked");
ALTER TABLE "GatewayApiKey" ADD CONSTRAINT "GatewayApiKey_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "ProcessedWebhookEvent" (
  "id" TEXT NOT NULL,
  "provider" TEXT NOT NULL,
  "organizationId" TEXT,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ProcessedWebhookEvent_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "ProcessedWebhookEvent_expiresAt_idx" ON "ProcessedWebhookEvent"("expiresAt");
CREATE INDEX "ProcessedWebhookEvent_provider_organizationId_idx" ON "ProcessedWebhookEvent"("provider", "organizationId");

CREATE TABLE "RateLimitEntry" (
  "limitKey" TEXT NOT NULL,
  "count" INTEGER NOT NULL DEFAULT 1,
  "resetAt" TIMESTAMP(3) NOT NULL,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RateLimitEntry_pkey" PRIMARY KEY ("limitKey")
);

CREATE INDEX "RateLimitEntry_resetAt_idx" ON "RateLimitEntry"("resetAt");

-- Row-Level Security (RLS) policies on new tenant-scoped tables
ALTER TABLE "TenantUser" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "TenantUser" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_tenant_user ON "TenantUser"
  USING (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  )
  WITH CHECK (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  );

ALTER TABLE "TenantVaultConfig" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "TenantVaultConfig" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_tenant_vault_config ON "TenantVaultConfig"
  USING ("organizationId" = current_setting('app.current_organization_id', true))
  WITH CHECK ("organizationId" = current_setting('app.current_organization_id', true));

ALTER TABLE "GatewayApiKey" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "GatewayApiKey" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_gateway_api_key ON "GatewayApiKey"
  USING (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  )
  WITH CHECK (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  );

ALTER TABLE "ProcessedWebhookEvent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ProcessedWebhookEvent" FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_processed_webhook_event ON "ProcessedWebhookEvent"
  USING (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  )
  WITH CHECK (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  );

-- Align cold-start lookup policies so internal pre-auth parent-org lookups (`withSystemAuthRls`) work under FORCE ROW LEVEL SECURITY
DROP POLICY IF EXISTS tenant_isolation_workspace ON "Workspace";
CREATE POLICY tenant_isolation_workspace ON "Workspace"
  USING (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  )
  WITH CHECK (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  );

DROP POLICY IF EXISTS tenant_isolation_agent ON "Agent";
CREATE POLICY tenant_isolation_agent ON "Agent"
  USING (
    current_setting('app.current_organization_id', true) = '__system_auth__'
    OR EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Agent"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true))
  )
  WITH CHECK (
    current_setting('app.current_organization_id', true) = '__system_auth__'
    OR EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Agent"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true))
  );

DROP POLICY IF EXISTS tenant_isolation_approval_request ON "ApprovalRequest";
CREATE POLICY tenant_isolation_approval_request ON "ApprovalRequest"
  USING (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  )
  WITH CHECK (
    "organizationId" = current_setting('app.current_organization_id', true)
    OR current_setting('app.current_organization_id', true) = '__system_auth__'
  );

DROP POLICY IF EXISTS tenant_isolation_run ON "Run";
CREATE POLICY tenant_isolation_run ON "Run"
  USING (
    current_setting('app.current_organization_id', true) = '__system_auth__'
    OR EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Run"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true))
  )
  WITH CHECK (
    current_setting('app.current_organization_id', true) = '__system_auth__'
    OR EXISTS (SELECT 1 FROM "Workspace" w WHERE w."id" = "Run"."workspaceId" AND w."organizationId" = current_setting('app.current_organization_id', true))
  );
