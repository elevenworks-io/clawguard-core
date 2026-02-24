export type ClawGuardSecurityConfig = {
  bindAddress: string;
  authRequired: boolean;
  minTokenLength: number;
  sandboxMode: boolean;
  skillSources: string[];
  blocklistEnabled: boolean;
  toolRiskClassification: boolean;
  humanApprovalForHighRisk: boolean;
};

export type ClawGuardComplianceConfig = {
  auditLogEnabled: boolean;
  hashChain: boolean;
  logRetentionDays: number;
  transparencyNotice: boolean;
  transparencyText: string;
};

export type ClawGuardLoggingConfig = {
  logModelUsed: boolean;
  logTokenCount: boolean;
  logTrustContext: boolean;
};

export type ClawGuardConfig = {
  security: ClawGuardSecurityConfig;
  compliance: ClawGuardComplianceConfig;
  logging: ClawGuardLoggingConfig;
};

export const DEFAULT_CLAWGUARD_CONFIG: ClawGuardConfig = {
  security: {
    bindAddress: "127.0.0.1",
    authRequired: true,
    minTokenLength: 32,
    sandboxMode: true,
    skillSources: ["local"],
    blocklistEnabled: true,
    toolRiskClassification: true,
    humanApprovalForHighRisk: true,
  },
  compliance: {
    auditLogEnabled: true,
    hashChain: true,
    logRetentionDays: 180,
    transparencyNotice: true,
    transparencyText: "Hinweis: Sie kommunizieren mit einem KI-gestützten Assistenten.",
  },
  logging: {
    logModelUsed: true,
    logTokenCount: true,
    logTrustContext: true,
  },
};

export function loadClawGuardConfig(
  overrides?: Partial<{
    security: Partial<ClawGuardSecurityConfig>;
    compliance: Partial<ClawGuardComplianceConfig>;
    logging: Partial<ClawGuardLoggingConfig>;
  }>,
): ClawGuardConfig {
  return {
    security: { ...DEFAULT_CLAWGUARD_CONFIG.security, ...overrides?.security },
    compliance: {
      ...DEFAULT_CLAWGUARD_CONFIG.compliance,
      ...overrides?.compliance,
    },
    logging: { ...DEFAULT_CLAWGUARD_CONFIG.logging, ...overrides?.logging },
  };
}
