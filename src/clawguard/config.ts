export type PiiAction = "redact" | "warn" | "allow";

export type ClawGuardApprovalConfig = {
  enabled: boolean;
  ttlSeconds: number;
  tokenLength: number;
  onTimeout: "reject" | "queue" | "notify";
  maxPending: number;
};

export type PiiCategoryActions = {
  EMAIL: PiiAction;
  PHONE: PiiAction;
  IBAN: PiiAction;
  CREDIT_CARD: PiiAction;
  GERMAN_ID: PiiAction;
  TAX_ID: PiiAction;
  SSN: PiiAction;
  IP_ADDRESS: PiiAction;
  NAME: PiiAction;
  ADDRESS: PiiAction;
};

export type ClawGuardPrivacyConfig = {
  enabled: boolean;
  categories: PiiCategoryActions;
  logDetections: boolean;
  redactInLogs: boolean;
};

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
  approval: ClawGuardApprovalConfig;
  privacy: ClawGuardPrivacyConfig;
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
  approval: {
    enabled: true,
    ttlSeconds: 300,
    tokenLength: 6,
    onTimeout: "reject",
    maxPending: 10,
  },
  privacy: {
    enabled: true,
    categories: {
      EMAIL: "warn",
      PHONE: "warn",
      IBAN: "redact",
      CREDIT_CARD: "redact",
      GERMAN_ID: "redact",
      TAX_ID: "redact",
      SSN: "redact",
      IP_ADDRESS: "allow",
      NAME: "allow",
      ADDRESS: "warn",
    },
    logDetections: true,
    redactInLogs: true,
  },
};

export function loadClawGuardConfig(
  overrides?: Partial<{
    security: Partial<ClawGuardSecurityConfig>;
    compliance: Partial<ClawGuardComplianceConfig>;
    logging: Partial<ClawGuardLoggingConfig>;
    approval: Partial<ClawGuardApprovalConfig>;
    privacy: Partial<
      Omit<ClawGuardPrivacyConfig, "categories"> & { categories: Partial<PiiCategoryActions> }
    >;
  }>,
): ClawGuardConfig {
  return {
    security: { ...DEFAULT_CLAWGUARD_CONFIG.security, ...overrides?.security },
    compliance: {
      ...DEFAULT_CLAWGUARD_CONFIG.compliance,
      ...overrides?.compliance,
    },
    logging: { ...DEFAULT_CLAWGUARD_CONFIG.logging, ...overrides?.logging },
    approval: { ...DEFAULT_CLAWGUARD_CONFIG.approval, ...overrides?.approval },
    privacy: {
      ...DEFAULT_CLAWGUARD_CONFIG.privacy,
      ...overrides?.privacy,
      categories: {
        ...DEFAULT_CLAWGUARD_CONFIG.privacy.categories,
        ...overrides?.privacy?.categories,
      },
    },
  };
}
