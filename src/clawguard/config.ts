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

export type AnomalyReaction = "warn" | "throttle" | "lockdown";

export type AnomalyRuleConfig = {
  enabled: boolean;
  threshold?: number;
  windowSeconds?: number;
  multiplier?: number;
  reaction: AnomalyReaction;
};

export type ClawGuardEgressConfig = {
  enabled: boolean;
  defaultPolicy: "deny" | "allow";
  activeCategories: string[];
  customDomains: string[];
  logRequests: boolean;
  logBlockedOnly: boolean;
};

export type ClawGuardAnomalyRules = {
  rapid_critical_tools: AnomalyRuleConfig;
  exec_burst: AnomalyRuleConfig;
  fetch_exec_fetch: AnomalyRuleConfig;
  untrusted_to_critical: AnomalyRuleConfig;
  egress_blocked_burst: AnomalyRuleConfig;
  risk_escalation: AnomalyRuleConfig;
  token_volume_spike: AnomalyRuleConfig;
  approval_timeout_streak: AnomalyRuleConfig;
};

export type ClawGuardAnomalyConfig = {
  enabled: boolean;
  rules: ClawGuardAnomalyRules;
  profiling: {
    enabled: boolean;
    windowSize: number;
    deviationThreshold: number;
    reaction: AnomalyReaction;
  };
  reactions: {
    notifyAdmin: boolean;
    throttleCooldownSeconds: number;
    lockdownTimeoutSeconds: number;
    lockdownAllowHitlUnlock: boolean;
  };
};

export type ClawGuardConfig = {
  security: ClawGuardSecurityConfig;
  compliance: ClawGuardComplianceConfig;
  logging: ClawGuardLoggingConfig;
  approval: ClawGuardApprovalConfig;
  privacy: ClawGuardPrivacyConfig;
  egress: ClawGuardEgressConfig;
  anomaly: ClawGuardAnomalyConfig;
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
  egress: {
    enabled: true,
    defaultPolicy: "deny",
    activeCategories: ["llm_providers"],
    customDomains: [],
    logRequests: true,
    logBlockedOnly: false,
  },
  anomaly: {
    enabled: true,
    rules: {
      rapid_critical_tools: {
        enabled: true,
        threshold: 3,
        windowSeconds: 300,
        reaction: "lockdown",
      },
      exec_burst: { enabled: true, threshold: 10, windowSeconds: 120, reaction: "throttle" },
      fetch_exec_fetch: { enabled: true, reaction: "lockdown" },
      untrusted_to_critical: { enabled: true, reaction: "lockdown" },
      egress_blocked_burst: {
        enabled: true,
        threshold: 5,
        windowSeconds: 60,
        reaction: "throttle",
      },
      risk_escalation: { enabled: true, threshold: 3, reaction: "warn" },
      token_volume_spike: { enabled: true, multiplier: 5, reaction: "warn" },
      approval_timeout_streak: { enabled: true, threshold: 3, reaction: "lockdown" },
    },
    profiling: {
      enabled: true,
      windowSize: 100,
      deviationThreshold: 2.0,
      reaction: "warn",
    },
    reactions: {
      notifyAdmin: true,
      throttleCooldownSeconds: 300,
      lockdownTimeoutSeconds: 1800,
      lockdownAllowHitlUnlock: true,
    },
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
    egress: Partial<ClawGuardEgressConfig>;
    anomaly: Partial<
      Omit<ClawGuardAnomalyConfig, "rules" | "profiling" | "reactions"> & {
        rules: Partial<Record<keyof ClawGuardAnomalyRules, Partial<AnomalyRuleConfig>>>;
        profiling: Partial<ClawGuardAnomalyConfig["profiling"]>;
        reactions: Partial<ClawGuardAnomalyConfig["reactions"]>;
      }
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
    egress: { ...DEFAULT_CLAWGUARD_CONFIG.egress, ...overrides?.egress },
    anomaly: {
      ...DEFAULT_CLAWGUARD_CONFIG.anomaly,
      ...overrides?.anomaly,
      rules: {
        rapid_critical_tools: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.rapid_critical_tools,
          ...overrides?.anomaly?.rules?.rapid_critical_tools,
        },
        exec_burst: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.exec_burst,
          ...overrides?.anomaly?.rules?.exec_burst,
        },
        fetch_exec_fetch: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.fetch_exec_fetch,
          ...overrides?.anomaly?.rules?.fetch_exec_fetch,
        },
        untrusted_to_critical: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.untrusted_to_critical,
          ...overrides?.anomaly?.rules?.untrusted_to_critical,
        },
        egress_blocked_burst: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.egress_blocked_burst,
          ...overrides?.anomaly?.rules?.egress_blocked_burst,
        },
        risk_escalation: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.risk_escalation,
          ...overrides?.anomaly?.rules?.risk_escalation,
        },
        token_volume_spike: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.token_volume_spike,
          ...overrides?.anomaly?.rules?.token_volume_spike,
        },
        approval_timeout_streak: {
          ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.approval_timeout_streak,
          ...overrides?.anomaly?.rules?.approval_timeout_streak,
        },
      },
      profiling: {
        ...DEFAULT_CLAWGUARD_CONFIG.anomaly.profiling,
        ...overrides?.anomaly?.profiling,
      },
      reactions: {
        ...DEFAULT_CLAWGUARD_CONFIG.anomaly.reactions,
        ...overrides?.anomaly?.reactions,
      },
    },
  };
}
