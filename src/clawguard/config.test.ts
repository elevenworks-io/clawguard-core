import { describe, expect, it } from "vitest";
import { loadClawGuardConfig } from "./config.js";

describe("ClawGuard Config", () => {
  it("returns defaults when no overrides provided", () => {
    const cfg = loadClawGuardConfig();
    expect(cfg.security.bindAddress).toBe("127.0.0.1");
    expect(cfg.security.authRequired).toBe(true);
    expect(cfg.security.minTokenLength).toBe(32);
    expect(cfg.security.sandboxMode).toBe(true);
    expect(cfg.security.skillSources).toEqual(["local"]);
    expect(cfg.security.blocklistEnabled).toBe(true);
    expect(cfg.security.toolRiskClassification).toBe(true);
    expect(cfg.security.humanApprovalForHighRisk).toBe(true);
  });

  it("returns defaults for compliance config", () => {
    const cfg = loadClawGuardConfig();
    expect(cfg.compliance.auditLogEnabled).toBe(true);
    expect(cfg.compliance.hashChain).toBe(true);
    expect(cfg.compliance.logRetentionDays).toBe(180);
    expect(cfg.compliance.transparencyNotice).toBe(true);
    expect(cfg.compliance.transparencyText).toContain("KI-gestützten Assistenten");
  });

  it("returns defaults for logging config", () => {
    const cfg = loadClawGuardConfig();
    expect(cfg.logging.logModelUsed).toBe(true);
    expect(cfg.logging.logTokenCount).toBe(true);
    expect(cfg.logging.logTrustContext).toBe(true);
  });

  it("merges partial overrides", () => {
    const cfg = loadClawGuardConfig({
      security: { minTokenLength: 64 },
    });
    expect(cfg.security.minTokenLength).toBe(64);
    expect(cfg.security.authRequired).toBe(true);
  });

  it("returns defaults for approval config", () => {
    const cfg = loadClawGuardConfig();
    expect(cfg.approval.enabled).toBe(true);
    expect(cfg.approval.ttlSeconds).toBe(300);
    expect(cfg.approval.tokenLength).toBe(6);
    expect(cfg.approval.onTimeout).toBe("reject");
    expect(cfg.approval.maxPending).toBe(10);
  });

  it("returns defaults for privacy config", () => {
    const cfg = loadClawGuardConfig();
    expect(cfg.privacy.enabled).toBe(true);
    expect(cfg.privacy.logDetections).toBe(true);
    expect(cfg.privacy.redactInLogs).toBe(true);
    expect(cfg.privacy.categories.IBAN).toBe("redact");
    expect(cfg.privacy.categories.EMAIL).toBe("warn");
    expect(cfg.privacy.categories.NAME).toBe("allow");
  });

  it("merges partial approval overrides", () => {
    const cfg = loadClawGuardConfig({
      approval: { ttlSeconds: 600 },
    });
    expect(cfg.approval.ttlSeconds).toBe(600);
    expect(cfg.approval.enabled).toBe(true);
  });

  it("merges partial privacy category overrides", () => {
    const cfg = loadClawGuardConfig({
      privacy: { categories: { EMAIL: "redact" } },
    });
    expect(cfg.privacy.categories.EMAIL).toBe("redact");
    expect(cfg.privacy.categories.IBAN).toBe("redact");
    expect(cfg.privacy.categories.NAME).toBe("allow");
  });
});
