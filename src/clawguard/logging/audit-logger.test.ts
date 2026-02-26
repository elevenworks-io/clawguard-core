import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createAuditLogger, type AuditLogEntry, verifyHashChain } from "./audit-logger.js";

describe("ClawGuard Audit Logger", () => {
  let tempDir: string;
  let logPath: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "clawguard-audit-"));
    logPath = path.join(tempDir, "audit.jsonl");
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it("writes JSONL entries to file", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "tool_call",
      riskLevel: "LOW",
      toolName: "read",
      modelUsed: "claude-sonnet-4-20250514",
      tokenCount: { input: 100, output: 50 },
      trustContext: "TRUSTED",
    });
    logger.close();

    const lines = fs.readFileSync(logPath, "utf-8").trim().split("\n");
    expect(lines).toHaveLength(1);
    const entry = JSON.parse(lines[0]) as AuditLogEntry;
    expect(entry.actionType).toBe("tool_call");
    expect(entry.riskLevel).toBe("LOW");
    expect(entry.hash).toBeDefined();
    expect(entry.prevHash).toBe("GENESIS");
  });

  it("maintains hash chain across entries", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "tool_call",
      riskLevel: "LOW",
      toolName: "read",
      trustContext: "TRUSTED",
    });
    logger.log({
      actionType: "tool_call",
      riskLevel: "CRITICAL",
      toolName: "exec",
      trustContext: "TRUSTED",
    });
    logger.close();

    const lines = fs.readFileSync(logPath, "utf-8").trim().split("\n");
    expect(lines).toHaveLength(2);
    const first = JSON.parse(lines[0]) as AuditLogEntry;
    const second = JSON.parse(lines[1]) as AuditLogEntry;
    expect(second.prevHash).toBe(first.hash);
  });

  it("hash chain is verifiable", () => {
    const logger = createAuditLogger(logPath);
    for (let i = 0; i < 5; i++) {
      logger.log({
        actionType: "tool_call",
        riskLevel: "LOW",
        toolName: "read",
        trustContext: "TRUSTED",
      });
    }
    logger.close();

    const result = verifyHashChain(logPath);
    expect(result.valid).toBe(true);
    expect(result.entries).toBe(5);
  });

  it("detects tampered hash chain", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "tool_call",
      riskLevel: "LOW",
      toolName: "read",
      trustContext: "TRUSTED",
    });
    logger.log({
      actionType: "tool_call",
      riskLevel: "HIGH",
      toolName: "exec",
      trustContext: "TRUSTED",
    });
    logger.close();

    // Tamper with the first entry
    const lines = fs.readFileSync(logPath, "utf-8").trim().split("\n");
    const tampered = JSON.parse(lines[0]);
    tampered.riskLevel = "CRITICAL";
    lines[0] = JSON.stringify(tampered);
    fs.writeFileSync(logPath, lines.join("\n") + "\n");

    const result = verifyHashChain(logPath);
    expect(result.valid).toBe(false);
  });

  it("includes timestamp in ISO format", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "message",
      riskLevel: "LOW",
      trustContext: "TRUSTED",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it("logs taint_propagation events", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "taint_propagation",
      riskLevel: "LOW",
      trustContext: "SEMI_TRUSTED",
      detail: "tool output inherited SEMI_TRUSTED from web_fetch input",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.actionType).toBe("taint_propagation");
    expect(entry.trustContext).toBe("SEMI_TRUSTED");
  });

  it("logs pii_detection events", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "pii_detection",
      riskLevel: "HIGH",
      trustContext: "UNTRUSTED",
      detail: "IBAN detected and redacted",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.actionType).toBe("pii_detection");
  });

  it("logs approval_request events", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "approval_request",
      riskLevel: "CRITICAL",
      toolName: "exec",
      trustContext: "TRUSTED",
      detail: "awaiting user approval for exec tool",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.actionType).toBe("approval_request");
    expect(entry.toolName).toBe("exec");
  });

  it("logs egress_allowed events", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "egress_allowed",
      riskLevel: "LOW",
      trustContext: "TRUSTED",
      detail: "api.anthropic.com -> llm_providers",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.actionType).toBe("egress_allowed");
  });

  it("logs egress_blocked events", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "egress_blocked",
      riskLevel: "HIGH",
      trustContext: "TRUSTED",
      detail: "evil.com blocked: not in allowlist",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.actionType).toBe("egress_blocked");
  });

  it("logs anomaly_detected events", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "anomaly_detected",
      riskLevel: "CRITICAL",
      trustContext: "TRUSTED",
      detail: "rapid_critical_tools: 5 CRITICAL calls in 300s",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.actionType).toBe("anomaly_detected");
  });

  it("logs session_lockdown events", () => {
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "session_lockdown",
      riskLevel: "CRITICAL",
      trustContext: "TRUSTED",
      detail: "Session locked by rapid_critical_tools rule",
    });
    logger.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.actionType).toBe("session_lockdown");
  });
});
