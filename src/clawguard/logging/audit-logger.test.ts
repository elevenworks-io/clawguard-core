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
});
