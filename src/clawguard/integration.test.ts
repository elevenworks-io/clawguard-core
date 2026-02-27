import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// CLAWGUARD: undo global egress guard mock — integration tests need the real implementation
vi.unmock("./egress/egress-guard.js");
import { createAnomalyMonitor } from "./anomaly/anomaly-monitor.js";
import { createApprovalHook } from "./approval/approval-hook.js";
import { extractApprovalToken } from "./approval/challenge-formatter.js";
import { createEgressGuard } from "./egress/egress-guard.js";
import { createAuditLogger, type AuditLogEntry } from "./logging/audit-logger.js";
import { createPiiMiddleware } from "./privacy/pii-middleware.js";
import { isBlockedCommand } from "./security/blocklist.js";
import { classifyToolRisk, requiresHumanApproval } from "./security/tool-risk.js";
import { createTaintMiddleware } from "./taint/taint-middleware.js";

describe("ClawGuard Integration", () => {
  let tmpDir: string;
  let logPath: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "clawguard-integration-"));
    logPath = path.join(tmpDir, "audit.jsonl");
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function readAuditLog(): AuditLogEntry[] {
    const content = fs.readFileSync(logPath, "utf-8").trim();
    if (!content) {
      return [];
    }
    return content.split("\n").map((line) => JSON.parse(line) as AuditLogEntry);
  }

  describe("Flow 1: Tool call -> Risk classification -> Approval gate -> Audit log", () => {
    it("routes a CRITICAL exec call through the full approval chain", async () => {
      // Step 1: Risk classification
      const risk = classifyToolRisk("exec");
      expect(risk).toBe("CRITICAL");

      // Step 2: Requires human approval
      expect(requiresHumanApproval(risk)).toBe(true);

      // Step 3: Create approval hook with sendChallenge mock
      const sent: string[] = [];
      const hook = createApprovalHook({
        sendChallenge: async (msg) => {
          sent.push(msg);
        },
        ttlSeconds: 30,
      });

      const logger = createAuditLogger(logPath);

      // Log the approval request
      logger.log({
        actionType: "approval_request",
        riskLevel: "CRITICAL",
        toolName: "exec",
        trustContext: "TRUSTED",
        detail: "Human approval requested for exec tool",
      });

      // Start the approval check in the background
      const checkPromise = hook.checkApproval({
        toolName: "exec",
        toolCallId: "tc-integration-1",
        params: { command: "ls -la" },
      });

      // Wait for challenge to be sent
      await new Promise((resolve) => setTimeout(resolve, 50));

      expect(sent).toHaveLength(1);
      expect(sent[0]).toContain("CG-");
      expect(sent[0]).toContain("exec");

      // Step 4: Extract token and submit it
      const token = extractApprovalToken(sent[0]);
      expect(token).not.toBeNull();
      hook.handleIncomingMessage(token!);

      const result = await checkPromise;
      expect(result.blocked).toBe(false);

      // Step 5: Log the approval result
      logger.log({
        actionType: "approval_result",
        riskLevel: "CRITICAL",
        toolName: "exec",
        trustContext: "TRUSTED",
        detail: "Approval granted via HITL token",
      });

      logger.close();
      hook.shutdown();

      // Verify audit log entries
      const entries = readAuditLog();
      expect(entries).toHaveLength(2);
      expect(entries[0].actionType).toBe("approval_request");
      expect(entries[0].toolName).toBe("exec");
      expect(entries[0].riskLevel).toBe("CRITICAL");
      expect(entries[1].actionType).toBe("approval_result");
      expect(entries[1].detail).toContain("Approval granted");

      // Verify hash chain integrity
      expect(entries[0].prevHash).toBe("GENESIS");
      expect(entries[1].prevHash).toBe(entries[0].hash);
    });
  });

  describe("Flow 2: Tool call -> Blocklist check -> Rejection", () => {
    it("catches a blocked destructive command and logs rejection", () => {
      const command = "rm -rf /";

      // Step 1: Blocklist check
      expect(isBlockedCommand(command)).toBe(true);

      // Step 2: Log the rejection
      const logger = createAuditLogger(logPath);
      logger.log({
        actionType: "tool_call",
        riskLevel: "CRITICAL",
        toolName: "exec",
        trustContext: "TRUSTED",
        detail: `blocklist-rejected: ${command}`,
      });
      logger.close();

      // Verify audit log
      const entries = readAuditLog();
      expect(entries).toHaveLength(1);
      expect(entries[0].actionType).toBe("tool_call");
      expect(entries[0].detail).toContain("blocklist-rejected");
      expect(entries[0].detail).toContain("rm -rf /");
    });
  });

  describe("Flow 3: Message -> PII detection -> Redaction -> Audit log", () => {
    it("detects and redacts PII in a message with mixed categories", () => {
      const input = "Kontakt: user@example.com, IBAN: DE89370400440532013000";

      // Step 1-2: Create middleware with EMAIL=warn, IBAN=redact
      const mw = createPiiMiddleware({
        categories: { EMAIL: "warn", IBAN: "redact" },
      });

      // Step 3: Scan the message
      const result = mw.scanMessage(input);

      // IBAN should be redacted
      expect(result.redacted).toContain("[IBAN-1]");
      expect(result.redacted).not.toContain("DE89370400440532013000");

      // EMAIL should be detected but NOT redacted (warn only)
      expect(result.redacted).toContain("user@example.com");

      // Both detections should be present
      const emailDetection = result.detections.find((d) => d.category === "EMAIL");
      const ibanDetection = result.detections.find((d) => d.category === "IBAN");
      expect(emailDetection).toBeDefined();
      expect(emailDetection!.action).toBe("warn");
      expect(ibanDetection).toBeDefined();
      expect(ibanDetection!.action).toBe("redact");

      // Step 4: Log PII detection event
      const logger = createAuditLogger(logPath);
      logger.log({
        actionType: "pii_detection",
        riskLevel: "HIGH",
        trustContext: "TRUSTED",
        detail: `Detected ${result.detections.length} PII items: ${result.detections.map((d) => `${d.category}(${d.action})`).join(", ")}`,
      });
      logger.close();

      const entries = readAuditLog();
      expect(entries).toHaveLength(1);
      expect(entries[0].actionType).toBe("pii_detection");
      expect(entries[0].detail).toContain("EMAIL(warn)");
      expect(entries[0].detail).toContain("IBAN(redact)");
    });
  });

  describe("Flow 4: Taint propagation through tool chain", () => {
    it("propagates trust levels correctly across multi-step tool chains", () => {
      const taint = createTaintMiddleware();
      const logger = createAuditLogger(logPath);

      // Step 1: Register user_chat as TRUSTED
      taint.tagInput("msg-1", "user_chat");
      expect(taint.getInputTrust("msg-1")).toBe("TRUSTED");

      // Step 2: Register web_fetch output as SEMI_TRUSTED
      taint.tagInput("fetch-1", "web_fetch");
      expect(taint.getInputTrust("fetch-1")).toBe("SEMI_TRUSTED");

      // Step 3: Compute combined trust -> SEMI_TRUSTED (min of TRUSTED, SEMI_TRUSTED)
      const combinedTrust = taint.computeToolOutputTrust(["msg-1", "fetch-1"]);
      expect(combinedTrust).toBe("SEMI_TRUSTED");

      // Register the combined output
      taint.registerToolOutput("combined-1", ["msg-1", "fetch-1"]);
      expect(taint.getInputTrust("combined-1")).toBe("SEMI_TRUSTED");

      logger.log({
        actionType: "taint_propagation",
        riskLevel: "MEDIUM",
        trustContext: "SEMI_TRUSTED",
        detail: "Combined user_chat(TRUSTED) + web_fetch(SEMI_TRUSTED) -> SEMI_TRUSTED",
      });

      // Step 4: Mix with email (UNTRUSTED) -> UNTRUSTED
      taint.tagInput("email-1", "email");
      expect(taint.getInputTrust("email-1")).toBe("UNTRUSTED");

      taint.registerToolOutput("final-1", ["combined-1", "email-1"]);
      expect(taint.getInputTrust("final-1")).toBe("UNTRUSTED");

      logger.log({
        actionType: "taint_propagation",
        riskLevel: "HIGH",
        trustContext: "UNTRUSTED",
        detail: "Combined SEMI_TRUSTED + email(UNTRUSTED) -> UNTRUSTED",
      });

      logger.close();

      // Step 5: Verify audit trail
      const entries = readAuditLog();
      expect(entries).toHaveLength(2);
      expect(entries[0].actionType).toBe("taint_propagation");
      expect(entries[0].trustContext).toBe("SEMI_TRUSTED");
      expect(entries[1].actionType).toBe("taint_propagation");
      expect(entries[1].trustContext).toBe("UNTRUSTED");
    });
  });

  describe("Flow 5: PII in tool params with arrays + nested objects", () => {
    it("scans and redacts PII across complex nested structures", () => {
      const mw = createPiiMiddleware({
        categories: { IBAN: "redact", EMAIL: "redact", PHONE: "warn" },
      });

      const params = {
        command: "send DE89370400440532013000",
        recipients: ["user@example.com", "safe text"],
        config: { note: "Call +49 151 12345678" },
      };

      const result = mw.scanToolInput(params);

      // IBAN in command field should be redacted
      expect(result.redactedParams.command).toContain("[IBAN-1]");
      expect(result.redactedParams.command).not.toContain("DE89370400440532013000");

      // EMAIL in recipients[0] should be redacted
      const recipients = result.redactedParams.recipients as string[];
      expect(recipients[0]).toContain("[EMAIL-1]");
      expect(recipients[0]).not.toContain("user@example.com");
      expect(recipients[1]).toBe("safe text");

      // PHONE in config.note should be detected (warn) but not redacted
      const config = result.redactedParams.config as Record<string, unknown>;
      expect(config.note).toContain("+49 151 12345678");

      // Verify detection field paths
      const ibanDetection = result.detections.find((d) => d.category === "IBAN");
      expect(ibanDetection).toBeDefined();
      expect(ibanDetection!.field).toBe("command");

      const emailDetection = result.detections.find((d) => d.category === "EMAIL");
      expect(emailDetection).toBeDefined();
      expect(emailDetection!.field).toBe("recipients[0]");

      const phoneDetection = result.detections.find((d) => d.category === "PHONE");
      expect(phoneDetection).toBeDefined();
      expect(phoneDetection!.field).toBe("config.note");
      expect(phoneDetection!.action).toBe("warn");
    });
  });

  describe("Flow 6: Approval hook error boundary", () => {
    it("blocks the tool call with an error when sendChallenge throws", async () => {
      const hook = createApprovalHook({
        sendChallenge: async () => {
          throw new Error("Network timeout");
        },
        ttlSeconds: 30,
      });

      const result = await hook.checkApproval({
        toolName: "exec",
        toolCallId: "tc-error-1",
        params: { command: "dangerous-op" },
      });

      // Must be blocked, not hanging
      expect(result.blocked).toBe(true);
      if (result.blocked) {
        expect(result.reason).toContain("sendChallenge failed");
        expect(result.reason).toContain("Network timeout");
      }

      hook.shutdown();
    });
  });

  describe("Flow 7: Egress guard blocks unauthorized domain and logs it", () => {
    it("blocks request to unknown domain and writes audit entry", () => {
      const guard = createEgressGuard({
        enabled: true,
        defaultPolicy: "deny",
        activeCategories: ["llm_providers"],
        customDomains: [],
      });

      // Allowed domain
      const allowed = guard.check("https://api.anthropic.com/v1/messages");
      expect(allowed.allowed).toBe(true);
      expect(allowed.category).toBe("llm_providers");

      // Blocked domain
      const blocked = guard.check("https://evil-exfil.com/steal");
      expect(blocked.allowed).toBe(false);

      // Log both
      const logger = createAuditLogger(logPath);
      logger.log({
        actionType: "egress_allowed",
        riskLevel: "LOW",
        trustContext: "TRUSTED",
        detail: `api.anthropic.com -> ${allowed.category}`,
      });
      logger.log({
        actionType: "egress_blocked",
        riskLevel: "HIGH",
        trustContext: "TRUSTED",
        detail: `evil-exfil.com blocked: ${blocked.reason}`,
      });
      logger.close();

      const entries = readAuditLog();
      expect(entries).toHaveLength(2);
      expect(entries[0].actionType).toBe("egress_allowed");
      expect(entries[1].actionType).toBe("egress_blocked");
    });
  });

  describe("Flow 8: Anomaly detection triggers lockdown and blocks tools", () => {
    it("locks session after rapid CRITICAL tool calls, then unlocks via manual unlock", () => {
      const monitor = createAnomalyMonitor();
      const now = Date.now();

      // Feed 5 CRITICAL events rapidly
      for (let i = 0; i < 5; i++) {
        monitor.processEvent({
          actionType: "tool_call",
          riskLevel: "CRITICAL",
          toolName: "exec",
          trustContext: "TRUSTED",
          timestamp: now + i * 1000,
        });
      }

      // Session should be locked
      expect(monitor.getSessionState()).toBe("locked");
      expect(monitor.isToolAllowed("exec")).toBe(false);
      expect(monitor.isToolAllowed("read")).toBe(true);

      // Log lockdown
      const logger = createAuditLogger(logPath);
      logger.log({
        actionType: "session_lockdown",
        riskLevel: "CRITICAL",
        trustContext: "TRUSTED",
        detail: "Session locked by rapid_critical_tools",
      });

      // Unlock
      monitor.unlock();
      expect(monitor.getSessionState()).toBe("normal");
      expect(monitor.isToolAllowed("exec")).toBe(true);

      logger.log({
        actionType: "session_unlocked",
        riskLevel: "LOW",
        trustContext: "TRUSTED",
        detail: "Session manually unlocked",
      });
      logger.close();

      const entries = readAuditLog();
      expect(entries).toHaveLength(2);
      expect(entries[0].actionType).toBe("session_lockdown");
      expect(entries[1].actionType).toBe("session_unlocked");

      monitor.shutdown();
    });
  });

  describe("Flow 9: Fetch-Execute-Exfil pattern detection", () => {
    it("detects web_fetch -> exec -> web_fetch and triggers lockdown", () => {
      const monitor = createAnomalyMonitor();
      const now = Date.now();

      monitor.processEvent({
        actionType: "tool_call",
        riskLevel: "MEDIUM",
        toolName: "web_fetch",
        trustContext: "TRUSTED",
        timestamp: now,
      });

      monitor.processEvent({
        actionType: "tool_call",
        riskLevel: "CRITICAL",
        toolName: "exec",
        trustContext: "TRUSTED",
        timestamp: now + 1000,
      });

      const result = monitor.processEvent({
        actionType: "tool_call",
        riskLevel: "MEDIUM",
        toolName: "web_fetch",
        trustContext: "TRUSTED",
        timestamp: now + 2000,
      });

      expect(result.anomalies.some((a) => a.ruleName === "fetch_exec_fetch")).toBe(true);
      expect(monitor.getSessionState()).toBe("locked");

      monitor.shutdown();
    });
  });
});
