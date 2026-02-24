import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { AuditLogEntry } from "./audit-logger.js";
import { createToolAuditHook } from "./tool-audit-hook.js";

describe("ClawGuard Tool Audit Hook", () => {
  let tempDir: string;
  let logPath: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "clawguard-hook-"));
    logPath = path.join(tempDir, "audit.jsonl");
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it("logs tool calls with risk classification", () => {
    const hook = createToolAuditHook(logPath);
    hook.onToolCall("read", { file_path: "/tmp/test.txt" });
    hook.close();

    const lines = fs.readFileSync(logPath, "utf-8").trim().split("\n");
    const entry = JSON.parse(lines[0]) as AuditLogEntry;
    expect(entry.actionType).toBe("tool_call");
    expect(entry.riskLevel).toBe("LOW");
    expect(entry.toolName).toBe("read");
  });

  it("classifies exec as CRITICAL", () => {
    const hook = createToolAuditHook(logPath);
    hook.onToolCall("exec", { command: "ls" });
    hook.close();

    const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
    expect(entry.riskLevel).toBe("CRITICAL");
  });

  it("maintains hash chain across tool calls", () => {
    const hook = createToolAuditHook(logPath);
    hook.onToolCall("read", { file_path: "/a" });
    hook.onToolCall("write", { file_path: "/b", content: "x" });
    hook.onToolCall("exec", { command: "ls" });
    hook.close();

    const lines = fs.readFileSync(logPath, "utf-8").trim().split("\n");
    expect(lines).toHaveLength(3);
    const first = JSON.parse(lines[0]) as AuditLogEntry;
    const second = JSON.parse(lines[1]) as AuditLogEntry;
    const third = JSON.parse(lines[2]) as AuditLogEntry;
    expect(first.prevHash).toBe("GENESIS");
    expect(second.prevHash).toBe(first.hash);
    expect(third.prevHash).toBe(second.hash);
  });
});
