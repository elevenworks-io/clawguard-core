import { describe, expect, it, vi } from "vitest";
import { createApprovalGate } from "./approval-gate.js";
import { createTokenSecret } from "./token-generator.js";

describe("Approval Gate", () => {
  const secret = createTokenSecret();

  it("creates pending approval and returns challenge info", () => {
    const gate = createApprovalGate({ secret, ttlSeconds: 300, maxPending: 10 });
    const result = gate.requestApproval({
      toolCallId: "tc-1",
      toolName: "exec",
      toolParams: { command: "ls" },
    });
    expect("id" in result).toBe(true);
    if ("id" in result) {
      expect(result.displayToken).toMatch(/^CG-/);
      expect(result.toolName).toBe("exec");
      expect(gate.pendingCount()).toBe(1);
    }
    gate.shutdown();
  });

  it("resolves approval with correct token", () => {
    const gate = createApprovalGate({ secret, ttlSeconds: 300, maxPending: 10 });
    const req = gate.requestApproval({
      toolCallId: "tc-1",
      toolName: "exec",
      toolParams: {},
    });
    expect("displayToken" in req).toBe(true);
    if ("displayToken" in req) {
      const result = gate.submitToken(req.displayToken);
      expect(result.approved).toBe(true);
      expect(result.toolCallId).toBe("tc-1");
    }
    gate.shutdown();
  });

  it("rejects wrong token", () => {
    const gate = createApprovalGate({ secret, ttlSeconds: 300, maxPending: 10 });
    gate.requestApproval({
      toolCallId: "tc-1",
      toolName: "exec",
      toolParams: {},
    });
    const result = gate.submitToken("CG-FAKEEE");
    expect(result.approved).toBe(false);
    gate.shutdown();
  });

  it("enforces single-use (replay rejected)", () => {
    const gate = createApprovalGate({ secret, ttlSeconds: 300, maxPending: 10 });
    const req = gate.requestApproval({
      toolCallId: "tc-1",
      toolName: "exec",
      toolParams: {},
    });
    if ("displayToken" in req) {
      gate.submitToken(req.displayToken); // first use
      const replay = gate.submitToken(req.displayToken); // replay
      expect(replay.approved).toBe(false);
    }
    gate.shutdown();
  });

  it("expires after TTL", () => {
    vi.useFakeTimers();
    const gate = createApprovalGate({ secret, ttlSeconds: 5, maxPending: 10 });
    const req = gate.requestApproval({
      toolCallId: "tc-1",
      toolName: "exec",
      toolParams: {},
    });

    // Advance past TTL + cleanup interval
    vi.advanceTimersByTime(6000);

    if ("displayToken" in req) {
      const result = gate.submitToken(req.displayToken);
      expect(result.approved).toBe(false);
    }
    expect(gate.pendingCount()).toBe(0);
    gate.shutdown();
    vi.useRealTimers();
  });

  it("rejects when max pending reached", () => {
    const gate = createApprovalGate({ secret, ttlSeconds: 300, maxPending: 2 });
    gate.requestApproval({ toolCallId: "tc-1", toolName: "exec", toolParams: {} });
    gate.requestApproval({ toolCallId: "tc-2", toolName: "exec", toolParams: {} });
    const result = gate.requestApproval({ toolCallId: "tc-3", toolName: "exec", toolParams: {} });
    expect("error" in result).toBe(true);
    gate.shutdown();
  });

  it("waitForApproval resolves on submit", async () => {
    const gate = createApprovalGate({ secret, ttlSeconds: 300, maxPending: 10 });
    const req = gate.requestApproval({
      toolCallId: "tc-1",
      toolName: "exec",
      toolParams: {},
    });
    if ("id" in req && "displayToken" in req) {
      const waitPromise = gate.waitForApproval(req.id);
      // Submit after a tick
      setTimeout(() => gate.submitToken(req.displayToken), 10);
      const result = await waitPromise;
      expect(result.approved).toBe(true);
    }
    gate.shutdown();
  });

  it("waitForApproval rejects on timeout", async () => {
    vi.useFakeTimers();
    const gate = createApprovalGate({ secret, ttlSeconds: 300, maxPending: 10 });
    const req = gate.requestApproval({
      toolCallId: "tc-1",
      toolName: "exec",
      toolParams: {},
    });
    if ("id" in req) {
      const waitPromise = gate.waitForApproval(req.id, 1000);
      vi.advanceTimersByTime(1100);
      const result = await waitPromise;
      expect(result.approved).toBe(false);
      expect(result.reason).toContain("timed out");
    }
    gate.shutdown();
    vi.useRealTimers();
  });
});
