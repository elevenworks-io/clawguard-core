import { describe, expect, it, vi } from "vitest";
import { createApprovalHook } from "./approval-hook.js";
import { extractApprovalToken } from "./challenge-formatter.js";

describe("Approval Hook", () => {
  it("allows LOW risk tools without approval", async () => {
    const sent: string[] = [];
    const hook = createApprovalHook({
      sendChallenge: async (msg) => {
        sent.push(msg);
      },
    });

    const result = await hook.checkApproval({
      toolName: "read", // LOW risk
      toolCallId: "tc-1",
      params: {},
    });

    expect(result.blocked).toBe(false);
    expect(sent).toHaveLength(0);
    hook.shutdown();
  });

  it("allows MEDIUM risk tools without approval", async () => {
    const sent: string[] = [];
    const hook = createApprovalHook({
      sendChallenge: async (msg) => {
        sent.push(msg);
      },
    });

    const result = await hook.checkApproval({
      toolName: "write", // MEDIUM risk
      toolCallId: "tc-1",
      params: {},
    });

    expect(result.blocked).toBe(false);
    expect(sent).toHaveLength(0);
    hook.shutdown();
  });

  it("sends challenge for CRITICAL tools and resolves on approval", async () => {
    const sent: string[] = [];
    const hook = createApprovalHook({
      sendChallenge: async (msg) => {
        sent.push(msg);
      },
      ttlSeconds: 30,
    });

    // Start approval check in background
    const checkPromise = hook.checkApproval({
      toolName: "exec", // CRITICAL risk
      toolCallId: "tc-1",
      params: { command: "ls" },
    });

    // Wait a tick for the challenge to be sent
    await new Promise((resolve) => setTimeout(resolve, 50));

    expect(sent).toHaveLength(1);
    expect(sent[0]).toContain("CG-");

    // Extract the token from the sent message and submit it
    const token = extractApprovalToken(sent[0]);
    expect(token).not.toBeNull();
    hook.handleIncomingMessage(token!);

    const result = await checkPromise;
    expect(result.blocked).toBe(false);
    hook.shutdown();
  });

  it("blocks when approval times out", async () => {
    vi.useFakeTimers();
    const sent: string[] = [];
    const hook = createApprovalHook({
      sendChallenge: async (msg) => {
        sent.push(msg);
      },
      ttlSeconds: 5,
    });

    const checkPromise = hook.checkApproval({
      toolName: "exec",
      toolCallId: "tc-1",
      params: {},
      ttlMs: 1000,
    });

    // Let the challenge be sent
    await vi.advanceTimersByTimeAsync(100);
    expect(sent).toHaveLength(1);

    // Advance past timeout
    await vi.advanceTimersByTimeAsync(1100);

    const result = await checkPromise;
    expect(result.blocked).toBe(true);
    hook.shutdown();
    vi.useRealTimers();
  });

  it("blocks when sendChallenge throws", async () => {
    const hook = createApprovalHook({
      sendChallenge: async () => {
        throw new Error("channel offline");
      },
      ttlSeconds: 30,
    });

    const result = await hook.checkApproval({
      toolName: "exec",
      toolCallId: "tc-1",
      params: {},
    });

    expect(result.blocked).toBe(true);
    if (result.blocked) {
      expect(result.reason).toContain("sendChallenge failed");
      expect(result.reason).toContain("channel offline");
    }
    hook.shutdown();
  });

  it("does nothing when disabled", async () => {
    const sent: string[] = [];
    const hook = createApprovalHook({
      sendChallenge: async (msg) => {
        sent.push(msg);
      },
      enabled: false,
    });

    const result = await hook.checkApproval({
      toolName: "exec", // CRITICAL, but hook disabled
      toolCallId: "tc-1",
      params: {},
    });

    expect(result.blocked).toBe(false);
    expect(sent).toHaveLength(0);
    hook.shutdown();
  });
});
