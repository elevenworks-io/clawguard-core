import { describe, expect, it } from "vitest";
import { formatApprovalChallenge, extractApprovalToken } from "./challenge-formatter.js";

describe("Challenge Formatter", () => {
  it("formats challenge with tool info, token, and TTL", () => {
    const msg = formatApprovalChallenge({
      toolName: "exec",
      toolParams: { command: "rm -rf /tmp/test" },
      displayToken: "CG-A7X3K9",
      ttlSeconds: 300,
    });
    expect(msg).toContain("exec");
    expect(msg).toContain("CG-A7X3K9");
    expect(msg).toContain("300 seconds");
    expect(msg).toContain("rm -rf /tmp/test");
  });

  it("truncates long command params", () => {
    const longParam = "a".repeat(300);
    const msg = formatApprovalChallenge({
      toolName: "exec",
      toolParams: { command: longParam },
      displayToken: "CG-ABC123",
      ttlSeconds: 60,
    });
    expect(msg).toContain("...");
    expect(msg.length).toBeLessThan(longParam.length + 200);
  });

  it("extracts token from exact match", () => {
    expect(extractApprovalToken("CG-A7X3K9")).toBe("CG-A7X3K9");
  });

  it("extracts token from surrounding text", () => {
    expect(extractApprovalToken("yes CG-A7X3K9 please")).toBe("CG-A7X3K9");
  });

  it("normalizes lowercase to uppercase", () => {
    expect(extractApprovalToken("cg-a7x3k9")).toBe("CG-A7X3K9");
  });

  it("returns null when no token found", () => {
    expect(extractApprovalToken("just some random text")).toBeNull();
  });

  it("returns null for empty input", () => {
    expect(extractApprovalToken("")).toBeNull();
  });
});
