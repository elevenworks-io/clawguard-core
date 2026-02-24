import { describe, expect, it } from "vitest";
import {
  createTokenSecret,
  generateApprovalToken,
  validateApprovalToken,
} from "./token-generator.js";

describe("HMAC Token Generator", () => {
  const secret = createTokenSecret();

  it("generates a token with CG- prefix", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(result.displayToken).toMatch(/^CG-[A-Z0-9]{6}$/);
  });

  it("generates different tokens for different tool calls", () => {
    const t1 = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    const t2 = generateApprovalToken({ secret, toolCallId: "tc-2", toolName: "exec" });
    expect(t1.displayToken).not.toBe(t2.displayToken);
  });

  it("validates a correct token", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(
      validateApprovalToken({
        displayToken: result.displayToken,
        hmac: result.hmac,
      }),
    ).toBe(true);
  });

  it("rejects a tampered token", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(
      validateApprovalToken({
        displayToken: "CG-FAKEEE",
        hmac: result.hmac,
      }),
    ).toBe(false);
  });

  it("rejects a token with wrong HMAC", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(
      validateApprovalToken({
        displayToken: result.displayToken,
        hmac: "0".repeat(64),
      }),
    ).toBe(false);
  });

  it("createTokenSecret returns 32 bytes hex", () => {
    const s = createTokenSecret();
    expect(s).toHaveLength(64);
    expect(s).toMatch(/^[0-9a-f]{64}$/);
  });

  it("respects custom token length", () => {
    const result = generateApprovalToken({
      secret,
      toolCallId: "tc-1",
      toolName: "exec",
      tokenLength: 8,
    });
    expect(result.displayToken).toMatch(/^CG-[A-Z0-9]{8}$/);
  });
});
