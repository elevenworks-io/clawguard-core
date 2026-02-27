import { describe, expect, it, vi } from "vitest";

// CLAWGUARD: undo global auth-hardening mock — this file tests the real implementation
vi.unmock("./auth-hardening.js");

import { assertClawGuardAuth, validateTokenStrength } from "./auth-hardening.js";

describe("ClawGuard Auth Hardening", () => {
  it("rejects auth mode 'none'", () => {
    expect(() =>
      assertClawGuardAuth({ mode: "none", token: undefined, password: undefined }),
    ).toThrow("ClawGuard requires authentication");
  });

  it("accepts auth mode 'token' with valid token", () => {
    expect(() =>
      assertClawGuardAuth({
        mode: "token",
        token: "a".repeat(32),
        password: undefined,
      }),
    ).not.toThrow();
  });

  it("rejects token shorter than 32 characters", () => {
    expect(() => validateTokenStrength("short", 32)).toThrow("minimum 32 characters");
  });

  it("accepts token of exactly 32 characters", () => {
    expect(() => validateTokenStrength("a".repeat(32), 32)).not.toThrow();
  });

  it("accepts password mode", () => {
    expect(() =>
      assertClawGuardAuth({
        mode: "password",
        token: undefined,
        password: "a".repeat(32),
      }),
    ).not.toThrow();
  });

  it("rejects password shorter than min length", () => {
    expect(() =>
      assertClawGuardAuth({
        mode: "password",
        token: undefined,
        password: "short",
      }),
    ).toThrow("minimum 32 characters");
  });
});
