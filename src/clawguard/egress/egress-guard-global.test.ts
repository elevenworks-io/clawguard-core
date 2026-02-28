import { afterEach, describe, expect, it, vi } from "vitest";

vi.unmock("./egress-guard-global.js");
vi.unmock("./egress-guard.js");

import { getGlobalEgressGuard, resetGlobalEgressGuard } from "./egress-guard-global.js";

describe("Global Egress Guard Singleton", () => {
  afterEach(() => {
    resetGlobalEgressGuard();
  });

  it("returns the same instance across calls", () => {
    const a = getGlobalEgressGuard();
    const b = getGlobalEgressGuard();
    expect(a).toBe(b);
  });

  it("returns a fresh instance after reset", () => {
    const a = getGlobalEgressGuard();
    resetGlobalEgressGuard();
    const b = getGlobalEgressGuard();
    expect(a).not.toBe(b);
  });

  it("delegates to real egress guard check", () => {
    const guard = getGlobalEgressGuard();
    const result = guard.check("https://api.anthropic.com/v1/messages");
    expect(result.allowed).toBe(true);
  });
});
