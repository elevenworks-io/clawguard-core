import { describe, expect, it, vi } from "vitest";

// CLAWGUARD: undo global egress guard mock — this file tests the real implementation
vi.unmock("./egress-guard.js");

import { createEgressGuard, EgressBlockedError } from "./egress-guard.js";

describe("Egress Guard", () => {
  it("allows URL to domain in active category", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: ["llm_providers"],
      customDomains: [],
    });
    const result = guard.check("https://api.anthropic.com/v1/messages");
    expect(result.allowed).toBe(true);
    expect(result.category).toBe("llm_providers");
  });

  it("blocks URL to domain not in any active category", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: ["llm_providers"],
      customDomains: [],
    });
    const result = guard.check("https://evil.com/exfil");
    expect(result.allowed).toBe(false);
    expect(result.reason).toContain("evil.com");
  });

  it("allows URL with custom domain wildcard", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: [],
      customDomains: ["*.corp.internal"],
    });
    const result = guard.check("https://api.corp.internal/data");
    expect(result.allowed).toBe(true);
  });

  it("allows all URLs when disabled", () => {
    const guard = createEgressGuard({
      enabled: false,
      defaultPolicy: "deny",
      activeCategories: [],
      customDomains: [],
    });
    const result = guard.check("https://anything.com/whatever");
    expect(result.allowed).toBe(true);
  });

  it("allows all URLs with allow policy", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "allow",
      activeCategories: [],
      customDomains: [],
    });
    const result = guard.check("https://anything.com/whatever");
    expect(result.allowed).toBe(true);
  });

  it("rejects invalid URLs", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: ["llm_providers"],
      customDomains: [],
    });
    const result = guard.check("not-a-url");
    expect(result.allowed).toBe(false);
    expect(result.reason).toContain("Invalid URL");
  });

  it("resolves category name for matched domain", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: ["llm_providers", "search_engines"],
      customDomains: [],
    });
    const result = guard.check("https://www.google.com/search?q=test");
    expect(result.allowed).toBe(true);
    expect(result.category).toBe("search_engines");
  });

  it("labels custom domains as 'custom' category", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: [],
      customDomains: ["my-api.example.com"],
    });
    const result = guard.check("https://my-api.example.com/endpoint");
    expect(result.allowed).toBe(true);
    expect(result.category).toBe("custom");
  });

  it("assertAllowed throws EgressBlockedError for blocked URLs", () => {
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: [],
      customDomains: [],
    });
    expect(() => guard.assertAllowed("https://blocked.com")).toThrow(EgressBlockedError);
  });
});
