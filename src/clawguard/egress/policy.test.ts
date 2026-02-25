import { describe, expect, it } from "vitest";
import { matchesDomain, checkDomainAgainstPolicy } from "./policy.js";
import type { EgressDecision } from "./policy.js";

describe("Egress Domain Matching", () => {
  it("matches exact domain", () => {
    expect(matchesDomain("api.anthropic.com", "api.anthropic.com")).toBe(true);
  });

  it("rejects different domain", () => {
    expect(matchesDomain("evil.com", "api.anthropic.com")).toBe(false);
  });

  it("matches wildcard subdomain", () => {
    expect(matchesDomain("us-east.api.anthropic.com", "*.anthropic.com")).toBe(true);
  });

  it("wildcard does not match the base domain itself", () => {
    expect(matchesDomain("anthropic.com", "*.anthropic.com")).toBe(false);
  });

  it("wildcard matches single-level subdomain", () => {
    expect(matchesDomain("api.anthropic.com", "*.anthropic.com")).toBe(true);
  });

  it("normalizes to lowercase", () => {
    expect(matchesDomain("API.Anthropic.COM", "api.anthropic.com")).toBe(true);
  });

  it("strips trailing dots", () => {
    expect(matchesDomain("api.anthropic.com.", "api.anthropic.com")).toBe(true);
  });
});

describe("Egress Policy Check", () => {
  const allowedDomains = ["api.anthropic.com", "*.openai.com", "registry.npmjs.org"];

  it("allows domain in allowlist", () => {
    const result = checkDomainAgainstPolicy("api.anthropic.com", {
      defaultPolicy: "deny",
      allowedDomains,
    });
    expect(result.allowed).toBe(true);
    expect(result.matchedDomain).toBe("api.anthropic.com");
  });

  it("allows wildcard-matched domain", () => {
    const result = checkDomainAgainstPolicy("api.openai.com", {
      defaultPolicy: "deny",
      allowedDomains,
    });
    expect(result.allowed).toBe(true);
    expect(result.matchedDomain).toBe("*.openai.com");
  });

  it("blocks domain not in allowlist (deny policy)", () => {
    const result = checkDomainAgainstPolicy("evil.com", {
      defaultPolicy: "deny",
      allowedDomains,
    });
    expect(result.allowed).toBe(false);
    expect(result.reason).toContain("not in any active egress category");
  });

  it("allows any domain with allow policy", () => {
    const result = checkDomainAgainstPolicy("anything.com", {
      defaultPolicy: "allow",
      allowedDomains: [],
    });
    expect(result.allowed).toBe(true);
  });

  it("blocks empty hostname", () => {
    const result = checkDomainAgainstPolicy("", {
      defaultPolicy: "allow",
      allowedDomains: [],
    });
    expect(result.allowed).toBe(false);
    expect(result.reason).toContain("empty hostname");
  });

  it("returns EgressDecision with optional category field", () => {
    const decision: EgressDecision = checkDomainAgainstPolicy("api.anthropic.com", {
      defaultPolicy: "deny",
      allowedDomains: ["api.anthropic.com"],
    });
    expect(decision.allowed).toBe(true);
    expect(decision.category).toBeUndefined();
  });
});
