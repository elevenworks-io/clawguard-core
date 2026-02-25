import { describe, expect, it } from "vitest";
import { EGRESS_CATEGORIES, resolveActiveAllowlist } from "./categories.js";

describe("Egress Categories", () => {
  it("defines llm_providers with anthropic and openai", () => {
    const cat = EGRESS_CATEGORIES.llm_providers;
    expect(cat).toBeDefined();
    expect(cat.domains).toContain("api.anthropic.com");
    expect(cat.domains).toContain("api.openai.com");
  });

  it("defines package_registries with npmjs", () => {
    const cat = EGRESS_CATEGORIES.package_registries;
    expect(cat.domains).toContain("registry.npmjs.org");
  });

  it("defines search_engines", () => {
    const cat = EGRESS_CATEGORIES.search_engines;
    expect(cat.domains.length).toBeGreaterThan(0);
  });

  it("defines tools category", () => {
    const cat = EGRESS_CATEGORIES.tools;
    expect(cat.domains).toContain("api.firecrawl.dev");
  });
});

describe("resolveActiveAllowlist", () => {
  it("returns only llm_providers domains by default", () => {
    const domains = resolveActiveAllowlist(["llm_providers"], []);
    expect(domains).toContain("api.anthropic.com");
    expect(domains).not.toContain("registry.npmjs.org");
  });

  it("combines multiple categories", () => {
    const domains = resolveActiveAllowlist(["llm_providers", "package_registries"], []);
    expect(domains).toContain("api.anthropic.com");
    expect(domains).toContain("registry.npmjs.org");
  });

  it("includes custom domains", () => {
    const domains = resolveActiveAllowlist(["llm_providers"], ["*.internal.corp.com"]);
    expect(domains).toContain("api.anthropic.com");
    expect(domains).toContain("*.internal.corp.com");
  });

  it("ignores unknown categories", () => {
    const domains = resolveActiveAllowlist(["nonexistent"], []);
    expect(domains).toEqual([]);
  });

  it("deduplicates domains", () => {
    const domains = resolveActiveAllowlist(
      ["llm_providers", "llm_providers"],
      ["api.anthropic.com"],
    );
    const anthropicCount = domains.filter((d) => d === "api.anthropic.com").length;
    expect(anthropicCount).toBe(1);
  });
});
