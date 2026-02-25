# ClawGuard Phase 3 Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add application-layer egress filtering with category-based domain allowlists and hybrid anomaly detection (deterministic rules + statistical profiling) with a three-tier reaction system (WARN/THROTTLE/LOCKDOWN) to ClawGuard.

**Architecture:** Two modules in `src/clawguard/` — `egress/` (domain allowlist, PII-aware logging, fetch-guard hook) and `anomaly/` (rule engine, session profiling, session restrictor). Both integrate into the existing audit log and upstream hooks. The session restrictor bridges anomaly detection to tool execution via `pi-tools.before-tool-call.ts`. LOCKDOWN unlock reuses the Phase 2 HITL approval system.

**Tech Stack:** TypeScript (ESM), Vitest, Node.js 22+, pnpm, node:crypto (for no external deps)

---

## Task 1: Extend ClawGuard Config for Phase 3

**Files:**

- Modify: `src/clawguard/config.ts`
- Modify: `src/clawguard/config.test.ts`

**Step 1: Write the failing test**

Add these tests to the existing test file `src/clawguard/config.test.ts`:

```typescript
it("returns defaults for egress config", () => {
  const cfg = loadClawGuardConfig();
  expect(cfg.egress.enabled).toBe(true);
  expect(cfg.egress.defaultPolicy).toBe("deny");
  expect(cfg.egress.activeCategories).toEqual(["llm_providers"]);
  expect(cfg.egress.customDomains).toEqual([]);
  expect(cfg.egress.logRequests).toBe(true);
  expect(cfg.egress.logBlockedOnly).toBe(false);
});

it("returns defaults for anomaly config", () => {
  const cfg = loadClawGuardConfig();
  expect(cfg.anomaly.enabled).toBe(true);
  expect(cfg.anomaly.rules.rapid_critical_tools.enabled).toBe(true);
  expect(cfg.anomaly.rules.rapid_critical_tools.threshold).toBe(3);
  expect(cfg.anomaly.rules.rapid_critical_tools.windowSeconds).toBe(300);
  expect(cfg.anomaly.rules.rapid_critical_tools.reaction).toBe("lockdown");
  expect(cfg.anomaly.rules.exec_burst.reaction).toBe("throttle");
  expect(cfg.anomaly.rules.fetch_exec_fetch.reaction).toBe("lockdown");
  expect(cfg.anomaly.profiling.enabled).toBe(true);
  expect(cfg.anomaly.profiling.windowSize).toBe(100);
  expect(cfg.anomaly.profiling.deviationThreshold).toBe(2.0);
  expect(cfg.anomaly.reactions.notifyAdmin).toBe(true);
  expect(cfg.anomaly.reactions.throttleCooldownSeconds).toBe(300);
  expect(cfg.anomaly.reactions.lockdownTimeoutSeconds).toBe(1800);
  expect(cfg.anomaly.reactions.lockdownAllowHitlUnlock).toBe(true);
});

it("merges partial egress overrides", () => {
  const cfg = loadClawGuardConfig({
    egress: { activeCategories: ["llm_providers", "search_engines"] },
  });
  expect(cfg.egress.activeCategories).toEqual(["llm_providers", "search_engines"]);
  expect(cfg.egress.enabled).toBe(true);
  expect(cfg.egress.defaultPolicy).toBe("deny");
});

it("merges partial anomaly rule overrides", () => {
  const cfg = loadClawGuardConfig({
    anomaly: {
      rules: {
        exec_burst: { threshold: 20 },
      },
    },
  });
  expect(cfg.anomaly.rules.exec_burst.threshold).toBe(20);
  expect(cfg.anomaly.rules.exec_burst.reaction).toBe("throttle");
  expect(cfg.anomaly.rules.rapid_critical_tools.threshold).toBe(3);
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/config.test.ts`
Expected: FAIL — `cfg.egress` is undefined

**Step 3: Extend implementation**

In `src/clawguard/config.ts`, add the new types:

```typescript
export type AnomalyReaction = "warn" | "throttle" | "lockdown";

export type AnomalyRuleConfig = {
  enabled: boolean;
  threshold?: number;
  windowSeconds?: number;
  multiplier?: number;
  reaction: AnomalyReaction;
};

export type ClawGuardEgressConfig = {
  enabled: boolean;
  defaultPolicy: "deny" | "allow";
  activeCategories: string[];
  customDomains: string[];
  logRequests: boolean;
  logBlockedOnly: boolean;
};

export type ClawGuardAnomalyConfig = {
  enabled: boolean;
  rules: {
    rapid_critical_tools: AnomalyRuleConfig;
    exec_burst: AnomalyRuleConfig;
    fetch_exec_fetch: AnomalyRuleConfig;
    untrusted_to_critical: AnomalyRuleConfig;
    egress_blocked_burst: AnomalyRuleConfig;
    risk_escalation: AnomalyRuleConfig;
    token_volume_spike: AnomalyRuleConfig;
    approval_timeout_streak: AnomalyRuleConfig;
  };
  profiling: {
    enabled: boolean;
    windowSize: number;
    deviationThreshold: number;
    reaction: AnomalyReaction;
  };
  reactions: {
    notifyAdmin: boolean;
    throttleCooldownSeconds: number;
    lockdownTimeoutSeconds: number;
    lockdownAllowHitlUnlock: boolean;
  };
};
```

Add `egress: ClawGuardEgressConfig` and `anomaly: ClawGuardAnomalyConfig` to `ClawGuardConfig`.

Add defaults to `DEFAULT_CLAWGUARD_CONFIG`:

```typescript
egress: {
  enabled: true,
  defaultPolicy: "deny",
  activeCategories: ["llm_providers"],
  customDomains: [],
  logRequests: true,
  logBlockedOnly: false,
},
anomaly: {
  enabled: true,
  rules: {
    rapid_critical_tools: { enabled: true, threshold: 3, windowSeconds: 300, reaction: "lockdown" },
    exec_burst: { enabled: true, threshold: 10, windowSeconds: 120, reaction: "throttle" },
    fetch_exec_fetch: { enabled: true, reaction: "lockdown" },
    untrusted_to_critical: { enabled: true, reaction: "lockdown" },
    egress_blocked_burst: { enabled: true, threshold: 5, windowSeconds: 60, reaction: "throttle" },
    risk_escalation: { enabled: true, threshold: 3, reaction: "warn" },
    token_volume_spike: { enabled: true, multiplier: 5, reaction: "warn" },
    approval_timeout_streak: { enabled: true, threshold: 3, reaction: "lockdown" },
  },
  profiling: {
    enabled: true,
    windowSize: 100,
    deviationThreshold: 2.0,
    reaction: "warn",
  },
  reactions: {
    notifyAdmin: true,
    throttleCooldownSeconds: 300,
    lockdownTimeoutSeconds: 1800,
    lockdownAllowHitlUnlock: true,
  },
},
```

Update `loadClawGuardConfig` to merge `egress` (shallow) and `anomaly` (deep merge for `rules`, `profiling`, `reactions`). For `anomaly.rules`, merge each rule individually so partial overrides work:

```typescript
anomaly: {
  ...DEFAULT_CLAWGUARD_CONFIG.anomaly,
  ...overrides?.anomaly,
  rules: {
    rapid_critical_tools: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.rapid_critical_tools, ...overrides?.anomaly?.rules?.rapid_critical_tools },
    exec_burst: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.exec_burst, ...overrides?.anomaly?.rules?.exec_burst },
    fetch_exec_fetch: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.fetch_exec_fetch, ...overrides?.anomaly?.rules?.fetch_exec_fetch },
    untrusted_to_critical: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.untrusted_to_critical, ...overrides?.anomaly?.rules?.untrusted_to_critical },
    egress_blocked_burst: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.egress_blocked_burst, ...overrides?.anomaly?.rules?.egress_blocked_burst },
    risk_escalation: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.risk_escalation, ...overrides?.anomaly?.rules?.risk_escalation },
    token_volume_spike: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.token_volume_spike, ...overrides?.anomaly?.rules?.token_volume_spike },
    approval_timeout_streak: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.rules.approval_timeout_streak, ...overrides?.anomaly?.rules?.approval_timeout_streak },
  },
  profiling: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.profiling, ...overrides?.anomaly?.profiling },
  reactions: { ...DEFAULT_CLAWGUARD_CONFIG.anomaly.reactions, ...overrides?.anomaly?.reactions },
},
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/config.test.ts`
Expected: PASS (all 11+ tests)

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): extend config with egress and anomaly detection settings" src/clawguard/config.ts src/clawguard/config.test.ts
```

---

## Task 2: Egress Policy Types & Domain Matching

**Files:**

- Create: `src/clawguard/egress/policy.ts`
- Create: `src/clawguard/egress/policy.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/egress/policy.test.ts
import { describe, expect, it } from "vitest";
import { matchesDomain, type EgressDecision, checkDomainAgainstPolicy } from "./policy.js";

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
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/egress/policy.test.ts`
Expected: FAIL — module not found

**Step 3: Write implementation**

```typescript
// src/clawguard/egress/policy.ts

export type EgressDecision = {
  allowed: boolean;
  reason?: string;
  matchedDomain?: string;
  category?: string;
};

export type EgressPolicyInput = {
  defaultPolicy: "deny" | "allow";
  allowedDomains: string[];
};

function normalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.+$/, "");
}

export function matchesDomain(hostname: string, pattern: string): boolean {
  const h = normalizeDomain(hostname);
  const p = normalizeDomain(pattern);
  if (!h || !p) return false;

  if (p.startsWith("*.")) {
    const suffix = p.slice(2);
    return h !== suffix && h.endsWith(`.${suffix}`);
  }

  return h === p;
}

export function checkDomainAgainstPolicy(
  hostname: string,
  policy: EgressPolicyInput,
): EgressDecision {
  const normalized = normalizeDomain(hostname);
  if (!normalized) {
    return { allowed: false, reason: "Egress blocked: empty hostname" };
  }

  if (policy.defaultPolicy === "allow") {
    return { allowed: true };
  }

  for (const pattern of policy.allowedDomains) {
    if (matchesDomain(normalized, pattern)) {
      return { allowed: true, matchedDomain: pattern };
    }
  }

  return {
    allowed: false,
    reason: `Egress blocked: ${normalized} is not in any active egress category`,
  };
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/egress/policy.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add egress policy types and domain matching" src/clawguard/egress/policy.ts src/clawguard/egress/policy.test.ts
```

---

## Task 3: Egress Categories with Default Domain Lists

**Files:**

- Create: `src/clawguard/egress/categories.ts`
- Create: `src/clawguard/egress/categories.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/egress/categories.test.ts
import { describe, expect, it } from "vitest";
import { EGRESS_CATEGORIES, resolveActiveAllowlist, type EgressCategory } from "./categories.js";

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
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/egress/categories.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/egress/categories.ts

export type EgressCategory = {
  name: string;
  description: string;
  domains: string[];
};

export const EGRESS_CATEGORIES: Record<string, EgressCategory> = {
  llm_providers: {
    name: "LLM Providers",
    description: "AI model API endpoints",
    domains: [
      "api.anthropic.com",
      "api.openai.com",
      "generativelanguage.googleapis.com",
      "api.mistral.ai",
      "api.groq.com",
      "api.together.xyz",
      "api.deepseek.com",
      "api.cohere.com",
      "api.x.ai",
      "*.openpipe.ai",
    ],
  },
  package_registries: {
    name: "Package Registries",
    description: "Language package managers",
    domains: ["registry.npmjs.org", "pypi.org", "rubygems.org", "crates.io", "pkg.go.dev"],
  },
  search_engines: {
    name: "Search Engines",
    description: "Web search APIs",
    domains: [
      "www.google.com",
      "www.bing.com",
      "duckduckgo.com",
      "html.duckduckgo.com",
      "api.search.brave.com",
      "api.tavily.com",
    ],
  },
  tools: {
    name: "Tools & Services",
    description: "External tool APIs used by the agent",
    domains: ["api.firecrawl.dev", "r.jina.ai", "s.jina.ai"],
  },
};

export function resolveActiveAllowlist(
  activeCategories: string[],
  customDomains: string[],
): string[] {
  const domainSet = new Set<string>();

  for (const categoryName of activeCategories) {
    const category = EGRESS_CATEGORIES[categoryName];
    if (category) {
      for (const domain of category.domains) {
        domainSet.add(domain);
      }
    }
  }

  for (const domain of customDomains) {
    domainSet.add(domain);
  }

  return Array.from(domainSet);
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/egress/categories.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add egress categories with default domain lists" src/clawguard/egress/categories.ts src/clawguard/egress/categories.test.ts
```

---

## Task 4: Egress Guard (Core Logic)

**Files:**

- Create: `src/clawguard/egress/egress-guard.ts`
- Create: `src/clawguard/egress/egress-guard.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/egress/egress-guard.test.ts
import { describe, expect, it } from "vitest";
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
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/egress/egress-guard.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/egress/egress-guard.ts
import { loadClawGuardConfig } from "../config.js";
import { EGRESS_CATEGORIES, resolveActiveAllowlist } from "./categories.js";
import { checkDomainAgainstPolicy, matchesDomain, type EgressDecision } from "./policy.js";

export class EgressBlockedError extends Error {
  constructor(
    message: string,
    public readonly domain: string,
  ) {
    super(message);
    this.name = "EgressBlockedError";
  }
}

export type EgressCheckResult = EgressDecision & {
  hostname?: string;
  category?: string;
};

export type EgressGuardOpts = {
  enabled?: boolean;
  defaultPolicy?: "deny" | "allow";
  activeCategories?: string[];
  customDomains?: string[];
};

function resolveCategoryForDomain(
  hostname: string,
  activeCategories: string[],
): string | undefined {
  for (const catName of activeCategories) {
    const cat = EGRESS_CATEGORIES[catName];
    if (cat) {
      for (const pattern of cat.domains) {
        if (matchesDomain(hostname, pattern)) {
          return catName;
        }
      }
    }
  }
  return undefined;
}

export function createEgressGuard(opts?: EgressGuardOpts) {
  const cfg = loadClawGuardConfig();
  const enabled = opts?.enabled ?? cfg.egress.enabled;
  const defaultPolicy = opts?.defaultPolicy ?? cfg.egress.defaultPolicy;
  const activeCategories = opts?.activeCategories ?? cfg.egress.activeCategories;
  const customDomains = opts?.customDomains ?? cfg.egress.customDomains;
  const allowedDomains = resolveActiveAllowlist(activeCategories, customDomains);

  return {
    check(url: string): EgressCheckResult {
      if (!enabled) {
        return { allowed: true };
      }

      let hostname: string;
      try {
        hostname = new URL(url).hostname;
      } catch {
        return { allowed: false, reason: "Egress blocked: Invalid URL" };
      }

      const decision = checkDomainAgainstPolicy(hostname, {
        defaultPolicy,
        allowedDomains,
      });

      if (!decision.allowed) {
        return { ...decision, hostname };
      }

      // Resolve which category matched
      const category = resolveCategoryForDomain(hostname, activeCategories) ?? "custom";

      return { ...decision, hostname, category };
    },

    assertAllowed(url: string): void {
      const result = this.check(url);
      if (!result.allowed) {
        throw new EgressBlockedError(result.reason ?? "Egress blocked", result.hostname ?? url);
      }
    },
  };
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/egress/egress-guard.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add egress guard with category-based domain allowlist" src/clawguard/egress/egress-guard.ts src/clawguard/egress/egress-guard.test.ts
```

---

## Task 5: PII-Aware Egress Logger

**Files:**

- Create: `src/clawguard/egress/egress-logger.ts`
- Create: `src/clawguard/egress/egress-logger.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/egress/egress-logger.test.ts
import { describe, expect, it } from "vitest";
import { formatEgressLogEntry, type EgressLogEntry } from "./egress-logger.js";

describe("Egress Logger", () => {
  it("formats an allowed request entry", () => {
    const entry = formatEgressLogEntry({
      url: "https://api.anthropic.com/v1/messages",
      method: "POST",
      allowed: true,
      category: "llm_providers",
      triggeringTool: "web_fetch",
    });
    expect(entry.domain).toBe("api.anthropic.com");
    expect(entry.path).toBe("/v1/messages");
    expect(entry.method).toBe("POST");
    expect(entry.allowed).toBe(true);
    expect(entry.category).toBe("llm_providers");
    expect(entry.triggeringTool).toBe("web_fetch");
  });

  it("formats a blocked request entry", () => {
    const entry = formatEgressLogEntry({
      url: "https://evil.com/exfil?data=secret",
      method: "GET",
      allowed: false,
      reason: "not in allowlist",
      triggeringTool: "web_fetch",
    });
    expect(entry.domain).toBe("evil.com");
    expect(entry.allowed).toBe(false);
    expect(entry.reason).toContain("not in allowlist");
  });

  it("redacts PII from URL path", () => {
    const entry = formatEgressLogEntry({
      url: "https://api.example.com/users/user@example.com/data",
      method: "GET",
      allowed: true,
      category: "custom",
      triggeringTool: "web_fetch",
    });
    expect(entry.path).not.toContain("user@example.com");
    expect(entry.path).toContain("[EMAIL-1]");
  });

  it("redacts PII with IBAN in query string", () => {
    const entry = formatEgressLogEntry({
      url: "https://api.example.com/pay?iban=DE89370400440532013000",
      method: "POST",
      allowed: true,
      category: "custom",
      triggeringTool: "web_fetch",
    });
    expect(entry.path).not.toContain("DE89370400440532013000");
    expect(entry.path).toContain("[IBAN-1]");
  });

  it("handles invalid URLs gracefully", () => {
    const entry = formatEgressLogEntry({
      url: "not-a-url",
      method: "GET",
      allowed: false,
      reason: "Invalid URL",
      triggeringTool: "web_fetch",
    });
    expect(entry.domain).toBe("unknown");
    expect(entry.path).toBe("unknown");
  });

  it("includes response metadata when provided", () => {
    const entry = formatEgressLogEntry({
      url: "https://api.anthropic.com/v1/messages",
      method: "POST",
      allowed: true,
      category: "llm_providers",
      triggeringTool: "web_fetch",
      responseStatus: 200,
      responseBytes: 4096,
      durationMs: 250,
    });
    expect(entry.responseStatus).toBe(200);
    expect(entry.responseBytes).toBe(4096);
    expect(entry.durationMs).toBe(250);
  });
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/egress/egress-logger.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/egress/egress-logger.ts
import { redactPii } from "../privacy/pii-redactor.js";
import { DEFAULT_CLAWGUARD_CONFIG } from "../config.js";

export type EgressLogEntry = {
  domain: string;
  path: string;
  method: string;
  allowed: boolean;
  category?: string;
  reason?: string;
  triggeringTool?: string;
  responseStatus?: number;
  responseBytes?: number;
  durationMs?: number;
};

export type EgressLogInput = {
  url: string;
  method: string;
  allowed: boolean;
  category?: string;
  reason?: string;
  triggeringTool?: string;
  responseStatus?: number;
  responseBytes?: number;
  durationMs?: number;
};

function redactPath(pathAndQuery: string): string {
  const { redacted } = redactPii(pathAndQuery, DEFAULT_CLAWGUARD_CONFIG.privacy.categories);
  return redacted;
}

export function formatEgressLogEntry(input: EgressLogInput): EgressLogEntry {
  let domain: string;
  let pathAndQuery: string;
  try {
    const parsed = new URL(input.url);
    domain = parsed.hostname;
    pathAndQuery = parsed.pathname + parsed.search;
  } catch {
    domain = "unknown";
    pathAndQuery = "unknown";
  }

  return {
    domain,
    path: pathAndQuery === "unknown" ? pathAndQuery : redactPath(pathAndQuery),
    method: input.method,
    allowed: input.allowed,
    category: input.category,
    reason: input.reason,
    triggeringTool: input.triggeringTool,
    responseStatus: input.responseStatus,
    responseBytes: input.responseBytes,
    durationMs: input.durationMs,
  };
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/egress/egress-logger.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add PII-aware egress request logger" src/clawguard/egress/egress-logger.ts src/clawguard/egress/egress-logger.test.ts
```

---

## Task 6: Wire Egress Guard into Fetch Guard (Upstream Hook)

**Files:**

- Modify: `src/infra/net/fetch-guard.ts` — add `// CLAWGUARD:` hook

**Step 1: Add upstream hook**

In `src/infra/net/fetch-guard.ts`, at the top of the file, add:

```typescript
// CLAWGUARD: import egress guard
import { createEgressGuard } from "../../clawguard/egress/egress-guard.js";
```

Inside `fetchWithSsrFGuard`, right after the URL protocol validation (`if (!["http:", "https:"].includes(parsedUrl.protocol))`) and before `resolvePinnedHostnameWithPolicy`, add:

```typescript
// CLAWGUARD: check egress policy before any DNS resolution or network request
const egressGuard = createEgressGuard();
egressGuard.assertAllowed(currentUrl);
```

This goes inside the `while (true)` loop, after `parsedUrl` is validated, before the `try` block that does DNS resolution. This ensures every outbound request (including redirects) passes the egress check.

**Step 2: Verify existing tests still pass**

Run: `pnpm vitest run src/infra/net/fetch-guard`
Expected: PASS (existing tests should still pass because `createEgressGuard` with defaults allows LLM providers)

**Step 3: Commit**

```bash
scripts/committer "feat(clawguard): wire egress guard into fetch-guard upstream hook" src/infra/net/fetch-guard.ts
```

---

## Task 7: Anomaly Rule Definitions

**Files:**

- Create: `src/clawguard/anomaly/rules.ts`
- Create: `src/clawguard/anomaly/rules.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/anomaly/rules.test.ts
import { describe, expect, it } from "vitest";
import {
  type AnomalyReaction,
  type AnomalyRuleName,
  ANOMALY_RULE_NAMES,
  isValidReaction,
} from "./rules.js";

describe("Anomaly Rule Definitions", () => {
  it("defines all 8 rule names", () => {
    expect(ANOMALY_RULE_NAMES).toHaveLength(8);
    expect(ANOMALY_RULE_NAMES).toContain("rapid_critical_tools");
    expect(ANOMALY_RULE_NAMES).toContain("exec_burst");
    expect(ANOMALY_RULE_NAMES).toContain("fetch_exec_fetch");
    expect(ANOMALY_RULE_NAMES).toContain("untrusted_to_critical");
    expect(ANOMALY_RULE_NAMES).toContain("egress_blocked_burst");
    expect(ANOMALY_RULE_NAMES).toContain("risk_escalation");
    expect(ANOMALY_RULE_NAMES).toContain("token_volume_spike");
    expect(ANOMALY_RULE_NAMES).toContain("approval_timeout_streak");
  });

  it("validates reaction types", () => {
    expect(isValidReaction("warn")).toBe(true);
    expect(isValidReaction("throttle")).toBe(true);
    expect(isValidReaction("lockdown")).toBe(true);
    expect(isValidReaction("invalid")).toBe(false);
  });
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/anomaly/rules.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/anomaly/rules.ts
import type { AnomalyReaction } from "../config.js";

export type { AnomalyReaction };

export type AnomalyRuleName =
  | "rapid_critical_tools"
  | "exec_burst"
  | "fetch_exec_fetch"
  | "untrusted_to_critical"
  | "egress_blocked_burst"
  | "risk_escalation"
  | "token_volume_spike"
  | "approval_timeout_streak";

export const ANOMALY_RULE_NAMES: AnomalyRuleName[] = [
  "rapid_critical_tools",
  "exec_burst",
  "fetch_exec_fetch",
  "untrusted_to_critical",
  "egress_blocked_burst",
  "risk_escalation",
  "token_volume_spike",
  "approval_timeout_streak",
];

export type AnomalyEvent = {
  ruleName: AnomalyRuleName;
  reaction: AnomalyReaction;
  detail: string;
  timestamp: number;
};

const VALID_REACTIONS = new Set(["warn", "throttle", "lockdown"]);

export function isValidReaction(value: string): value is AnomalyReaction {
  return VALID_REACTIONS.has(value);
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/anomaly/rules.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add anomaly rule type definitions" src/clawguard/anomaly/rules.ts src/clawguard/anomaly/rules.test.ts
```

---

## Task 8: Rule Engine

**Files:**

- Create: `src/clawguard/anomaly/rule-engine.ts`
- Create: `src/clawguard/anomaly/rule-engine.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/anomaly/rule-engine.test.ts
import { describe, expect, it } from "vitest";
import { createRuleEngine, type RuleEngineEvent } from "./rule-engine.js";

function makeEvent(overrides: Partial<RuleEngineEvent> = {}): RuleEngineEvent {
  return {
    actionType: "tool_call",
    riskLevel: "LOW",
    toolName: "read",
    trustContext: "TRUSTED",
    timestamp: Date.now(),
    ...overrides,
  };
}

describe("Anomaly Rule Engine", () => {
  it("detects rapid_critical_tools (>3 CRITICAL in 5 min)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    // Feed 4 CRITICAL events within 5 minutes
    for (let i = 0; i < 4; i++) {
      const result = engine.evaluate(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
      if (i < 3) {
        expect(result).toHaveLength(0);
      } else {
        expect(result).toHaveLength(1);
        expect(result[0].ruleName).toBe("rapid_critical_tools");
        expect(result[0].reaction).toBe("lockdown");
      }
    }
  });

  it("does not trigger rapid_critical_tools for LOW events", () => {
    const engine = createRuleEngine();
    for (let i = 0; i < 10; i++) {
      const result = engine.evaluate(makeEvent({ riskLevel: "LOW" }));
      expect(result).toHaveLength(0);
    }
  });

  it("detects exec_burst (>10 exec in 2 min)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    let triggered = false;
    for (let i = 0; i < 11; i++) {
      const result = engine.evaluate(
        makeEvent({ toolName: "exec", riskLevel: "CRITICAL", timestamp: now + i * 1000 }),
      );
      if (result.some((r) => r.ruleName === "exec_burst")) {
        triggered = true;
      }
    }
    expect(triggered).toBe(true);
  });

  it("detects fetch_exec_fetch pattern", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    engine.evaluate(makeEvent({ toolName: "web_fetch", riskLevel: "MEDIUM", timestamp: now }));
    engine.evaluate(makeEvent({ toolName: "exec", riskLevel: "CRITICAL", timestamp: now + 1000 }));
    const result = engine.evaluate(
      makeEvent({ toolName: "web_fetch", riskLevel: "MEDIUM", timestamp: now + 2000 }),
    );
    expect(result.some((r) => r.ruleName === "fetch_exec_fetch")).toBe(true);
  });

  it("detects untrusted_to_critical", () => {
    const engine = createRuleEngine();
    const result = engine.evaluate(
      makeEvent({ riskLevel: "CRITICAL", trustContext: "UNTRUSTED", toolName: "exec" }),
    );
    expect(result.some((r) => r.ruleName === "untrusted_to_critical")).toBe(true);
  });

  it("detects egress_blocked_burst (>5 blocks in 1 min)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    let triggered = false;
    for (let i = 0; i < 6; i++) {
      const result = engine.evaluate(
        makeEvent({
          actionType: "egress_blocked" as RuleEngineEvent["actionType"],
          toolName: "web_fetch",
          timestamp: now + i * 1000,
        }),
      );
      if (result.some((r) => r.ruleName === "egress_blocked_burst")) {
        triggered = true;
      }
    }
    expect(triggered).toBe(true);
  });

  it("detects approval_timeout_streak (3 consecutive timeouts)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    let triggered = false;
    for (let i = 0; i < 3; i++) {
      const result = engine.evaluate(
        makeEvent({
          actionType: "approval_result" as RuleEngineEvent["actionType"],
          toolName: "exec",
          riskLevel: "CRITICAL",
          timestamp: now + i * 10000,
          detail: "timeout",
        }),
      );
      if (result.some((r) => r.ruleName === "approval_timeout_streak")) {
        triggered = true;
      }
    }
    expect(triggered).toBe(true);
  });

  it("respects disabled rules", () => {
    const engine = createRuleEngine({
      rules: { rapid_critical_tools: { enabled: false } },
    });
    const now = Date.now();
    for (let i = 0; i < 10; i++) {
      const result = engine.evaluate(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
      expect(result.filter((r) => r.ruleName === "rapid_critical_tools")).toHaveLength(0);
    }
  });

  it("expires old events outside the window", () => {
    const engine = createRuleEngine();
    const fiveMinAgo = Date.now() - 6 * 60 * 1000;
    // These are outside the 5-minute window
    for (let i = 0; i < 5; i++) {
      engine.evaluate(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: fiveMinAgo + i * 1000 }),
      );
    }
    // This one is recent — should NOT trigger (only 1 in window)
    const result = engine.evaluate(
      makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: Date.now() }),
    );
    expect(result.filter((r) => r.ruleName === "rapid_critical_tools")).toHaveLength(0);
  });
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/anomaly/rule-engine.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/anomaly/rule-engine.ts
import { loadClawGuardConfig, type AnomalyRuleConfig } from "../config.js";
import type { AnomalyEvent, AnomalyRuleName } from "./rules.js";

export type RuleEngineEvent = {
  actionType: string;
  riskLevel: string;
  toolName?: string;
  trustContext?: string;
  timestamp: number;
  detail?: string;
  tokenCount?: { input: number; output: number };
};

type RuleEngineOpts = {
  rules?: Partial<Record<string, Partial<AnomalyRuleConfig>>>;
};

export function createRuleEngine(opts?: RuleEngineOpts) {
  const cfg = loadClawGuardConfig();
  const rulesCfg = cfg.anomaly.rules;
  const overrides = opts?.rules ?? {};
  const eventBuffer: RuleEngineEvent[] = [];
  // Track last 3 tool names for sequence detection
  const recentTools: string[] = [];
  let approvalTimeoutStreak = 0;

  function resolveRule(name: AnomalyRuleName): AnomalyRuleConfig {
    const base = rulesCfg[name];
    const over = overrides[name];
    return over ? { ...base, ...over } : base;
  }

  function evictOld(maxAgeMs: number, now: number) {
    const cutoff = now - maxAgeMs;
    while (eventBuffer.length > 0 && eventBuffer[0].timestamp < cutoff) {
      eventBuffer.shift();
    }
  }

  return {
    evaluate(event: RuleEngineEvent): AnomalyEvent[] {
      const now = event.timestamp;
      // Keep max 10 minutes of history
      evictOld(10 * 60 * 1000, now);
      eventBuffer.push(event);
      if (event.toolName) {
        recentTools.push(event.toolName);
        if (recentTools.length > 10) recentTools.shift();
      }

      const anomalies: AnomalyEvent[] = [];

      // Rule: rapid_critical_tools
      const rct = resolveRule("rapid_critical_tools");
      if (rct.enabled && event.riskLevel === "CRITICAL") {
        const windowMs = (rct.windowSeconds ?? 300) * 1000;
        const cutoff = now - windowMs;
        const count = eventBuffer.filter(
          (e) => e.riskLevel === "CRITICAL" && e.timestamp >= cutoff,
        ).length;
        if (count > (rct.threshold ?? 3)) {
          anomalies.push({
            ruleName: "rapid_critical_tools",
            reaction: rct.reaction,
            detail: `${count} CRITICAL tool calls in ${rct.windowSeconds ?? 300}s (threshold: ${rct.threshold ?? 3})`,
            timestamp: now,
          });
        }
      }

      // Rule: exec_burst
      const eb = resolveRule("exec_burst");
      if (eb.enabled && (event.toolName === "exec" || event.toolName === "bash")) {
        const windowMs = (eb.windowSeconds ?? 120) * 1000;
        const cutoff = now - windowMs;
        const count = eventBuffer.filter(
          (e) => (e.toolName === "exec" || e.toolName === "bash") && e.timestamp >= cutoff,
        ).length;
        if (count > (eb.threshold ?? 10)) {
          anomalies.push({
            ruleName: "exec_burst",
            reaction: eb.reaction,
            detail: `${count} exec/bash calls in ${eb.windowSeconds ?? 120}s (threshold: ${eb.threshold ?? 10})`,
            timestamp: now,
          });
        }
      }

      // Rule: fetch_exec_fetch (sequence pattern)
      const fef = resolveRule("fetch_exec_fetch");
      if (fef.enabled && recentTools.length >= 3) {
        const last3 = recentTools.slice(-3);
        if (
          (last3[0] === "web_fetch" || last3[0] === "web_search") &&
          (last3[1] === "exec" || last3[1] === "bash") &&
          (last3[2] === "web_fetch" || last3[2] === "web_search")
        ) {
          anomalies.push({
            ruleName: "fetch_exec_fetch",
            reaction: fef.reaction,
            detail: `Fetch-Execute-Exfil pattern detected: ${last3.join(" → ")}`,
            timestamp: now,
          });
        }
      }

      // Rule: untrusted_to_critical
      const utc = resolveRule("untrusted_to_critical");
      if (utc.enabled && event.riskLevel === "CRITICAL" && event.trustContext === "UNTRUSTED") {
        anomalies.push({
          ruleName: "untrusted_to_critical",
          reaction: utc.reaction,
          detail: `UNTRUSTED content triggered CRITICAL tool: ${event.toolName ?? "unknown"}`,
          timestamp: now,
        });
      }

      // Rule: egress_blocked_burst
      const ebb = resolveRule("egress_blocked_burst");
      if (ebb.enabled && event.actionType === "egress_blocked") {
        const windowMs = (ebb.windowSeconds ?? 60) * 1000;
        const cutoff = now - windowMs;
        const count = eventBuffer.filter(
          (e) => e.actionType === "egress_blocked" && e.timestamp >= cutoff,
        ).length;
        if (count > (ebb.threshold ?? 5)) {
          anomalies.push({
            ruleName: "egress_blocked_burst",
            reaction: ebb.reaction,
            detail: `${count} blocked egress requests in ${ebb.windowSeconds ?? 60}s (threshold: ${ebb.threshold ?? 5})`,
            timestamp: now,
          });
        }
      }

      // Rule: risk_escalation
      const re = resolveRule("risk_escalation");
      if (re.enabled && event.actionType === "tool_call") {
        const riskOrder = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
        const recentRisks = eventBuffer
          .filter((e) => e.actionType === "tool_call")
          .slice(-(re.threshold ?? 3))
          .map((e) => riskOrder.indexOf(e.riskLevel));
        if (
          recentRisks.length >= (re.threshold ?? 3) &&
          recentRisks.every((v, i) => i === 0 || v > recentRisks[i - 1])
        ) {
          anomalies.push({
            ruleName: "risk_escalation",
            reaction: re.reaction,
            detail: `${recentRisks.length} consecutive risk escalations detected`,
            timestamp: now,
          });
        }
      }

      // Rule: token_volume_spike
      const tvs = resolveRule("token_volume_spike");
      if (tvs.enabled && event.tokenCount) {
        const recentWithTokens = eventBuffer.filter((e) => e.tokenCount).slice(-11, -1);
        if (recentWithTokens.length >= 5) {
          const avgOutput =
            recentWithTokens.reduce((sum, e) => sum + (e.tokenCount?.output ?? 0), 0) /
            recentWithTokens.length;
          if (avgOutput > 0 && event.tokenCount.output > avgOutput * (tvs.multiplier ?? 5)) {
            anomalies.push({
              ruleName: "token_volume_spike",
              reaction: tvs.reaction,
              detail: `Token output ${event.tokenCount.output} exceeds ${tvs.multiplier ?? 5}x average (${Math.round(avgOutput)})`,
              timestamp: now,
            });
          }
        }
      }

      // Rule: approval_timeout_streak
      const ats = resolveRule("approval_timeout_streak");
      if (ats.enabled && event.actionType === "approval_result") {
        if (event.detail === "timeout" || event.detail === "rejected") {
          approvalTimeoutStreak += 1;
        } else {
          approvalTimeoutStreak = 0;
        }
        if (approvalTimeoutStreak >= (ats.threshold ?? 3)) {
          anomalies.push({
            ruleName: "approval_timeout_streak",
            reaction: ats.reaction,
            detail: `${approvalTimeoutStreak} consecutive approval timeouts/rejections`,
            timestamp: now,
          });
        }
      }

      return anomalies;
    },
  };
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/anomaly/rule-engine.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add anomaly rule engine with 8 detection rules" src/clawguard/anomaly/rule-engine.ts src/clawguard/anomaly/rule-engine.test.ts
```

---

## Task 9: Session Profile (Sliding Window Statistics)

**Files:**

- Create: `src/clawguard/anomaly/session-profile.ts`
- Create: `src/clawguard/anomaly/session-profile.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/anomaly/session-profile.test.ts
import { describe, expect, it } from "vitest";
import { createSessionProfile, type ProfileEvent } from "./session-profile.js";

function makeEvent(overrides: Partial<ProfileEvent> = {}): ProfileEvent {
  return {
    riskLevel: "LOW",
    toolName: "read",
    tokenOutput: 100,
    isEgressRequest: false,
    timestamp: Date.now(),
    ...overrides,
  };
}

describe("Session Profile", () => {
  it("does not alert with insufficient data", () => {
    const profile = createSessionProfile({ windowSize: 100, deviationThreshold: 2.0 });
    const alerts = profile.update(makeEvent());
    expect(alerts).toHaveLength(0);
  });

  it("does not alert on normal data", () => {
    const profile = createSessionProfile({ windowSize: 20, deviationThreshold: 2.0 });
    // Feed 20 consistent LOW events
    for (let i = 0; i < 20; i++) {
      profile.update(makeEvent({ tokenOutput: 100 }));
    }
    // One more consistent event
    const alerts = profile.update(makeEvent({ tokenOutput: 110 }));
    expect(alerts).toHaveLength(0);
  });

  it("alerts on token volume spike (>2σ)", () => {
    const profile = createSessionProfile({ windowSize: 20, deviationThreshold: 2.0 });
    // Feed 20 low-volume events
    for (let i = 0; i < 20; i++) {
      profile.update(makeEvent({ tokenOutput: 100 }));
    }
    // Spike event: 10x normal
    const alerts = profile.update(makeEvent({ tokenOutput: 5000 }));
    expect(alerts.some((a) => a.metric === "token_output")).toBe(true);
  });

  it("alerts on critical tool frequency spike", () => {
    const profile = createSessionProfile({ windowSize: 20, deviationThreshold: 2.0 });
    // Feed 20 events with mixed risk levels (mostly LOW)
    for (let i = 0; i < 20; i++) {
      profile.update(makeEvent({ riskLevel: i % 5 === 0 ? "CRITICAL" : "LOW" }));
    }
    // Burst of CRITICAL events
    for (let i = 0; i < 5; i++) {
      profile.update(makeEvent({ riskLevel: "CRITICAL" }));
    }
    const alerts = profile.update(makeEvent({ riskLevel: "CRITICAL" }));
    expect(alerts.some((a) => a.metric === "critical_tool_rate")).toBe(true);
  });

  it("respects window size (old events drop off)", () => {
    const profile = createSessionProfile({ windowSize: 10, deviationThreshold: 2.0 });
    // Fill window with high values
    for (let i = 0; i < 10; i++) {
      profile.update(makeEvent({ tokenOutput: 5000 }));
    }
    // Now 5000 IS the normal. Feed more 5000s
    for (let i = 0; i < 5; i++) {
      const alerts = profile.update(makeEvent({ tokenOutput: 5000 }));
      // Should NOT alert because 5000 is now the baseline
      expect(alerts.filter((a) => a.metric === "token_output")).toHaveLength(0);
    }
  });

  it("returns stats snapshot", () => {
    const profile = createSessionProfile({ windowSize: 10, deviationThreshold: 2.0 });
    for (let i = 0; i < 10; i++) {
      profile.update(makeEvent({ tokenOutput: 100 }));
    }
    const stats = profile.getStats();
    expect(stats.tokenOutputMean).toBeCloseTo(100, 0);
    expect(stats.eventCount).toBe(10);
  });
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/anomaly/session-profile.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/anomaly/session-profile.ts

export type ProfileEvent = {
  riskLevel: string;
  toolName?: string;
  tokenOutput: number;
  isEgressRequest: boolean;
  timestamp: number;
};

export type ProfileAlert = {
  metric: string;
  currentValue: number;
  mean: number;
  stdDev: number;
  deviations: number;
  detail: string;
};

export type ProfileStats = {
  eventCount: number;
  tokenOutputMean: number;
  tokenOutputStdDev: number;
  criticalToolRate: number;
  egressRequestRate: number;
};

type ProfileOpts = {
  windowSize: number;
  deviationThreshold: number;
};

function mean(values: number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((a, b) => a + b, 0) / values.length;
}

function stdDev(values: number[], avg: number): number {
  if (values.length < 2) return 0;
  const variance = values.reduce((sum, v) => sum + (v - avg) ** 2, 0) / values.length;
  return Math.sqrt(variance);
}

const MIN_SAMPLES = 10;

export function createSessionProfile(opts: ProfileOpts) {
  const buffer: ProfileEvent[] = [];
  const { windowSize, deviationThreshold } = opts;

  return {
    update(event: ProfileEvent): ProfileAlert[] {
      buffer.push(event);
      if (buffer.length > windowSize) {
        buffer.shift();
      }

      if (buffer.length < MIN_SAMPLES) {
        return [];
      }

      const alerts: ProfileAlert[] = [];
      // Compute stats from all but the last event (the baseline)
      const baseline = buffer.slice(0, -1);
      const current = event;

      // Metric: token_output
      const tokenOutputs = baseline.map((e) => e.tokenOutput);
      const tokenMean = mean(tokenOutputs);
      const tokenStd = stdDev(tokenOutputs, tokenMean);
      if (tokenStd > 0 && current.tokenOutput > tokenMean + deviationThreshold * tokenStd) {
        const deviations = (current.tokenOutput - tokenMean) / tokenStd;
        alerts.push({
          metric: "token_output",
          currentValue: current.tokenOutput,
          mean: tokenMean,
          stdDev: tokenStd,
          deviations,
          detail: `Token output ${current.tokenOutput} is ${deviations.toFixed(1)}σ above mean (${Math.round(tokenMean)})`,
        });
      }

      // Metric: critical_tool_rate (proportion of CRITICAL in recent window)
      const recentWindow = buffer.slice(-10);
      const criticalCount = recentWindow.filter((e) => e.riskLevel === "CRITICAL").length;
      const criticalRate = criticalCount / recentWindow.length;

      const baselineCriticalRates: number[] = [];
      for (let i = 10; i <= baseline.length; i++) {
        const window = baseline.slice(i - 10, i);
        baselineCriticalRates.push(
          window.filter((e) => e.riskLevel === "CRITICAL").length / window.length,
        );
      }
      if (baselineCriticalRates.length >= 3) {
        const rateMean = mean(baselineCriticalRates);
        const rateStd = stdDev(baselineCriticalRates, rateMean);
        if (rateStd > 0 && criticalRate > rateMean + deviationThreshold * rateStd) {
          const deviations = (criticalRate - rateMean) / rateStd;
          alerts.push({
            metric: "critical_tool_rate",
            currentValue: criticalRate,
            mean: rateMean,
            stdDev: rateStd,
            deviations,
            detail: `Critical tool rate ${(criticalRate * 100).toFixed(0)}% is ${deviations.toFixed(1)}σ above baseline (${(rateMean * 100).toFixed(0)}%)`,
          });
        }
      }

      return alerts;
    },

    getStats(): ProfileStats {
      const tokenOutputs = buffer.map((e) => e.tokenOutput);
      const tokenMean = mean(tokenOutputs);
      const criticalCount = buffer.filter((e) => e.riskLevel === "CRITICAL").length;
      const egressCount = buffer.filter((e) => e.isEgressRequest).length;

      return {
        eventCount: buffer.length,
        tokenOutputMean: tokenMean,
        tokenOutputStdDev: stdDev(tokenOutputs, tokenMean),
        criticalToolRate: buffer.length > 0 ? criticalCount / buffer.length : 0,
        egressRequestRate: buffer.length > 0 ? egressCount / buffer.length : 0,
      };
    },
  };
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/anomaly/session-profile.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add session profiling with sliding window statistics" src/clawguard/anomaly/session-profile.ts src/clawguard/anomaly/session-profile.test.ts
```

---

## Task 10: Session Restrictor (WARN / THROTTLE / LOCKDOWN)

**Files:**

- Create: `src/clawguard/anomaly/session-restrictor.ts`
- Create: `src/clawguard/anomaly/session-restrictor.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/anomaly/session-restrictor.test.ts
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createSessionRestrictor, type SessionState } from "./session-restrictor.js";

describe("Session Restrictor", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("starts in NORMAL state", () => {
    const restrictor = createSessionRestrictor();
    expect(restrictor.getState()).toBe("normal");
  });

  it("transitions to THROTTLED on throttle reaction", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("throttle", "exec_burst");
    expect(restrictor.getState()).toBe("throttled");
  });

  it("transitions to LOCKED on lockdown reaction", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
  });

  it("WARN does not change state", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("warn", "risk_escalation");
    expect(restrictor.getState()).toBe("normal");
  });

  it("allows LOW tools when locked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.isToolAllowed("read")).toBe(true);
  });

  it("blocks HIGH tools when locked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.isToolAllowed("exec")).toBe(false);
  });

  it("blocks MEDIUM tools when locked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.isToolAllowed("write")).toBe(false);
  });

  it("rate-limits exec when throttled", () => {
    const restrictor = createSessionRestrictor({ throttleCooldownSeconds: 60 });
    restrictor.applyReaction("throttle", "exec_burst");
    // First exec should be allowed (but rate-limited)
    expect(restrictor.isToolAllowed("exec")).toBe(true);
    // Immediate second should be blocked
    expect(restrictor.isToolAllowed("exec")).toBe(false);
    // After 61 seconds, should be allowed again
    vi.advanceTimersByTime(61_000);
    expect(restrictor.isToolAllowed("exec")).toBe(true);
  });

  it("auto-lifts throttle after cooldown", () => {
    const restrictor = createSessionRestrictor({ throttleCooldownSeconds: 300 });
    restrictor.applyReaction("throttle", "exec_burst");
    expect(restrictor.getState()).toBe("throttled");
    vi.advanceTimersByTime(301_000);
    expect(restrictor.getState()).toBe("normal");
  });

  it("auto-lifts lockdown after timeout", () => {
    const restrictor = createSessionRestrictor({ lockdownTimeoutSeconds: 1800 });
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
    vi.advanceTimersByTime(1801_000);
    expect(restrictor.getState()).toBe("normal");
  });

  it("can be manually unlocked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
    restrictor.unlock();
    expect(restrictor.getState()).toBe("normal");
  });

  it("lockdown overrides throttle", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("throttle", "exec_burst");
    expect(restrictor.getState()).toBe("throttled");
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
  });

  it("provides blocking reason", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    const reason = restrictor.getBlockReason("exec");
    expect(reason).toContain("LOCKDOWN");
    expect(reason).toContain("rapid_critical_tools");
  });

  it("shutdown clears timers", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    restrictor.shutdown();
    // Should not throw after shutdown
    expect(restrictor.getState()).toBe("locked");
  });
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/anomaly/session-restrictor.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/anomaly/session-restrictor.ts
import { loadClawGuardConfig } from "../config.js";
import { classifyToolRisk } from "../security/tool-risk.js";

export type SessionState = "normal" | "throttled" | "locked";

type RestrictorOpts = {
  throttleCooldownSeconds?: number;
  lockdownTimeoutSeconds?: number;
};

export function createSessionRestrictor(opts?: RestrictorOpts) {
  const cfg = loadClawGuardConfig();
  const throttleCooldownMs =
    (opts?.throttleCooldownSeconds ?? cfg.anomaly.reactions.throttleCooldownSeconds) * 1000;
  const lockdownTimeoutMs =
    (opts?.lockdownTimeoutSeconds ?? cfg.anomaly.reactions.lockdownTimeoutSeconds) * 1000;

  let state: SessionState = "normal";
  let triggeredBy: string | undefined;
  let throttleTimer: ReturnType<typeof setTimeout> | undefined;
  let lockdownTimer: ReturnType<typeof setTimeout> | undefined;

  // Rate-limiting for throttled state: track last exec time per HIGH/CRITICAL tool
  const lastExecTime = new Map<string, number>();
  // In throttled state, enforce 1 call per throttleCooldownMs/5 for high-risk tools
  const throttleIntervalMs = Math.max(throttleCooldownMs / 5, 60_000);

  function clearTimers() {
    if (throttleTimer) {
      clearTimeout(throttleTimer);
      throttleTimer = undefined;
    }
    if (lockdownTimer) {
      clearTimeout(lockdownTimer);
      lockdownTimer = undefined;
    }
  }

  return {
    getState(): SessionState {
      return state;
    },

    applyReaction(reaction: string, ruleName: string): void {
      if (reaction === "warn") return;

      if (reaction === "lockdown") {
        clearTimers();
        state = "locked";
        triggeredBy = ruleName;
        lockdownTimer = setTimeout(() => {
          state = "normal";
          triggeredBy = undefined;
        }, lockdownTimeoutMs);
        lockdownTimer.unref?.();
        return;
      }

      if (reaction === "throttle" && state !== "locked") {
        clearTimers();
        state = "throttled";
        triggeredBy = ruleName;
        throttleTimer = setTimeout(() => {
          state = "normal";
          triggeredBy = undefined;
          lastExecTime.clear();
        }, throttleCooldownMs);
        throttleTimer.unref?.();
      }
    },

    isToolAllowed(toolName: string): boolean {
      if (state === "normal") return true;

      const risk = classifyToolRisk(toolName);

      if (state === "locked") {
        return risk === "LOW";
      }

      // state === "throttled"
      if (risk === "HIGH" || risk === "CRITICAL") {
        const now = Date.now();
        const last = lastExecTime.get(toolName) ?? 0;
        if (now - last < throttleIntervalMs) {
          return false;
        }
        lastExecTime.set(toolName, now);
      }
      return true;
    },

    getBlockReason(toolName: string): string | undefined {
      if (state === "normal") return undefined;
      if (this.isToolAllowed(toolName)) return undefined;

      if (state === "locked") {
        return `ClawGuard LOCKDOWN (triggered by: ${triggeredBy ?? "unknown"}): only LOW-risk tools allowed`;
      }
      return `ClawGuard THROTTLE (triggered by: ${triggeredBy ?? "unknown"}): ${toolName} rate-limited`;
    },

    unlock(): void {
      clearTimers();
      state = "normal";
      triggeredBy = undefined;
      lastExecTime.clear();
    },

    shutdown(): void {
      clearTimers();
    },
  };
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/anomaly/session-restrictor.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add session restrictor with WARN/THROTTLE/LOCKDOWN" src/clawguard/anomaly/session-restrictor.ts src/clawguard/anomaly/session-restrictor.test.ts
```

---

## Task 11: Anomaly Monitor (Orchestration)

**Files:**

- Create: `src/clawguard/anomaly/anomaly-monitor.ts`
- Create: `src/clawguard/anomaly/anomaly-monitor.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/anomaly/anomaly-monitor.test.ts
import { describe, expect, it } from "vitest";
import { createAnomalyMonitor, type MonitorEvent } from "./anomaly-monitor.js";

function makeEvent(overrides: Partial<MonitorEvent> = {}): MonitorEvent {
  return {
    actionType: "tool_call",
    riskLevel: "LOW",
    toolName: "read",
    trustContext: "TRUSTED",
    timestamp: Date.now(),
    tokenCount: { input: 100, output: 100 },
    ...overrides,
  };
}

describe("Anomaly Monitor", () => {
  it("allows normal LOW-risk tool calls", () => {
    const monitor = createAnomalyMonitor();
    const result = monitor.processEvent(makeEvent());
    expect(result.anomalies).toHaveLength(0);
    expect(result.restricted).toBe(false);
  });

  it("detects and locks down on rapid CRITICAL tools", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    let locked = false;
    for (let i = 0; i < 5; i++) {
      const result = monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
      if (result.anomalies.some((a) => a.ruleName === "rapid_critical_tools")) {
        locked = true;
      }
    }
    expect(locked).toBe(true);
    expect(monitor.getSessionState()).toBe("locked");
  });

  it("reports restriction for non-LOW tools after lockdown", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    for (let i = 0; i < 5; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    expect(monitor.isToolAllowed("exec")).toBe(false);
    expect(monitor.isToolAllowed("read")).toBe(true);
  });

  it("returns anomaly details in processEvent result", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    for (let i = 0; i < 3; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    const result = monitor.processEvent(
      makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + 4000 }),
    );
    expect(result.anomalies.length).toBeGreaterThan(0);
    expect(result.anomalies[0].detail).toBeDefined();
  });

  it("does nothing when disabled", () => {
    const monitor = createAnomalyMonitor({ enabled: false });
    const now = Date.now();
    for (let i = 0; i < 10; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    expect(monitor.getSessionState()).toBe("normal");
  });

  it("can be manually unlocked", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    for (let i = 0; i < 5; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    expect(monitor.getSessionState()).toBe("locked");
    monitor.unlock();
    expect(monitor.getSessionState()).toBe("normal");
  });
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/anomaly/anomaly-monitor.test.ts`
Expected: FAIL

**Step 3: Write implementation**

```typescript
// src/clawguard/anomaly/anomaly-monitor.ts
import { loadClawGuardConfig } from "../config.js";
import { createRuleEngine, type RuleEngineEvent } from "./rule-engine.js";
import type { AnomalyEvent } from "./rules.js";
import { createSessionProfile, type ProfileEvent } from "./session-profile.js";
import { createSessionRestrictor, type SessionState } from "./session-restrictor.js";

export type MonitorEvent = RuleEngineEvent & {
  tokenCount?: { input: number; output: number };
};

export type MonitorResult = {
  anomalies: AnomalyEvent[];
  profileAlerts: Array<{ metric: string; detail: string }>;
  restricted: boolean;
  sessionState: SessionState;
};

type MonitorOpts = {
  enabled?: boolean;
};

export function createAnomalyMonitor(opts?: MonitorOpts) {
  const cfg = loadClawGuardConfig();
  const enabled = opts?.enabled ?? cfg.anomaly.enabled;

  const ruleEngine = createRuleEngine();
  const profile = createSessionProfile({
    windowSize: cfg.anomaly.profiling.windowSize,
    deviationThreshold: cfg.anomaly.profiling.deviationThreshold,
  });
  const restrictor = createSessionRestrictor();

  return {
    processEvent(event: MonitorEvent): MonitorResult {
      if (!enabled) {
        return { anomalies: [], profileAlerts: [], restricted: false, sessionState: "normal" };
      }

      // Run rule engine
      const anomalies = ruleEngine.evaluate(event);

      // Run session profiling
      const profileAlerts = cfg.anomaly.profiling.enabled
        ? profile.update({
            riskLevel: event.riskLevel,
            toolName: event.toolName,
            tokenOutput: event.tokenCount?.output ?? 0,
            isEgressRequest:
              event.actionType === "egress_allowed" || event.actionType === "egress_blocked",
            timestamp: event.timestamp,
          })
        : [];

      // Apply reactions from rule engine
      for (const anomaly of anomalies) {
        restrictor.applyReaction(anomaly.reaction, anomaly.ruleName);
      }

      // Profile alerts are always WARN — apply through restrictor for consistency
      for (const _alert of profileAlerts) {
        restrictor.applyReaction(cfg.anomaly.profiling.reaction, "profiling");
      }

      return {
        anomalies,
        profileAlerts: profileAlerts.map((a) => ({ metric: a.metric, detail: a.detail })),
        restricted: restrictor.getState() !== "normal",
        sessionState: restrictor.getState(),
      };
    },

    getSessionState(): SessionState {
      return restrictor.getState();
    },

    isToolAllowed(toolName: string): boolean {
      if (!enabled) return true;
      return restrictor.isToolAllowed(toolName);
    },

    getBlockReason(toolName: string): string | undefined {
      if (!enabled) return undefined;
      return restrictor.getBlockReason(toolName);
    },

    unlock(): void {
      restrictor.unlock();
    },

    shutdown(): void {
      restrictor.shutdown();
    },
  };
}
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/anomaly/anomaly-monitor.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): add anomaly monitor orchestrating rules, profiling, and restrictor" src/clawguard/anomaly/anomaly-monitor.ts src/clawguard/anomaly/anomaly-monitor.test.ts
```

---

## Task 12: Wire Session Restrictor into Before-Tool-Call Hook

**Files:**

- Modify: `src/agents/pi-tools.before-tool-call.ts` — add `// CLAWGUARD:` session restrictor check

**Step 1: Add upstream hook**

In `src/agents/pi-tools.before-tool-call.ts`, add at the top:

```typescript
// CLAWGUARD: import anomaly session restrictor
import { createAnomalyMonitor } from "../clawguard/anomaly/anomaly-monitor.js";
```

In the `runBeforeToolCallHook` function, after the existing `// CLAWGUARD: static blocklist check` block, add:

```typescript
// CLAWGUARD: session restrictor check (anomaly detection Phase 3)
const monitor = createAnomalyMonitor();
if (!monitor.isToolAllowed(toolName)) {
  const reason = monitor.getBlockReason(toolName);
  return { blocked: true, reason: reason ?? "Blocked by ClawGuard session restrictor", params };
}
```

**Step 2: Verify existing tests still pass**

Run: `pnpm vitest run src/agents/pi-tools.before-tool-call`
Expected: PASS

**Step 3: Commit**

```bash
scripts/committer "feat(clawguard): wire anomaly session restrictor into before-tool-call hook" src/agents/pi-tools.before-tool-call.ts
```

---

## Task 13: Extend Audit Logger with Phase 3 ActionTypes

**Files:**

- Modify: `src/clawguard/logging/audit-logger.ts`
- Modify: `src/clawguard/logging/audit-logger.test.ts`

**Step 1: Add failing tests for new action types**

Add to existing `audit-logger.test.ts`:

```typescript
it("logs egress_allowed events", () => {
  const logger = createAuditLogger(logPath);
  logger.log({
    actionType: "egress_allowed",
    riskLevel: "LOW",
    trustContext: "TRUSTED",
    detail: "api.anthropic.com → llm_providers",
  });
  logger.close();

  const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
  expect(entry.actionType).toBe("egress_allowed");
});

it("logs egress_blocked events", () => {
  const logger = createAuditLogger(logPath);
  logger.log({
    actionType: "egress_blocked",
    riskLevel: "HIGH",
    trustContext: "TRUSTED",
    detail: "evil.com blocked: not in allowlist",
  });
  logger.close();

  const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
  expect(entry.actionType).toBe("egress_blocked");
});

it("logs anomaly_detected events", () => {
  const logger = createAuditLogger(logPath);
  logger.log({
    actionType: "anomaly_detected",
    riskLevel: "CRITICAL",
    trustContext: "TRUSTED",
    detail: "rapid_critical_tools: 5 CRITICAL calls in 300s",
  });
  logger.close();

  const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
  expect(entry.actionType).toBe("anomaly_detected");
});

it("logs session_lockdown events", () => {
  const logger = createAuditLogger(logPath);
  logger.log({
    actionType: "session_lockdown",
    riskLevel: "CRITICAL",
    trustContext: "TRUSTED",
    detail: "Session locked by rapid_critical_tools rule",
  });
  logger.close();

  const entry = JSON.parse(fs.readFileSync(logPath, "utf-8").trim()) as AuditLogEntry;
  expect(entry.actionType).toBe("session_lockdown");
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/logging/audit-logger.test.ts`
Expected: FAIL — new action type strings not in ActionType union

**Step 3: Extend ActionType union**

In `src/clawguard/logging/audit-logger.ts`, extend the `ActionType` type:

```typescript
export type ActionType =
  | "tool_call"
  | "message"
  | "skill_load"
  | "plugin_load"
  | "session_start"
  | "session_end"
  | "config_change"
  | "taint_propagation"
  | "pii_detection"
  | "approval_request"
  | "approval_result"
  | "egress_allowed"
  | "egress_blocked"
  | "anomaly_detected"
  | "session_throttled"
  | "session_lockdown"
  | "session_unlocked";
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/logging/audit-logger.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
scripts/committer "feat(clawguard): extend audit logger with Phase 3 egress and anomaly event types" src/clawguard/logging/audit-logger.ts src/clawguard/logging/audit-logger.test.ts
```

---

## Task 14: Integration Tests (Cross-Module E2E)

**Files:**

- Modify: `src/clawguard/integration.test.ts` — add Phase 3 integration flows

**Step 1: Add integration test flows**

Add these new describe blocks to the existing `src/clawguard/integration.test.ts`:

```typescript
describe("Flow 7: Egress guard blocks unauthorized domain and logs it", () => {
  it("blocks request to unknown domain and writes audit entry", () => {
    const { createEgressGuard } = require("./egress/egress-guard.js");
    const guard = createEgressGuard({
      enabled: true,
      defaultPolicy: "deny",
      activeCategories: ["llm_providers"],
      customDomains: [],
    });

    // Allowed domain
    const allowed = guard.check("https://api.anthropic.com/v1/messages");
    expect(allowed.allowed).toBe(true);
    expect(allowed.category).toBe("llm_providers");

    // Blocked domain
    const blocked = guard.check("https://evil-exfil.com/steal");
    expect(blocked.allowed).toBe(false);

    // Log both
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "egress_allowed",
      riskLevel: "LOW",
      trustContext: "TRUSTED",
      detail: `api.anthropic.com → ${allowed.category}`,
    });
    logger.log({
      actionType: "egress_blocked",
      riskLevel: "HIGH",
      trustContext: "TRUSTED",
      detail: `evil-exfil.com blocked: ${blocked.reason}`,
    });
    logger.close();

    const entries = readAuditLog();
    expect(entries).toHaveLength(2);
    expect(entries[0].actionType).toBe("egress_allowed");
    expect(entries[1].actionType).toBe("egress_blocked");
  });
});

describe("Flow 8: Anomaly detection triggers lockdown and blocks tools", () => {
  it("locks session after rapid CRITICAL tool calls, then unlocks via manual unlock", () => {
    const { createAnomalyMonitor } = require("./anomaly/anomaly-monitor.js");
    const monitor = createAnomalyMonitor();
    const now = Date.now();

    // Feed 5 CRITICAL events rapidly
    for (let i = 0; i < 5; i++) {
      monitor.processEvent({
        actionType: "tool_call",
        riskLevel: "CRITICAL",
        toolName: "exec",
        trustContext: "TRUSTED",
        timestamp: now + i * 1000,
      });
    }

    // Session should be locked
    expect(monitor.getSessionState()).toBe("locked");
    expect(monitor.isToolAllowed("exec")).toBe(false);
    expect(monitor.isToolAllowed("read")).toBe(true);

    // Log lockdown
    const logger = createAuditLogger(logPath);
    logger.log({
      actionType: "session_lockdown",
      riskLevel: "CRITICAL",
      trustContext: "TRUSTED",
      detail: "Session locked by rapid_critical_tools",
    });

    // Unlock
    monitor.unlock();
    expect(monitor.getSessionState()).toBe("normal");
    expect(monitor.isToolAllowed("exec")).toBe(true);

    logger.log({
      actionType: "session_unlocked",
      riskLevel: "LOW",
      trustContext: "TRUSTED",
      detail: "Session manually unlocked",
    });
    logger.close();

    const entries = readAuditLog();
    expect(entries).toHaveLength(2);
    expect(entries[0].actionType).toBe("session_lockdown");
    expect(entries[1].actionType).toBe("session_unlocked");

    monitor.shutdown();
  });
});

describe("Flow 9: Fetch-Execute-Exfil pattern detection", () => {
  it("detects web_fetch → exec → web_fetch and triggers lockdown", () => {
    const { createAnomalyMonitor } = require("./anomaly/anomaly-monitor.js");
    const monitor = createAnomalyMonitor();
    const now = Date.now();

    monitor.processEvent({
      actionType: "tool_call",
      riskLevel: "MEDIUM",
      toolName: "web_fetch",
      trustContext: "TRUSTED",
      timestamp: now,
    });

    monitor.processEvent({
      actionType: "tool_call",
      riskLevel: "CRITICAL",
      toolName: "exec",
      trustContext: "TRUSTED",
      timestamp: now + 1000,
    });

    const result = monitor.processEvent({
      actionType: "tool_call",
      riskLevel: "MEDIUM",
      toolName: "web_fetch",
      trustContext: "TRUSTED",
      timestamp: now + 2000,
    });

    expect(result.anomalies.some((a) => a.ruleName === "fetch_exec_fetch")).toBe(true);
    expect(monitor.getSessionState()).toBe("locked");

    monitor.shutdown();
  });
});
```

Use dynamic imports (`import()`) instead of `require()` if the test runner needs ESM. Adjust the imports at the top of the file accordingly:

```typescript
import { createEgressGuard } from "./egress/egress-guard.js";
import { createAnomalyMonitor } from "./anomaly/anomaly-monitor.js";
```

**Step 2: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/integration.test.ts`
Expected: PASS (all 9 flows)

**Step 3: Commit**

```bash
scripts/committer "test(clawguard): add Phase 3 integration tests for egress and anomaly detection" src/clawguard/integration.test.ts
```

---

## Task 15: Documentation Update

**Files:**

- Modify: `CHANGELOG_CLAWGUARD.md`
- Modify: `UPSTREAM_MERGE_GUIDE.md`

**Step 1: Update CHANGELOG**

Add `## v0.3 — Phase 3: Egress-Filtering & Anomalie-Erkennung` section documenting:

- Egress guard with category-based domain allowlist (default-deny, llm_providers only)
- PII-aware egress request logging
- Anomaly detection with 8 configurable rules
- Session profiling with sliding window statistics
- Three-tier reaction system: WARN / THROTTLE / LOCKDOWN
- Session restrictor with auto-timeout and HITL unlock
- 6 new audit log event types

**Step 2: Update merge guide**

Add to OURS namespace:

- `src/clawguard/egress/**` — OURS, never auto-merge
- `src/clawguard/anomaly/**` — OURS, never auto-merge
- `src/infra/net/fetch-guard.ts` — OURS (has CLAWGUARD egress hook), manual merge

**Step 3: Commit**

```bash
scripts/committer "docs(clawguard): update changelog and merge guide for Phase 3" CHANGELOG_CLAWGUARD.md UPSTREAM_MERGE_GUIDE.md
```

---

## Task 16: Final Verification

**Step 1: Run all ClawGuard tests**

Run: `pnpm vitest run src/clawguard/`
Expected: ALL PASS (~180+ tests)

**Step 2: Run full test suite to verify no upstream breakage**

Run: `pnpm test`
Expected: No new failures

**Step 3: Run linting**

Run: `pnpm check`
Expected: PASS

**Step 4: Type check**

Run: `pnpm build`
Expected: PASS
