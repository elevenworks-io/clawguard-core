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

/**
 * Resolve which named category a hostname belongs to by iterating
 * active categories and checking their domain patterns.
 */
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
