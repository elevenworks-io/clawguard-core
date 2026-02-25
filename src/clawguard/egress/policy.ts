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
  if (!h || !p) {
    return false;
  }

  if (p.startsWith("*.")) {
    const suffix = p.slice(2);
    // Wildcard matches any subdomain but not the base domain itself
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
