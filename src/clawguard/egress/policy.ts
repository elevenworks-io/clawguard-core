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

  // Split into exact domains (O(1) lookup) and wildcard suffixes (linear scan)
  const exactDomains = new Set<string>();
  const wildcardSuffixes: string[] = [];
  for (const pattern of policy.allowedDomains) {
    const p = normalizeDomain(pattern);
    if (p.startsWith("*.")) {
      wildcardSuffixes.push(p);
    } else {
      exactDomains.add(p);
    }
  }

  // O(1) exact match
  if (exactDomains.has(normalized)) {
    return { allowed: true, matchedDomain: normalized };
  }

  // Linear scan only for wildcard patterns (typically few)
  for (const wc of wildcardSuffixes) {
    const suffix = wc.slice(2);
    if (normalized !== suffix && normalized.endsWith(`.${suffix}`)) {
      return { allowed: true, matchedDomain: wc };
    }
  }

  return {
    allowed: false,
    reason: `Egress blocked: ${normalized} is not in any active egress category`,
  };
}
