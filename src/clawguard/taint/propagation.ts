import type { TrustLevel } from "./taint-registry.js";

const TRUST_RANK: Record<TrustLevel, number> = {
  TRUSTED: 2,
  SEMI_TRUSTED: 1,
  UNTRUSTED: 0,
};

const RANK_TO_LEVEL: TrustLevel[] = ["UNTRUSTED", "SEMI_TRUSTED", "TRUSTED"];

export function computeOutputTrust(inputLevels: TrustLevel[]): TrustLevel {
  if (inputLevels.length === 0) {
    return "UNTRUSTED";
  }
  const minRank = Math.min(...inputLevels.map((l) => TRUST_RANK[l]));
  return RANK_TO_LEVEL[minRank] ?? "UNTRUSTED";
}
