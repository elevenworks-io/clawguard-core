import { loadClawGuardConfig } from "../config.js";
import { getBlockReason } from "./blocklist.js";

export type ExecCheckResult = {
  blocked: boolean;
  reason?: string;
  category?: string;
};

export function checkExecCommand(
  command: string,
  overrides?: { blocklistEnabled?: boolean },
): ExecCheckResult {
  const enabled = overrides?.blocklistEnabled ?? loadClawGuardConfig().security.blocklistEnabled;
  if (!enabled) {
    return { blocked: false };
  }

  const blocked = getBlockReason(command);
  if (blocked) {
    return {
      blocked: true,
      reason: `ClawGuard blocked: ${blocked.reason}`,
      category: blocked.category,
    };
  }

  return { blocked: false };
}
