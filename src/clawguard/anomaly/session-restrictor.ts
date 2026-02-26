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

  const lastExecTime = new Map<string, number>();
  // Rate-limit interval for HIGH/CRITICAL tools in throttled state:
  // 1/5 of the total cooldown, but at least 60s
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
      if (reaction === "warn") {
        return;
      }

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
      if (state === "normal") {
        return true;
      }

      const risk = classifyToolRisk(toolName);

      if (state === "locked") {
        return risk === "LOW";
      }

      // state === "throttled": rate-limit HIGH and CRITICAL tools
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

    /**
     * Returns a human-readable reason if the tool is blocked, or undefined
     * if the tool is allowed. Does NOT have side effects (does not update
     * lastExecTime) -- checks risk level directly instead of calling isToolAllowed.
     */
    getBlockReason(toolName: string): string | undefined {
      if (state === "normal") {
        return undefined;
      }
      if (state === "locked") {
        const risk = classifyToolRisk(toolName);
        if (risk === "LOW") {
          return undefined;
        }
        return `ClawGuard LOCKDOWN (triggered by: ${triggeredBy ?? "unknown"}): only LOW-risk tools allowed`;
      }
      // throttled
      const risk = classifyToolRisk(toolName);
      if (risk !== "HIGH" && risk !== "CRITICAL") {
        return undefined;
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
