import { createEgressGuard } from "./egress-guard.js";

let globalEgressGuard: ReturnType<typeof createEgressGuard> | null = null;

export function getGlobalEgressGuard() {
  if (!globalEgressGuard) {
    globalEgressGuard = createEgressGuard();
  }
  return globalEgressGuard;
}

export function resetGlobalEgressGuard() {
  globalEgressGuard = null;
}
