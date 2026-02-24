import { computeOutputTrust } from "./propagation.js";
import type { TaintSource, TrustLevel } from "./taint-registry.js";
import { createTaintRegistry } from "./taint-registry.js";

const SOURCE_TRUST_MAP: Record<TaintSource, TrustLevel> = {
  user_chat: "TRUSTED",
  email: "UNTRUSTED",
  webhook: "UNTRUSTED",
  api: "SEMI_TRUSTED",
  browser: "SEMI_TRUSTED",
  web_search: "SEMI_TRUSTED",
  web_fetch: "SEMI_TRUSTED",
  tool_output: "SEMI_TRUSTED",
  unknown: "UNTRUSTED",
};

export function createTaintMiddleware(opts?: { maxEntries?: number }) {
  const registry = createTaintRegistry(opts);

  return {
    tagInput(contentId: string, source: TaintSource): void {
      const trustLevel = SOURCE_TRUST_MAP[source];
      registry.register(contentId, { trustLevel, source });
    },

    getInputTrust(contentId: string): TrustLevel {
      return registry.getTrust(contentId);
    },

    computeToolOutputTrust(inputIds: string[]): TrustLevel {
      const levels = inputIds.map((id) => registry.getTrust(id));
      return computeOutputTrust(levels);
    },

    registerToolOutput(outputId: string, inputIds: string[]): void {
      const trust = this.computeToolOutputTrust(inputIds);
      registry.register(outputId, { trustLevel: trust, source: "tool_output" });
    },

    entries() {
      return registry.entries();
    },
  };
}
