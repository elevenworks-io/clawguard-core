export type TrustLevel = "TRUSTED" | "SEMI_TRUSTED" | "UNTRUSTED";
export type TaintSource =
  | "user_chat"
  | "email"
  | "webhook"
  | "api"
  | "browser"
  | "web_search"
  | "web_fetch"
  | "tool_output"
  | "unknown";

export type TaintEntry = {
  contentId: string;
  trustLevel: TrustLevel;
  source: TaintSource;
  registeredAt: number;
};

export type TaintRegistryOpts = {
  maxEntries?: number;
};

const DEFAULT_MAX_ENTRIES = 10_000;

export function createTaintRegistry(opts?: TaintRegistryOpts) {
  const maxEntries = opts?.maxEntries ?? DEFAULT_MAX_ENTRIES;
  const store = new Map<string, TaintEntry>();

  return {
    register(contentId: string, meta: { trustLevel: TrustLevel; source: TaintSource }): void {
      // Evict oldest if at capacity (LRU-style: delete oldest insertion)
      if (store.size >= maxEntries && !store.has(contentId)) {
        const oldest = store.keys().next().value;
        if (oldest !== undefined) {
          store.delete(oldest);
        }
      }
      // Delete and re-insert to maintain insertion order for LRU
      store.delete(contentId);
      store.set(contentId, {
        contentId,
        trustLevel: meta.trustLevel,
        source: meta.source,
        registeredAt: Date.now(),
      });
    },

    getTrust(contentId: string): TrustLevel {
      return store.get(contentId)?.trustLevel ?? "UNTRUSTED";
    },

    entries(): TaintEntry[] {
      return Array.from(store.values());
    },
  };
}
