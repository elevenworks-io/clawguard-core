import { generateApprovalToken, validateApprovalToken } from "./token-generator.js";

export type PendingApproval = {
  id: string;
  toolCallId: string;
  toolName: string;
  toolParams: unknown;
  displayToken: string;
  hmac: string;
  createdAt: number;
  resolve?: (result: ApprovalResult) => void;
};

export type ApprovalResult = {
  approved: boolean;
  toolCallId?: string;
  reason?: string;
};

export type ApprovalGateOpts = {
  secret: string;
  ttlSeconds: number;
  maxPending: number;
  tokenLength?: number;
};

let idCounter = 0;

export function createApprovalGate(opts: ApprovalGateOpts) {
  const pending = new Map<string, PendingApproval>();
  const tokenIndex = new Map<string, string>(); // displayToken -> id

  // Cleanup interval for expired entries
  const cleanupInterval = setInterval(() => {
    const now = Date.now();
    for (const [id, entry] of pending) {
      if (now - entry.createdAt > opts.ttlSeconds * 1000) {
        entry.resolve?.({ approved: false, reason: "expired" });
        tokenIndex.delete(entry.displayToken);
        pending.delete(id);
      }
    }
  }, 1000);
  cleanupInterval.unref();

  return {
    requestApproval(args: {
      toolCallId: string;
      toolName: string;
      toolParams: unknown;
    }):
      | { id: string; displayToken: string; toolName: string; toolCallId: string }
      | { error: string } {
      if (pending.size >= opts.maxPending) {
        return { error: "Max pending approvals reached" };
      }

      const { displayToken, hmac } = generateApprovalToken({
        secret: opts.secret,
        toolCallId: args.toolCallId,
        toolName: args.toolName,
        tokenLength: opts.tokenLength,
      });

      const id = `approval-${++idCounter}`;
      const entry: PendingApproval = {
        id,
        toolCallId: args.toolCallId,
        toolName: args.toolName,
        toolParams: args.toolParams,
        displayToken,
        hmac,
        createdAt: Date.now(),
      };

      pending.set(id, entry);
      tokenIndex.set(displayToken, id);

      return { id, displayToken, toolName: args.toolName, toolCallId: args.toolCallId };
    },

    submitToken(displayToken: string): ApprovalResult {
      const id = tokenIndex.get(displayToken);
      if (!id) {
        return { approved: false, reason: "Unknown or expired token" };
      }

      const entry = pending.get(id);
      if (!entry) {
        return { approved: false, reason: "Unknown or expired token" };
      }

      const valid = validateApprovalToken({
        displayToken,
        hmac: entry.hmac,
      });

      // Always remove (single-use)
      tokenIndex.delete(displayToken);
      pending.delete(id);

      if (!valid) {
        entry.resolve?.({ approved: false, reason: "Invalid token" });
        return { approved: false, reason: "Invalid token" };
      }

      const result: ApprovalResult = { approved: true, toolCallId: entry.toolCallId };
      entry.resolve?.(result);
      return result;
    },

    waitForApproval(id: string, timeoutMs?: number): Promise<ApprovalResult> {
      const entry = pending.get(id);
      if (!entry) {
        return Promise.resolve({ approved: false, reason: "Unknown approval ID" });
      }

      const timeout = timeoutMs ?? opts.ttlSeconds * 1000;

      return new Promise<ApprovalResult>((resolve) => {
        entry.resolve = resolve;

        const timer = setTimeout(() => {
          if (pending.has(id)) {
            tokenIndex.delete(entry.displayToken);
            pending.delete(id);
            resolve({ approved: false, reason: "Approval timed out" });
          }
        }, timeout);
        if (typeof timer === "object" && "unref" in timer) {
          timer.unref();
        }
      });
    },

    pendingCount(): number {
      return pending.size;
    },

    shutdown(): void {
      clearInterval(cleanupInterval);
      for (const [id, entry] of pending) {
        entry.resolve?.({ approved: false, reason: "Gateway shutting down" });
        tokenIndex.delete(entry.displayToken);
        pending.delete(id);
      }
    },
  };
}
