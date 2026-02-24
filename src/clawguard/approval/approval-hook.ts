import { loadClawGuardConfig } from "../config.js";
import { classifyToolRisk, requiresHumanApproval } from "../security/tool-risk.js";
import { createApprovalGate } from "./approval-gate.js";
import { extractApprovalToken, formatApprovalChallenge } from "./challenge-formatter.js";
import { createTokenSecret } from "./token-generator.js";

export type SendChallengeFunc = (message: string) => Promise<void>;

export type ApprovalHookOpts = {
  sendChallenge: SendChallengeFunc;
  enabled?: boolean;
  secret?: string;
  ttlSeconds?: number;
  tokenLength?: number;
  maxPending?: number;
};

export type ApprovalCheckResult = { blocked: false } | { blocked: true; reason: string };

export function createApprovalHook(opts: ApprovalHookOpts) {
  const cfg = loadClawGuardConfig();
  const enabled = opts.enabled ?? cfg.approval.enabled;

  if (!enabled) {
    return {
      checkApproval: async (_args?: {
        toolName: string;
        toolCallId: string;
        params: unknown;
        ttlMs?: number;
      }): Promise<ApprovalCheckResult> => ({ blocked: false }),
      handleIncomingMessage: (_message: string): void => {},
      shutdown: (): void => {},
    };
  }

  const secret = opts.secret ?? createTokenSecret();
  const ttlSeconds = opts.ttlSeconds ?? cfg.approval.ttlSeconds;
  const tokenLength = opts.tokenLength ?? cfg.approval.tokenLength;
  const maxPending = opts.maxPending ?? cfg.approval.maxPending;

  const gate = createApprovalGate({ secret, ttlSeconds, maxPending, tokenLength });

  return {
    async checkApproval(args: {
      toolName: string;
      toolCallId: string;
      params: unknown;
      ttlMs?: number;
    }): Promise<ApprovalCheckResult> {
      const risk = classifyToolRisk(args.toolName);
      if (!requiresHumanApproval(risk)) {
        return { blocked: false };
      }

      const req = gate.requestApproval({
        toolCallId: args.toolCallId,
        toolName: args.toolName,
        toolParams: args.params,
      });

      if ("error" in req) {
        return { blocked: true, reason: req.error };
      }

      const challenge = formatApprovalChallenge({
        toolName: args.toolName,
        toolParams:
          typeof args.params === "object" && args.params !== null
            ? (args.params as Record<string, unknown>)
            : undefined,
        displayToken: req.displayToken,
        ttlSeconds,
      });

      try {
        await opts.sendChallenge(challenge);
      } catch (err) {
        // If delivery fails, auto-reject so the tool call doesn't hang forever
        gate.submitToken("__force_cleanup__");
        const reason = err instanceof Error ? err.message : "Challenge delivery failed";
        return { blocked: true, reason: `sendChallenge failed: ${reason}` };
      }

      const result = await gate.waitForApproval(req.id, args.ttlMs ?? ttlSeconds * 1000);

      if (result.approved) {
        return { blocked: false };
      }

      return { blocked: true, reason: result.reason ?? "Approval denied" };
    },

    handleIncomingMessage(message: string): void {
      const token = extractApprovalToken(message);
      if (token) {
        gate.submitToken(token);
      }
    },

    shutdown(): void {
      gate.shutdown();
    },
  };
}
