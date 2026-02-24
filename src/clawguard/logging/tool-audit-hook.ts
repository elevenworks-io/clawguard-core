import { classifyToolRisk } from "../security/tool-risk.js";
import { createAuditLogger, type TrustContext } from "./audit-logger.js";

export function createToolAuditHook(logPath: string) {
  const logger = createAuditLogger(logPath);

  return {
    onToolCall(
      toolName: string,
      params: Record<string, unknown>,
      opts?: { modelUsed?: string; trustContext?: TrustContext },
    ): void {
      logger.log({
        actionType: "tool_call",
        riskLevel: classifyToolRisk(toolName),
        toolName,
        modelUsed: opts?.modelUsed,
        trustContext: opts?.trustContext ?? "TRUSTED",
      });
    },
    close(): void {
      logger.close();
    },
  };
}
