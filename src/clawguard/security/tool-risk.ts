export type ToolRiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export const TOOL_RISK_MAP: Record<string, ToolRiskLevel> = {
  // LOW — read-only, always allowed
  read: "LOW",
  memory_search: "LOW",
  memory_get: "LOW",
  web_search: "LOW",
  image: "LOW",
  tts: "LOW",
  agents_list: "LOW",
  session_status: "LOW",
  sessions_list: "LOW",

  // MEDIUM — writes, logged
  write: "MEDIUM",
  edit: "MEDIUM",
  apply_patch: "MEDIUM",
  web_fetch: "MEDIUM",
  sessions_history: "MEDIUM",
  canvas: "MEDIUM",

  // HIGH — exec, browser, messaging — needs confirmation
  process: "HIGH",
  browser: "HIGH",
  message: "HIGH",
  sessions_spawn: "HIGH",
  sessions_send: "HIGH",
  subagents: "HIGH",
  nodes: "HIGH",

  // CRITICAL — system control, credentials — always human approval
  exec: "CRITICAL",
  cron: "CRITICAL",
  gateway: "CRITICAL",
  whatsapp_login: "CRITICAL",
};

const DEFAULT_RISK_LEVEL: ToolRiskLevel = "MEDIUM";

export function classifyToolRisk(toolName: string): ToolRiskLevel {
  return TOOL_RISK_MAP[toolName] ?? DEFAULT_RISK_LEVEL;
}

export function requiresHumanApproval(riskLevel: ToolRiskLevel): boolean {
  return riskLevel === "HIGH" || riskLevel === "CRITICAL";
}
