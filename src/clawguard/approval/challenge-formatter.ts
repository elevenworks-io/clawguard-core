const MAX_PARAM_LENGTH = 200;
const TOKEN_PATTERN = /CG-[A-Z0-9]{4,12}/i;

export function formatApprovalChallenge(opts: {
  toolName: string;
  toolParams?: Record<string, unknown>;
  displayToken: string;
  ttlSeconds: number;
}): string {
  let paramSummary = "";
  if (opts.toolParams) {
    const raw = JSON.stringify(opts.toolParams);
    paramSummary = raw.length > MAX_PARAM_LENGTH ? raw.slice(0, MAX_PARAM_LENGTH) + "..." : raw;
  }

  const lines = [`**ClawGuard Approval Required**`, ``, `Tool: \`${opts.toolName}\``];

  if (paramSummary) {
    lines.push(`Parameters: \`${paramSummary}\``);
  }

  lines.push(
    ``,
    `To approve, reply with: **${opts.displayToken}**`,
    ``,
    `This token expires in ${opts.ttlSeconds} seconds.`,
  );

  return lines.join("\n");
}

export function extractApprovalToken(message: string): string | null {
  if (!message) {
    return null;
  }
  const match = message.match(TOKEN_PATTERN);
  if (!match) {
    return null;
  }
  return match[0].toUpperCase();
}
