import crypto from "node:crypto";

const CHARSET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 chars, no 0/O/1/I

export function createTokenSecret(): string {
  return crypto.randomBytes(32).toString("hex");
}

export function generateApprovalToken(opts: {
  secret: string;
  toolCallId: string;
  toolName: string;
  tokenLength?: number;
}): { displayToken: string; hmac: string } {
  const length = opts.tokenLength ?? 6;
  const nonce = crypto.randomBytes(16).toString("hex");
  const data = `${opts.toolCallId}:${opts.toolName}:${nonce}`;
  const hmac = crypto.createHmac("sha256", opts.secret).update(data).digest("hex");

  // Derive display chars from HMAC bytes
  const hmacBytes = Buffer.from(hmac, "hex");
  let display = "";
  for (let i = 0; i < length; i++) {
    display += CHARSET[hmacBytes[i % hmacBytes.length] % CHARSET.length];
  }

  return { displayToken: `CG-${display}`, hmac };
}

export function validateApprovalToken(opts: { displayToken: string; hmac: string }): boolean {
  // Re-derive display chars from stored HMAC and compare
  const hmacBytes = Buffer.from(opts.hmac, "hex");
  if (hmacBytes.length === 0) {
    return false;
  }

  const prefix = "CG-";
  if (!opts.displayToken.startsWith(prefix)) {
    return false;
  }
  const chars = opts.displayToken.slice(prefix.length);

  let expected = "";
  for (let i = 0; i < chars.length; i++) {
    expected += CHARSET[hmacBytes[i % hmacBytes.length] % CHARSET.length];
  }

  // Use timing-safe comparison
  const a = Buffer.from(chars);
  const b = Buffer.from(expected);
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}
