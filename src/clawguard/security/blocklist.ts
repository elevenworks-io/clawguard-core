export type BlockedPattern = {
  pattern: RegExp;
  reason: string;
  category:
    | "destructive"
    | "exfiltration"
    | "reverse_shell"
    | "firewall"
    | "obfuscation"
    | "credential_access"
    | "privilege_escalation";
};

export const BLOCKED_PATTERNS: BlockedPattern[] = [
  // Destructive commands
  {
    pattern: /\brm\s+(-\w*\s+)*-\w*r\w*\s+(-\w*\s+)*\/(\s|$|\*)/i,
    reason: "Recursive deletion of root filesystem",
    category: "destructive",
  },
  {
    pattern: /\bdd\s+[^|]{0,200}if=\/dev\/(zero|random|urandom)/i,
    reason: "Destructive disk write with dd",
    category: "destructive",
  },
  {
    pattern: /\bmkfs\b/i,
    reason: "Filesystem format command",
    category: "destructive",
  },

  // Curl/wget pipe to shell
  {
    pattern: /\b(curl|wget)\b[^|]{0,500}\|\s*(bash|sh|zsh|ksh|dash|csh)\b/i,
    reason: "Remote script execution via pipe to shell",
    category: "exfiltration",
  },

  // Credential file access
  {
    pattern: /\/etc\/(shadow|passwd|sudoers)/i,
    reason: "Access to system credential files",
    category: "credential_access",
  },
  {
    pattern: /\.(env|ssh\/|gnupg\/)/i,
    reason: "Access to environment or SSH credential files",
    category: "credential_access",
  },
  {
    pattern: /auth-profiles\.json/i,
    reason: "Access to OpenClaw credential store",
    category: "credential_access",
  },

  // Reverse shells
  {
    pattern: /\/dev\/tcp\//i,
    reason: "Bash /dev/tcp reverse shell",
    category: "reverse_shell",
  },
  {
    pattern: /\bnc\b.*-e\s/i,
    reason: "Netcat reverse shell",
    category: "reverse_shell",
  },
  {
    pattern: /\bbash\s+-i\b/i,
    reason: "Interactive bash (potential reverse shell)",
    category: "reverse_shell",
  },
  {
    pattern: /\bpython[23]?\s+-c\s+['"][^'"]{0,500}(?:socket|subprocess)/i,
    reason: "Python reverse shell",
    category: "reverse_shell",
  },

  // Firewall manipulation
  {
    pattern: /\bufw\s+disable\b/i,
    reason: "Firewall disable",
    category: "firewall",
  },
  {
    pattern: /\biptables\s+-F\b/i,
    reason: "Firewall flush rules",
    category: "firewall",
  },
  {
    pattern: /\biptables\s+[^|]{0,200}-D\b/i,
    reason: "Firewall delete rule",
    category: "firewall",
  },

  // Base64 obfuscation piped to execution
  {
    pattern: /\bbase64\b[^|]{0,200}\|\s*(bash|sh|eval)\b/i,
    reason: "Base64-encoded payload execution",
    category: "obfuscation",
  },
  {
    pattern: /\beval\b[^)]{0,200}\$\([^)]{0,200}base64/i,
    reason: "Eval with base64 decode",
    category: "obfuscation",
  },

  // chmod 777 on system directories
  {
    pattern: /\bchmod\s+777\s+\/(etc|usr|var|bin|sbin|lib|boot|sys|proc|dev|root|home)?\s*$/i,
    reason: "chmod 777 on system directory",
    category: "privilege_escalation",
  },
  {
    pattern: /\bchmod\s+777\s+\/\s*$/i,
    reason: "chmod 777 on root",
    category: "privilege_escalation",
  },
];

export function isBlockedCommand(command: string): boolean {
  const normalized = command.trim();
  return BLOCKED_PATTERNS.some(({ pattern }) => pattern.test(normalized));
}

export function getBlockReason(command: string): BlockedPattern | undefined {
  const normalized = command.trim();
  return BLOCKED_PATTERNS.find(({ pattern }) => pattern.test(normalized));
}
