# ClawGuard Fork Changelog

All changes made by elevenworks to harden the OpenClaw fork into ClawGuard.
Each entry documents the change, its security rationale, and affected files.

---

## v0 — Hardened Fork Baseline (2026-02-24)

### New Modules (`src/clawguard/`)

#### `src/clawguard/config.ts`

Central ClawGuard configuration with secure-by-default values.

- `bindAddress: "127.0.0.1"` — loopback only
- `authRequired: true` — no unauthenticated gateway
- `minTokenLength: 32` — minimum auth token strength
- `sandboxMode: true` — agent runs sandboxed
- `skillSources: ["local"]` — no remote skill installation
- `blocklistEnabled: true` — static command blocklist active
- `toolRiskClassification: true` — all tools classified by risk
- `humanApprovalForHighRisk: true` — HIGH/CRITICAL tools need approval
- Hash-chain compliance logging enabled by default

#### `src/clawguard/security/auth-hardening.ts`

Enforces stricter auth requirements than upstream:

- Rejects `auth.mode: "none"` (CRITICAL finding from audit)
- Enforces minimum token/password length of 32 characters
- Hooked into `assertGatewayAuthConfigured()` in `src/gateway/auth.ts`

#### `src/clawguard/security/tool-risk.ts`

Risk classification for all upstream tools:

- LOW: `read`, `memory_search`, `web_search`, `image`, `tts`, etc.
- MEDIUM: `write`, `edit`, `apply_patch`, `web_fetch`, `canvas`
- HIGH: `browser`, `message`, `process`, `sessions_spawn`, `subagents`
- CRITICAL: `exec`, `cron`, `gateway`, `whatsapp_login`

#### `src/clawguard/security/blocklist.ts`

Static pre-execution filter for dangerous shell commands. 19 regex patterns covering:

- Destructive: `rm -rf /`, `dd if=/dev/zero`, `mkfs`
- Exfiltration: `curl|bash`, `wget|sh` pipelines
- Credential access: `/etc/shadow`, `.env`, `.ssh/`, `auth-profiles.json`
- Reverse shells: `/dev/tcp`, `nc -e`, `bash -i`, Python socket
- Firewall: `ufw disable`, `iptables -F`
- Obfuscation: `base64|bash`, `eval $(base64`
- Privilege escalation: `chmod 777 /`

#### `src/clawguard/security/exec-guard.ts`

Integration layer that connects the blocklist to the tool execution pipeline.
Respects `blocklistEnabled` config flag for graceful disable.

#### `src/clawguard/security/skill-policy.ts`

Skill installation policy:

- Only `"local"` sources allowed by default
- Manifest required for all skills (no manifest = not loaded)

#### `src/clawguard/logging/audit-logger.ts`

Hash-chain-based JSONL compliance audit logger:

- SHA-256 hash per entry, linked to previous entry's hash
- Genesis block with `prevHash: "GENESIS"`
- Tamper detection via `verifyHashChain()`
- Synchronous writes (`fs.appendFileSync`) for audit integrity
- Restrictive file permissions: `0o600` (file), `0o700` (directory)
- Fields: `actionType`, `riskLevel`, `toolName`, `modelUsed`, `tokenCount`, `trustContext`, `timestamp`, `hash`, `prevHash`

#### `src/clawguard/logging/tool-audit-hook.ts`

Integration layer connecting tool-risk classification to the audit logger.
Auto-classifies every tool call by risk level and logs to the hash chain.

### Upstream File Modifications

All upstream modifications are marked with `// CLAWGUARD:` comments.

#### `extensions/msteams/src/monitor.ts`

**CRITICAL fix**: Added `"127.0.0.1"` host parameter to `expressApp.listen()`.
Previously bound to `0.0.0.0` (all interfaces), exposing the webhook server to the network.

#### `extensions/nextcloud-talk/src/monitor.ts`

**CRITICAL fix**: Changed `DEFAULT_WEBHOOK_HOST` from `"0.0.0.0"` to `"127.0.0.1"`.
Same network exposure issue as MS Teams.

#### `src/gateway/auth.ts`

Added ClawGuard auth hook at the end of `assertGatewayAuthConfigured()`.
Calls `assertClawGuardAuth()` to enforce mode:none rejection and minimum token length.

#### `src/agents/pi-tools.before-tool-call.ts`

Added ClawGuard blocklist check in `runBeforeToolCallHook()`.
Checks `exec`, `bash`, and `process` tool calls against the static blocklist before execution.

### Test Coverage

| Module                    | Tests  |
| ------------------------- | ------ |
| `config.test.ts`          | 4      |
| `auth-hardening.test.ts`  | 6      |
| `tool-risk.test.ts`       | 13     |
| `blocklist.test.ts`       | 24     |
| `exec-guard.test.ts`      | 4      |
| `skill-policy.test.ts`    | 5      |
| `audit-logger.test.ts`    | 5      |
| `tool-audit-hook.test.ts` | 3      |
| **Total**                 | **64** |
