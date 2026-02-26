# ClawGuard Fork Changelog

All changes made by elevenworks to harden the OpenClaw fork into ClawGuard.
Each entry documents the change, its security rationale, and affected files.

---

## v0.3 — Phase 3: Egress-Filtering & Anomalie-Erkennung (2026-02-26)

### New Module: Egress Filtering (`src/clawguard/egress/`)

Application-layer egress filtering with category-based domain allowlists.

#### `src/clawguard/egress/policy.ts`

Domain matching engine with exact and wildcard (`*.example.com`) support. Normalizes hostnames (lowercase, trailing dot removal).

#### `src/clawguard/egress/categories.ts`

Pre-defined domain allowlist categories:

- `llm_providers` — Anthropic, OpenAI, Google, Mistral, Groq, Together, DeepSeek, Cohere, xAI, OpenPipe
- `package_registries` — npm, PyPI, RubyGems, crates.io, pkg.go.dev
- `search_engines` — Google, Bing, DuckDuckGo, Brave, Tavily
- `tools` — Firecrawl, Jina

#### `src/clawguard/egress/egress-guard.ts`

Core egress guard with `check(url)` and `assertAllowed(url)`. Resolves matched category names. Throws `EgressBlockedError` for blocked domains.

#### `src/clawguard/egress/egress-logger.ts`

PII-aware egress request logger. Redacts all PII from URL paths and query strings before logging. Includes response metadata (status, bytes, duration).

### New Module: Anomaly Detection (`src/clawguard/anomaly/`)

Hybrid anomaly detection with deterministic rules and statistical profiling.

#### `src/clawguard/anomaly/rules.ts`

8 anomaly rule definitions: `rapid_critical_tools`, `exec_burst`, `fetch_exec_fetch`, `untrusted_to_critical`, `egress_blocked_burst`, `risk_escalation`, `token_volume_spike`, `approval_timeout_streak`.

#### `src/clawguard/anomaly/rule-engine.ts`

Rule engine evaluating all 8 rules against a sliding event buffer. Supports per-rule enable/disable and threshold configuration.

#### `src/clawguard/anomaly/session-profile.ts`

Statistical session profiling with sliding window. Detects token volume spikes and critical tool frequency anomalies using z-score deviation thresholds.

#### `src/clawguard/anomaly/session-restrictor.ts`

Three-tier reaction system:

- **WARN** — log only, no state change
- **THROTTLE** — rate-limit HIGH/CRITICAL tools, auto-lifts after cooldown (default: 5 min)
- **LOCKDOWN** — only LOW-risk tools allowed, auto-lifts after timeout (default: 30 min), supports HITL manual unlock

#### `src/clawguard/anomaly/anomaly-monitor.ts`

Orchestration layer combining rule engine, session profile, and session restrictor. Single `processEvent()` entry point.

### Upstream File Modifications

#### `src/infra/net/fetch-guard.ts`

Added CLAWGUARD egress guard hook in `fetchWithSsrFGuard()`. Every outbound HTTP request (including redirects) passes through the egress policy check before DNS resolution.

#### `src/agents/pi-tools.before-tool-call.ts`

Added CLAWGUARD anomaly session restrictor check after the existing blocklist check. Blocks tools when session is in THROTTLE or LOCKDOWN state.

### Config Extensions

- `egress` section: `enabled`, `defaultPolicy`, `activeCategories`, `customDomains`, `logRequests`, `logBlockedOnly`
- `anomaly` section: `enabled`, `rules` (8 configurable rules), `profiling` (window size, deviation threshold), `reactions` (admin notification, cooldowns, timeouts, HITL unlock)

### Audit Logger Extensions

- 6 new action types: `egress_allowed`, `egress_blocked`, `anomaly_detected`, `session_throttled`, `session_lockdown`, `session_unlocked`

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

---

## v0.2 — Phase 2: Security Depth + DSGVO (2026-02-24)

### New Module: HITL Approval (`src/clawguard/approval/`)

Cryptographic tool approval via HMAC-SHA256 tokens delivered through the messaging channel.

#### `src/clawguard/approval/token-generator.ts`

- HMAC-SHA256 token generation with server secret (agent never sees secret)
- 6-char alphanumeric display tokens (charset without 0/O/1/I ambiguity)
- Timing-safe validation via `crypto.timingSafeEqual`

#### `src/clawguard/approval/approval-gate.ts`

- In-memory pending approval store with TTL expiry
- Single-use token enforcement (replay protection)
- Configurable max pending approvals
- Async `waitForApproval()` with timeout

#### `src/clawguard/approval/challenge-formatter.ts`

- Markdown challenge messages with tool info, token, and TTL
- Token extraction from user replies (case-insensitive `CG-XXXXXX` pattern)
- Parameter truncation for long commands

#### `src/clawguard/approval/approval-hook.ts`

- Integration layer combining gate, formatter, and risk classification
- LOW/MEDIUM tools pass through; HIGH/CRITICAL require approval
- `sendChallenge` callback abstraction for channel-agnostic delivery
- Feature flag via `approval.enabled` config

### New Module: Context Taint Tracker (`src/clawguard/taint/`)

Trust propagation through the agent pipeline using min-trust rules.

#### `src/clawguard/taint/taint-registry.ts`

- Central registry tracking trust levels per content chunk
- LRU eviction at configurable max entries (default 10,000)
- Safe default: unknown content = UNTRUSTED

#### `src/clawguard/taint/propagation.ts`

- Min-trust computation: output inherits lowest trust of inputs
- Rank system: TRUSTED=2, SEMI_TRUSTED=1, UNTRUSTED=0

#### `src/clawguard/taint/taint-middleware.ts`

- Source-to-trust mapping: `user_chat->TRUSTED`, `email/webhook->UNTRUSTED`, `web_fetch/api->SEMI_TRUSTED`
- Chained tool output trust propagation
- `tagInput`, `getInputTrust`, `computeToolOutputTrust`, `registerToolOutput`

### New Module: PII-Detektor / DSGVO-Middleware (`src/clawguard/privacy/`)

Dual-layer PII scanning with configurable per-category actions.

#### `src/clawguard/privacy/pii-detector.ts`

- Regex + post-validation detection for 6 PII categories
- German-focused: IBAN (DE prefix), phone (+49/0049), Tax ID (Steuer-ID)
- Luhn validation for credit cards
- Overlapping match deduplication

#### `src/clawguard/privacy/pii-redactor.ts`

- Typed, numbered placeholders: `[EMAIL-1]`, `[IBAN-2]`
- Three actions per category: `redact` (replace), `warn` (log only), `allow` (ignore)
- Position-preserving replacement (end-to-start)

#### `src/clawguard/privacy/pii-middleware.ts`

- Dual-layer: message scanning + tool parameter scanning
- Recursive nested object scanning with dotted field paths
- Configurable via `privacy.categories` in ClawGuard config

### Config Extensions

- `approval` section: `enabled`, `ttlSeconds`, `tokenLength`, `onTimeout`, `maxPending`
- `privacy` section: `enabled`, `categories` (per-PII-type action), `logDetections`, `redactInLogs`
- Nested merge for partial category overrides

### Audit Logger Extensions

- New action types: `taint_propagation`, `pii_detection`, `approval_request`, `approval_result`

### Test Coverage

| Module                            | Tests   |
| --------------------------------- | ------- |
| Phase 1 (unchanged)               | 64      |
| `config.test.ts` (extended)       | 8 (+4)  |
| `token-generator.test.ts`         | 7       |
| `approval-gate.test.ts`           | 8       |
| `challenge-formatter.test.ts`     | 7       |
| `approval-hook.test.ts`           | 5       |
| `taint-registry.test.ts`          | 7       |
| `propagation.test.ts`             | 8       |
| `taint-middleware.test.ts`        | 6       |
| `pii-detector.test.ts`            | 11      |
| `pii-redactor.test.ts`            | 7       |
| `pii-middleware.test.ts`          | 6       |
| `audit-logger.test.ts` (extended) | 8 (+3)  |
| **Total**                         | **143** |
