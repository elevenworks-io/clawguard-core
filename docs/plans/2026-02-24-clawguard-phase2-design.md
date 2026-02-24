# ClawGuard Phase 2 — Security Depth + DSGVO Design

**Author:** Noah Kellner / elevenworks
**Date:** 2026-02-24
**Status:** Approved
**Depends on:** ClawGuard Hardened Fork v0 (Phase 1)

---

## Goal

Deepen ClawGuard's security from static defaults (Phase 1) to runtime enforcement with cryptographic confirmation, trust propagation, and DSGVO-compliant PII handling.

## Scope

Three modules, in order:

1. **HITL Confirmation System** — Cryptographic tool approval via HMAC tokens
2. **Context-Taint-Tracker** — Trust propagation through the agent pipeline
3. **PII-Detektor** — Dual-layer DSGVO middleware with configurable redacting

Explicitly out of scope: Business Skills, Anomaly Detection, Egress Filtering, Compliance Dashboard.

## Priority

B (Security Depth) → C (DSGVO) → A (Business Skills, future phase)

---

## Module 1: HITL Confirmation System

### Problem

Phase 1 has `requiresHumanApproval()` for HIGH/CRITICAL tools but no actual approval mechanism. The agent could theoretically auto-approve via the messaging channel.

### Solution

Gateway-generated HMAC-SHA256 tokens delivered via the messaging channel.

### Flow

```
User Message → Agent → Tool Call (HIGH/CRITICAL)
                              ↓
                    Gateway Approval Gate
                              ↓
                 Generate HMAC-SHA256 Token (6 chars)
                              ↓
                 Send Challenge via Messaging Channel
                              ↓
                 User replies with token (e.g. "CG-A7X3K9")
                              ↓
                 Gateway validates: HMAC + single-use + TTL
                              ↓
                    Tool executes / or rejected
```

### Key Design Decisions

- **Gateway generates tokens, not the agent** — Agent never sees the HMAC secret
- **Channel-based delivery** — No separate confirmation UI needed, works across all adapters
- **6-char alphanumeric tokens** — Short enough to type, long enough to prevent guessing
- **Single-use + TTL** — Prevents replay attacks
- **Configurable timeout behavior** — reject (default), queue, or notify on TTL expiry

### Components

| File                                        | Purpose                                                               |
| ------------------------------------------- | --------------------------------------------------------------------- |
| `src/clawguard/approval/token-generator.ts` | HMAC-SHA256 token generation with server secret                       |
| `src/clawguard/approval/approval-gate.ts`   | Pending approval store (in-memory Map), TTL cleanup, validation       |
| `src/clawguard/approval/channel-bridge.ts`  | Send challenge messages, receive responses, extract CG-XXXXXX pattern |

### Config

```yaml
clawguard:
  approval:
    enabled: true
    ttl_seconds: 300
    token_length: 6
    on_timeout: "reject" # reject | queue | notify
    max_pending: 10
```

### Upstream Integration

Hook into `wrapToolWithBeforeToolCallHook` — when `requiresHumanApproval(risk)` is true, pause the tool call and start the approval gate flow instead of blocking directly.

---

## Module 2: Context-Taint-Tracker

### Problem

Phase 1 tags external content at ingestion (`src/security/external-content.ts`) but doesn't track how trust levels propagate through tool calls. An UNTRUSTED email's content could flow through tools and lose its taint marker.

### Solution

Trust-level metadata that propagates through the pipeline using min-trust rules.

### Flow

```
Input Sources:
  Email (UNTRUSTED) ──┐
  Webhook (UNTRUSTED) ─┤
  User Chat (TRUSTED) ──┼──→ Taint Registry ──→ Tool Call
  Web Fetch (SEMI_TRUSTED)┘        ↓                ↓
                              Propagation      Output inherits
                              Rules            lowest trust
```

### Propagation Rules

```
TRUSTED + TRUSTED → TRUSTED
TRUSTED + SEMI_TRUSTED → SEMI_TRUSTED
TRUSTED + UNTRUSTED → UNTRUSTED
SEMI_TRUSTED + * → min(inputs)
UNTRUSTED + * → UNTRUSTED
```

### Components

| File                                      | Purpose                                                  |
| ----------------------------------------- | -------------------------------------------------------- |
| `src/clawguard/taint/taint-registry.ts`   | Central registry tracking trust levels per content chunk |
| `src/clawguard/taint/propagation.ts`      | Propagation rules, min-trust computation                 |
| `src/clawguard/taint/taint-middleware.ts` | Hook resolving input trust levels, setting output trust  |

### Integration with Phase 1

- Uses existing `ExternalContentSource` types from `src/security/external-content.ts`
- Feeds dynamic `trustContext` into the existing audit logger (field exists but was hardcoded in v0)
- New `ActionType: "taint_propagation"` for audit events
- HITL approval decisions can consider trust level (UNTRUSTED context → stricter approval)

---

## Module 3: PII-Detektor / DSGVO-Middleware

### Problem

DSGVO requires that personal data is handled with explicit consent and purpose limitation. The agent processes user messages, tool outputs, and external content that may contain PII. Without detection, PII flows freely to the LLM, into logs, and across tool boundaries.

### Solution

Dual-layer PII scanning with configurable per-category actions (redact / warn / allow).

### Architecture

```
Layer 1 — Message Level:
  User Input ──→ PII Scanner ──→ LLM
  Agent Response ──→ PII Scanner ──→ Channel

Layer 2 — Tool Pipeline:
  Tool Input ──→ PII Scanner ──→ Tool Execution
  Tool Output ──→ PII Scanner ──→ Agent Context
```

### PII Categories (Focus: German Mittelstand)

| Category      | Pattern                              | Default Action |
| ------------- | ------------------------------------ | -------------- |
| `EMAIL`       | RFC 5322 regex                       | warn           |
| `PHONE`       | +49, 0049, 01[5-7]x patterns         | warn           |
| `IBAN`        | DE + 20 digits (with checksum)       | redact         |
| `CREDIT_CARD` | Luhn-validated 13-19 digits          | redact         |
| `GERMAN_ID`   | 9-char alphanumeric with check digit | redact         |
| `TAX_ID`      | 11-digit with check digit            | redact         |
| `SSN`         | Country-specific patterns            | redact         |
| `IP_ADDRESS`  | IPv4/IPv6                            | allow          |
| `NAME`        | Heuristic (capitalized word pairs)   | allow          |
| `ADDRESS`     | German address patterns              | warn           |

### Redaction Format

Typed, numbered placeholders for referenceability:
`[EMAIL-1]`, `[PHONE-2]`, `[IBAN-3]`

### Components

| File                                      | Purpose                                  |
| ----------------------------------------- | ---------------------------------------- |
| `src/clawguard/privacy/pii-detector.ts`   | Regex + heuristic detection per category |
| `src/clawguard/privacy/pii-redactor.ts`   | Replace PII with typed placeholders      |
| `src/clawguard/privacy/pii-middleware.ts` | Dual-layer hook: message + tool pipeline |

### Config

```yaml
clawguard:
  privacy:
    enabled: true
    categories:
      EMAIL: "warn"
      PHONE: "warn"
      IBAN: "redact"
      CREDIT_CARD: "redact"
      GERMAN_ID: "redact"
      TAX_ID: "redact"
      SSN: "redact"
      IP_ADDRESS: "allow"
      NAME: "allow"
      ADDRESS: "warn"
    log_detections: true
    redact_in_logs: true
```

### Integration

- PII events logged to audit chain with `ActionType: "pii_detection"`
- Taint-tracker integration: UNTRUSTED content with PII = highest alert
- Redacted content marked in taint registry

---

## Implementation Order

1. HITL Approval (most urgent gap from Phase 1)
2. Taint-Tracker (builds foundation for trust-aware decisions)
3. PII-Detektor (builds on taint for context-aware redaction)

## Code Rules (inherited from Phase 1)

- All code in `src/clawguard/` namespace
- Upstream changes marked with `// CLAWGUARD:`
- Feature flags for everything
- TDD with tests for every security feature
- Minimal upstream modifications
