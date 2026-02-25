# ClawGuard Phase 3 — Egress-Filtering & Anomalie-Erkennung Design

**Author:** Noah Kellner / elevenworks
**Date:** 2026-02-25
**Status:** Approved
**Depends on:** ClawGuard Phase 2 (HITL, Taint, PII)

---

## Goal

Close the last major security gaps in ClawGuard: uncontrolled outbound network traffic and missing runtime behavior analysis. After Phase 3, ClawGuard has full control over what goes out (Egress) and can detect/react to anomalous agent behavior in real time.

## Scope

Two modules plus a cross-cutting Session-Restrictor:

1. **Egress-Guard** — Application-layer domain allowlist with category-based policies
2. **Anomalie-Erkennung** — Deterministic rule engine + statistical session profiling
3. **Session-Restrictor** — Three-tier reaction system (WARN / THROTTLE / LOCKDOWN)

Explicitly out of scope: Squid-Proxy (network-layer, future phase), Compliance Dashboard Web-UI, Business Skills, LiteLLM Credential-Brokering.

## Architecture Decisions

- **Application-Layer Egress** over network-layer proxy: hooks into existing `fetchWithSsrFGuard` (9 callers cover 100% of Node.js outbound requests). Interface abstracted as `EgressPolicy` to enable future Squid-Proxy addition.
- **Category-based Domain-Allowlist** over flat lists: predefined groups (llm_providers, package_registries, search_engines, tools) that admins enable/disable. Default-Deny with only `llm_providers` active.
- **Hybrid Anomaly Detection**: deterministic rules (block/throttle immediately) + statistical profiling (warn only). No ML, no external services — pure TypeScript, fully testable.
- **Three-tier Reactions**: WARN (log + notify), THROTTLE (rate-limit tools), LOCKDOWN (read-only session, HITL-unlock via Phase 2 approval system).
- **PII-aware Egress Logging**: URLs pass through Phase 2 PII-Redactor before being written to audit log. Full visibility without DSGVO risk.

---

## Module 1: Egress-Guard (`src/clawguard/egress/`)

### Concept: Category-Based Domain Allowlist

```
Categories (predefined):
  llm_providers:       api.anthropic.com, api.openai.com, generativelanguage.googleapis.com,
                       api.mistral.ai, api.groq.com, api.together.xyz
  package_registries:  registry.npmjs.org, pypi.org, rubygems.org
  search_engines:      google.com, bing.com, duckduckgo.com, api.search.brave.com
  tools:               api.firecrawl.dev, r.jina.ai
  custom:              [] (admin-defined, wildcard support: *.example.com)

Default: only llm_providers active
Policy: Default-Deny — anything not in an active category is blocked
```

### Data Flow

```
Tool (web_fetch / media / skills / cron / memory)
  → fetchWithEgressGuard()           [NEW — ClawGuard Egress Check]
    → Extract domain from URL
    → Check against active categories
    → Write PII-aware audit log entry
    → If allowed: pass to fetchWithSsrFGuard() [existing]
    → If blocked: throw EgressBlockedError + audit log
```

### Components

| File                      | Purpose                                                                                                                |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `egress/policy.ts`        | `EgressPolicy` interface, category type definitions, domain matching (exact + wildcard `*.example.com`)                |
| `egress/categories.ts`    | Predefined category definitions with default domain lists                                                              |
| `egress/egress-guard.ts`  | Core guard: takes URL, checks against policy, returns allow/block decision                                             |
| `egress/egress-logger.ts` | PII-aware request logging: domain, path (redacted), method, status, duration, category, decision, triggering tool name |

### Logging Fields (per egress event)

- Domain + Path (PII-redacted via Phase 2 redactor)
- HTTP Method
- Response status + size
- Duration (ms)
- Category (llm_providers, custom, etc.) or "none" if blocked
- Decision (allowed / blocked + reason)
- Triggering tool name (web_fetch, media_fetch, etc.)

### Upstream Integration

Single `// CLAWGUARD:` hook in `src/infra/net/fetch-guard.ts`, before `resolvePinnedHostnameWithPolicy`. Extracts hostname, calls `checkEgressPolicy()`, throws `EgressBlockedError` if denied.

---

## Module 2: Anomalie-Erkennung (`src/clawguard/anomaly/`)

### Layer 1: Static Rules (Rule Engine)

Configurable rules with reaction levels:

| Rule                      | Description                                                         | Default Reaction |
| ------------------------- | ------------------------------------------------------------------- | ---------------- |
| `rapid_critical_tools`    | >3 CRITICAL tool calls in 5 minutes                                 | LOCKDOWN         |
| `exec_burst`              | >10 exec/bash calls in 2 minutes                                    | THROTTLE         |
| `fetch_exec_fetch`        | web_fetch → exec → web_fetch sequence (fetch-execute-exfil pattern) | LOCKDOWN         |
| `untrusted_to_critical`   | UNTRUSTED content triggers CRITICAL tool call                       | LOCKDOWN         |
| `egress_blocked_burst`    | >5 blocked egress requests in 1 minute (exfil probing)              | THROTTLE         |
| `risk_escalation`         | 3+ consecutive risk escalations (LOW→MEDIUM→HIGH→CRITICAL)          | WARN             |
| `token_volume_spike`      | Output tokens >5x average of last 10 entries                        | WARN             |
| `approval_timeout_streak` | 3+ HITL approvals timed out/rejected in a row                       | LOCKDOWN         |

Each rule individually toggleable, thresholds configurable.

### Layer 2: Session Profiling (Sliding Window)

Lightweight per-session statistics tracker:

- Sliding window of last N events (default: 100)
- Tracks: tool frequency per risk level, egress request rate, token volume, trust context distribution
- Computes: rolling mean + standard deviation
- Alerts when current values >2σ from average
- Reaction: always WARN only (false-positive-safe)
- No external service, no ML — pure in-memory statistics

### Three-Tier Reaction System

```
WARN:
  → Audit log entry (ActionType: "anomaly_detected")
  → Optional admin notification via messaging channel
  → Agent continues unrestricted

THROTTLE:
  → Audit log entry
  → Admin notification
  → Affected tool category rate-limited (e.g., max 1 exec per minute)
  → Auto-lift after cooldown period (default: 5 min)

LOCKDOWN:
  → Audit log entry
  → Admin notification (urgent)
  → Session set to READ-ONLY: only LOW-risk tools allowed
  → Unlock via HITL token (reuses Phase 2 approval system)
  → Or auto-lift after configurable timeout (default: 30 min)
```

### Components

| File                            | Purpose                                                                                             |
| ------------------------------- | --------------------------------------------------------------------------------------------------- |
| `anomaly/rules.ts`              | Rule type definitions, default configuration, reaction types                                        |
| `anomaly/rule-engine.ts`        | Static rule evaluation: receives audit events, checks against active rules, returns reaction        |
| `anomaly/session-profile.ts`    | Sliding window statistics: tracks metrics, computes mean/σ, detects deviations                      |
| `anomaly/anomaly-monitor.ts`    | Orchestration: connects rule engine + profiling, produces reactions, forwards to session restrictor |
| `anomaly/session-restrictor.ts` | Enforces WARN/THROTTLE/LOCKDOWN: rate limiting, tool blocking, HITL unlock bridge                   |

---

## Config Extension

```yaml
clawguard:
  egress:
    enabled: true
    defaultPolicy: "deny"
    activeCategories:
      - "llm_providers"
    customDomains: []
    logRequests: true
    logBlockedOnly: false
    categories:
      llm_providers:
        enabled: true
        domains: [] # Empty = use built-in defaults
      package_registries:
        enabled: false
        domains: []
      search_engines:
        enabled: false
        domains: []
      tools:
        enabled: false
        domains: []

  anomaly:
    enabled: true
    rules:
      rapid_critical_tools:
        enabled: true
        threshold: 3
        windowSeconds: 300
        reaction: "lockdown"
      exec_burst:
        enabled: true
        threshold: 10
        windowSeconds: 120
        reaction: "throttle"
      fetch_exec_fetch:
        enabled: true
        reaction: "lockdown"
      untrusted_to_critical:
        enabled: true
        reaction: "lockdown"
      egress_blocked_burst:
        enabled: true
        threshold: 5
        windowSeconds: 60
        reaction: "throttle"
      risk_escalation:
        enabled: true
        threshold: 3
        reaction: "warn"
      token_volume_spike:
        enabled: true
        multiplier: 5
        reaction: "warn"
      approval_timeout_streak:
        enabled: true
        threshold: 3
        reaction: "lockdown"
    profiling:
      enabled: true
      windowSize: 100
      deviationThreshold: 2.0
      reaction: "warn"
    reactions:
      notifyAdmin: true
      throttleCooldownSeconds: 300
      lockdownTimeoutSeconds: 1800
      lockdownAllowHitlUnlock: true
```

---

## Upstream Integration

### New CLAWGUARD Hooks (2 new)

| File                                      | Hook Location                            | Description                                                               |
| ----------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------- |
| `src/infra/net/fetch-guard.ts`            | Before `resolvePinnedHostnameWithPolicy` | Egress guard check: extract domain, check against policy, block if denied |
| `src/agents/pi-tools.before-tool-call.ts` | After existing blocklist check           | Session restrictor query: is session THROTTLED/LOCKED? Handle accordingly |

Total upstream modifications after Phase 3: **6** (4 from Phase 1/2 + 2 new).

### New Audit Log ActionTypes

```typescript
| "egress_allowed"       // Outbound request allowed
| "egress_blocked"       // Outbound request blocked
| "anomaly_detected"     // Anomaly detected (with rule name + severity)
| "session_throttled"    // Session rate-limited
| "session_lockdown"     // Session set to READ-ONLY
| "session_unlocked"     // Session unlocked (HITL or timeout)
```

---

## Full ClawGuard Security Stack (after Phase 3)

| Layer                    | Phase | Function                                |
| ------------------------ | ----- | --------------------------------------- |
| Network Binding          | 1     | Loopback-only, no 0.0.0.0               |
| Auth Enforcement         | 1     | Token min 32 chars, no mode=none        |
| Sandbox Default          | 1     | Filesystem restricted to workspace      |
| Command Blocklist        | 1     | Static patterns against shell injection |
| Tool Risk Classification | 1     | LOW/MEDIUM/HIGH/CRITICAL per tool       |
| Hash-Chain Audit Log     | 1     | Tamper-proof JSONL with SHA-256         |
| HITL Approval            | 2     | HMAC token for HIGH/CRITICAL tools      |
| Trust Propagation        | 2     | Taint tracking through pipeline         |
| PII Detection/Redaction  | 2     | DSGVO-compliant data handling           |
| **Egress-Filtering**     | **3** | **Category-based domain allowlist**     |
| **Anomaly Detection**    | **3** | **Rule engine + session profiling**     |
| **Session Restrictor**   | **3** | **WARN / THROTTLE / LOCKDOWN**          |

## Implementation Order

1. Config extension (foundation for both modules)
2. Egress policy + categories (types and data)
3. Egress guard (core logic)
4. Egress logger (PII-aware)
5. Egress upstream hook (wire into fetch-guard)
6. Anomaly rule definitions
7. Rule engine
8. Session profile (sliding window stats)
9. Session restrictor (WARN/THROTTLE/LOCKDOWN enforcement)
10. Anomaly monitor (orchestration)
11. Anomaly upstream hook (wire into before-tool-call)
12. Audit logger extension (new ActionTypes)
13. Integration tests (cross-module E2E)
14. Documentation update

## Code Rules (inherited)

- All code in `src/clawguard/` namespace
- Upstream changes marked with `// CLAWGUARD:`
- Feature flags for everything
- TDD with tests for every security feature
- Minimal upstream modifications
