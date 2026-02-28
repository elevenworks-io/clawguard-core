# ClawGuard — Security Review, Analysis & Roadmap

**Reviewer:** Claude (Opus 4.6)
**Date:** 2026-02-28 (reviewed), 2026-02-28 (corrections applied)
**Branch reviewed:** `clawguard/main`
**Baseline:** `origin/main` (upstream OpenClaw)
**Classification:** Internal — elevenworks

> This document merges the original CLAWGUARD_REVIEW.md and CLAWGUARD_ANALYSIS.md with
> factual corrections verified against the codebase. Items marked with **[CORRECTED]** or
> **[FIXED]** were updated from the original review.

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Phase-by-Phase Review](#phase-by-phase-review)
3. [Integration Quality](#integration-quality)
4. [Usability Assessment](#usability-assessment)
5. [Safety Score](#safety-score)
6. [Architectural Assessment](#architectural-assessment)
7. [Path to 9.0/10](#path-to-90)
8. [Minimum Security Score Before Features](#minimum-security-score)
9. [PM Roadmap](#pm-roadmap)
10. [Adaptive Skill Learning](#adaptive-skill-learning)
11. [Recommendations](#recommendations)

---

<a id="executive-summary"></a>

## Executive Summary

ClawGuard is a security-hardening fork of OpenClaw implemented across 3 phases. It adds **defense-in-depth layers** for an enterprise/regulated deployment scenario, with a German/EU compliance focus (DSGVO/GDPR). The implementation is architecturally clean, well-documented, and comprehensive — but has real gaps that limit its immediate production readiness.

**Overall Rating: 5.8/10** (current state, post singleton/perf fixes)

The core gap: five major security libraries (approval hook, PII middleware, taint tracking, audit logger, egress logger) exist as working, tested code but are **never called from the production pipeline**. The security logic is built — the wiring is not.

---

<a id="phase-by-phase-review"></a>

## Phase-by-Phase Review

### Phase 1: Security Foundations (Rating: 8/10)

| Module              | Quality   | Notes                                                                                                                                                       |
| ------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `config.ts`         | Excellent | Clean typed config with secure-by-default values. Deep merge for overrides works correctly.                                                                 |
| `blocklist.ts`      | Good      | **[CORRECTED]** 18 regex patterns (not 19) covering destructive/exfil/reverse-shell/obfuscation. ReDoS hardened (bounded quantifiers `{0,200}`, `{0,500}`). |
| `auth-hardening.ts` | Good      | Rejects `mode: "none"`, enforces 32-char min tokens. Simple and effective.                                                                                  |
| `tool-risk.ts`      | Good      | 4-tier classification (LOW/MEDIUM/HIGH/CRITICAL) covering all upstream tools.                                                                               |
| `audit-logger.ts`   | Excellent | SHA-256 hash chain, genesis block, sync writes, `0o600`/`0o700` perms, `verifyHashChain()`. Cryptographically sound design.                                 |
| `exec-guard.ts`     | Good      | Clean integration wrapper respecting config flag.                                                                                                           |
| `skill-policy.ts`   | Minimal   | Only 10 LOC — checks `skillSources` contains only `"local"`. Functional but thin.                                                                           |

**Strengths:**

- The hash-chain audit logger is genuinely well-engineered — synchronous writes, file descriptor management, proper genesis block
- Blocklist patterns are ReDoS-safe with bounded quantifiers
- Network hardening (MS Teams/Nextcloud Talk `0.0.0.0` -> `127.0.0.1`) fixes real critical findings from the security audit

**Weaknesses:**

- Blocklist is bypassable via encoding tricks not covered (e.g., `$'\x72\x6d' -rf /`, variable expansion `${cmd}`)
- `auth-hardening.ts` doesn't validate token entropy, only length (a 32-char string of "a"s passes)
- Tool risk classification is static — new upstream tools won't be classified until manually added

### Phase 2: HITL, Taint Tracking, PII Detection (Rating: 7/10)

| Module                   | Quality | Notes                                                                            |
| ------------------------ | ------- | -------------------------------------------------------------------------------- |
| `token-generator.ts`     | Good    | HMAC-SHA256 with timing-safe validation. Ambiguity-free charset (no 0/O/1/I).    |
| `approval-gate.ts`       | Good    | In-memory store with TTL expiry, single-use tokens, replay protection.           |
| `approval-hook.ts`       | Good    | Error boundary catches `sendChallenge` failures and blocks instead of hanging.   |
| `challenge-formatter.ts` | Good    | Markdown formatting, token extraction with regex.                                |
| `taint-registry.ts`      | Good    | LRU eviction, safe default (unknown = UNTRUSTED).                                |
| `propagation.ts`         | Good    | Min-trust computation is conceptually sound.                                     |
| `taint-middleware.ts`    | Good    | Source-to-trust mapping covers main input types.                                 |
| `pii-detector.ts`        | Good    | German-focused (IBAN DE, +49 phones, Steuer-ID). Luhn check for credit cards.    |
| `pii-redactor.ts`        | Good    | Numbered placeholders, position-preserving replacement.                          |
| `pii-middleware.ts`      | Good    | Dual-layer (message + tool param) scanning with recursive nested object support. |

**Strengths:**

- HMAC token generation is cryptographically sound — timing-safe comparison, nonce inclusion
- PII detector has good post-validation (Luhn for credit cards, SSN area number validation)
- Taint propagation model (min-trust of inputs) is a proven information-flow tracking approach
- Error boundary on `sendChallenge` is a thoughtful touch — prevents the system from hanging

**Weaknesses:**

- Approval gate is **in-memory only** — lost on process restart. No persistence layer.
- PII detection is regex-based — will have false positives (e.g., `GERMAN_ID` pattern `[A-Z][A-Z0-9]{9}` with digit check will match many non-ID strings) and false negatives (international formats)
- Taint tracker has **no persistence** — trust labels are lost between sessions
- The `NAME` regex only catches German salutations (Herr/Frau) — will miss most names
- `ADDRESS` regex is German-specific (straße, str., gasse, PLZ patterns)

### Phase 3: Egress Filtering & Anomaly Detection (Rating: 8/10) **[CORRECTED: was 7.5]**

| Module                   | Quality | Notes                                                                                                                                                                                                    |
| ------------------------ | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `policy.ts`              | Good    | **[FIXED]** Domain matching with wildcard support, hostname normalization. Set-based O(1) lookup for exact domains.                                                                                      |
| `categories.ts`          | Good    | 4 categories covering LLM providers, package registries, search engines, tools.                                                                                                                          |
| `egress-guard.ts`        | Good    | URL parsing, category resolution, `EgressBlockedError`.                                                                                                                                                  |
| `egress-guard-global.ts` | Good    | **[FIXED]** Lazy singleton for egress guard, wired into `fetch-guard.ts`.                                                                                                                                |
| `egress-logger.ts`       | Good    | PII-aware request logging with response metadata.                                                                                                                                                        |
| `rules.ts`               | Good    | 8 anomaly rule definitions with typed reactions.                                                                                                                                                         |
| `rule-engine.ts`         | Good    | **[FIXED]** Bounded event buffer (default 1000) with single-splice eviction. Timestamped recentTools with time-based eviction. `risk_escalation` requires CRITICAL to fire (eliminates false positives). |
| `session-profile.ts`     | Good    | Statistical profiling with z-score deviation, MIN_SAMPLES guard.                                                                                                                                         |
| `session-restrictor.ts`  | Good    | 3-tier state machine (WARN/THROTTLE/LOCKDOWN) with auto-lift timers.                                                                                                                                     |
| `anomaly-monitor.ts`     | Good    | Orchestration combining rule engine + profile + restrictor.                                                                                                                                              |
| `monitor-global.ts`      | Good    | **[FIXED]** Lazy singleton preserving state across tool calls.                                                                                                                                           |

**Strengths:**

- Egress default-deny with category allowlists is the right architecture
- `fetch_exec_fetch` pattern detection is a clever exfiltration signal
- Session restrictor auto-lift with `timer.unref()` is well-done (won't keep process alive)
- Statistical profiling with z-score deviation is mathematically sound
- **[FIXED]** Anomaly monitor and egress guard use global singletons — state persists correctly
- **[FIXED]** Event buffer is bounded with O(1) amortized eviction

**Remaining Weaknesses:**

- Egress guard operates on **hostname only** — doesn't block IP-address-based requests (`http://1.2.3.4/exfil`). An attacker could bypass by using raw IPs
- Wildcard matching (`*.example.com`) explicitly excludes the base domain — `api.anthropic.com` is allowed but a pattern `*.anthropic.com` would NOT match `anthropic.com` itself
- Categories are **hardcoded** — no runtime category management or category file loading
- No DNS rebinding protection in the egress layer (SSRF guard handles this upstream, but the egress layer itself doesn't)

---

<a id="integration-quality"></a>

## Integration Quality (Rating: 7.5/10) **[CORRECTED: was 7/10]**

### Hook Wiring Points

| Integration Point                      | File                           | Assessment                                                    |
| -------------------------------------- | ------------------------------ | ------------------------------------------------------------- |
| Blocklist -> before-tool-call          | `pi-tools.before-tool-call.ts` | Correct placement after loop detection, before plugin hooks   |
| Auth hardening -> gateway auth         | `gateway/auth.ts`              | Clean import + call at end of `assertGatewayAuthConfigured()` |
| Egress guard -> fetch-guard            | `infra/net/fetch-guard.ts`     | **[FIXED]** Uses `getGlobalEgressGuard()` singleton           |
| Anomaly restrictor -> before-tool-call | `pi-tools.before-tool-call.ts` | **[FIXED]** Uses `getGlobalAnomalyMonitor()` singleton        |
| MS Teams loopback                      | `msteams/monitor.ts`           | 1-line fix, correct                                           |
| Nextcloud Talk loopback                | `nextcloud-talk/monitor.ts`    | 1-line fix, correct                                           |

### Integration Gaps (5 remaining)

1. **Approval hook is NOT wired** — `createApprovalHook` exists but is never called from the tool pipeline. HIGH/CRITICAL tools requiring approval will NOT actually be gated in production. This is the single biggest gap.

2. **PII middleware is NOT wired** — `createPiiMiddleware` exists but is never integrated into message processing or tool parameter handling. PII detection exists only as a library, not as an enforced pipeline stage.

3. **Taint middleware is NOT wired** — `createTaintMiddleware` exists but content sources are never tagged with trust levels in the actual agent pipeline. Trust propagation is purely theoretical.

4. **Audit logger is NOT wired** — `createAuditLogger` is functional but no code in the actual gateway/agent pipeline creates an instance or writes entries. The `tool-audit-hook.ts` concept file exists but is not imported anywhere in the main codebase.

5. **Egress logger is NOT wired** — `formatEgressLogEntry` exists but the egress guard hook in `fetch-guard.ts` doesn't log requests, only blocks them.

### Previously Reported Gaps — Now Fixed

- ~~**Anomaly monitor singleton concern**~~ **[FIXED]** — `monitor-global.ts` provides a lazy singleton. `pi-tools.before-tool-call.ts` uses `getGlobalAnomalyMonitor()`. State accumulates correctly across tool calls.
- ~~**Egress guard per-call recreation**~~ **[FIXED]** — `egress-guard-global.ts` provides a lazy singleton. `fetch-guard.ts` uses `getGlobalEgressGuard()`.
- ~~**eventBuffer.shift() is O(n)**~~ **[FIXED]** — Rule engine uses bounded buffer (default 1000) with single `splice()` eviction.
- ~~**risk_escalation false positives**~~ **[FIXED]** — Rule requires final risk level >= CRITICAL to fire. LOW->MEDIUM->HIGH no longer triggers.

### Test Quality

| Metric            | Value                                                                                          |
| ----------------- | ---------------------------------------------------------------------------------------------- |
| Total test count  | 256+ across all ClawGuard modules                                                              |
| Integration tests | 9 cross-module E2E flows                                                                       |
| Test setup        | Global mocks for egress guard, egress guard global, anomaly monitor global, and auth hardening |
| Coverage approach | Happy path + edge cases per module                                                             |

The test setup (`test/setup.ts`) is well-thought-out — it globally mocks ClawGuard components so upstream tests aren't broken, while ClawGuard's own tests use `vi.unmock()` to test real implementations. This is the right pattern for a fork.

---

<a id="usability-assessment"></a>

## Usability Assessment: How Far Can We Use This Today?

### Ready for Production Use

| Feature                                              | Status               | Notes                                                                       |
| ---------------------------------------------------- | -------------------- | --------------------------------------------------------------------------- |
| Loopback bind enforcement (MS Teams, Nextcloud Talk) | **Production Ready** | 2-line fixes, zero risk                                                     |
| Auth hardening (no mode:none, min token length)      | **Production Ready** | Correctly wired into gateway auth                                           |
| Static command blocklist                             | **Production Ready** | Wired into before-tool-call hook                                            |
| Tool risk classification                             | **Production Ready** | Available for policy decisions (used by anomaly detection)                  |
| Configuration system                                 | **Production Ready** | Well-typed, deep-merge, feature flags                                       |
| Audit logger (library)                               | **Production Ready** | Cryptographically sound, but needs wiring                                   |
| Egress guard blocking                                | **Production Ready** | Wired via singleton into fetch-guard, default-deny works                    |
| Anomaly detection + session restrictor               | **Production Ready** | **[FIXED]** Singleton preserves state; bounded buffer; false-positive guard |

### Needs Wiring to Be Usable

| Feature                               | Status           | What's Missing                                                       |
| ------------------------------------- | ---------------- | -------------------------------------------------------------------- |
| HITL approval for HIGH/CRITICAL tools | **Library Only** | Not wired into tool pipeline; needs `sendChallenge` channel callback |
| PII detection & redaction             | **Library Only** | Not wired into message/tool-param pipeline                           |
| Taint/trust propagation               | **Library Only** | Content sources never tagged; theoretical only                       |
| Audit logging of all events           | **Library Only** | No pipeline stage creates logger or writes entries                   |
| Egress request logging                | **Library Only** | Guard blocks but doesn't log                                         |

### Not Addressed (Known Gaps from Audit)

| Gap                                      | Audit Finding   | Status                                                                                                                                                                                                                              |
| ---------------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `elevated=true` bypasses all approvals   | T-1 (CRITICAL)  | **Not addressed** — `bash-tools.exec.ts:320-328` sets `ask="off"` when elevated+full                                                                                                                                                |
| Cron tool persistent backdoors           | T-3 (CRITICAL)  | **Not addressed** — no mandatory TTL on cron jobs                                                                                                                                                                                   |
| Plugin in-process execution (no sandbox) | PL-1 (CRITICAL) | **Not addressed** — `plugins/loader.ts` uses jiti in-process                                                                                                                                                                        |
| Plugin code scanner warn-only            | PL-2 (CRITICAL) | **Not addressed**                                                                                                                                                                                                                   |
| Plaintext credential storage             | F-1 (HIGH)      | **Not addressed** — `json-store.ts` writes plaintext JSON with 0o600 perms                                                                                                                                                          |
| Device token expiry                      | H-4 (HIGH)      | **Not addressed**                                                                                                                                                                                                                   |
| Browser tool URL allowlist               | T-5 (HIGH)      | **Not addressed**                                                                                                                                                                                                                   |
| Gateway bind silent fallbacks            | N-13 (HIGH)     | **[CORRECTED]** Partially addressed — `gateway/net.ts` does fall back to `0.0.0.0`, but `server-runtime-config.ts` has validation that catches this and throws an error. Not fully silent, but the fallback code path still exists. |

---

<a id="safety-score"></a>

## Safety Score: ClawGuard vs. Vanilla OpenClaw

### Scoring Methodology

Evaluated across 8 security dimensions on a 1-10 scale:

| Dimension                        | Vanilla OpenClaw | ClawGuard | Delta | Notes                                                                            |
| -------------------------------- | :--------------: | :-------: | :---: | -------------------------------------------------------------------------------- |
| **Network Exposure**             |        5         |     8     |  +3   | MS Teams/Nextcloud fixes are real wins; egress guard adds defense-in-depth       |
| **Authentication**               |        6         |     8     |  +2   | mode:none rejection + min token length. But elevated bypass not addressed        |
| **Tool Execution Safety**        |        5         |     7     |  +2   | Blocklist + risk classification. But approval hook not wired                     |
| **Data Exfiltration Prevention** |        3         |     6     |  +3   | Egress default-deny is significant. But IP-based bypass exists                   |
| **PII/Privacy Protection**       |        2         |     4     |  +2   | Library exists but NOT enforced. German-specific                                 |
| **Audit & Compliance**           |        3         |     5     |  +2   | Hash-chain logger is excellent but NOT wired into pipeline                       |
| **Anomaly Detection**            |        1         |     6     |  +5   | **[CORRECTED: was +4]** Singleton fix means anomaly detection actually works now |
| **Plugin/Skill Safety**          |        3         |     4     |  +1   | Skill-policy limits sources. But plugin sandbox gap remains                      |

### Composite Safety Score

| Version                                 |     Score      | Rationale                                                                                                                                                                                                                                                      |
| --------------------------------------- | :------------: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Vanilla OpenClaw**                    |   **3.5/10**   | Relies heavily on LLM compliance, sandbox optional, no egress control, no audit trail. Strong SSRF guard and exec obfuscation detection are bright spots.                                                                                                      |
| **ClawGuard (current, post fixes)**     |   **5.8/10**   | **[CORRECTED: was 5.5]** Singleton fixes mean anomaly detection accumulates state correctly. Bounded buffers, false-positive guards, and set-based domain lookup improve operational quality. 5 libraries still unwired.                                       |
| **ClawGuard (fully wired)**             | **6.5–7.0/10** | **[CORRECTED: was 7.5]** After wiring all libraries, the `elevated=true` bypass (T-1) still caps the score. An architectural "god mode" makes every other security layer theoretically bypassable. Honest assessment cannot exceed 7.0 until that's addressed. |
| **ClawGuard (wired + CRITICALs fixed)** | **7.5–8.0/10** | After also addressing `elevated=true`, cron hardening, plugin scanner enforcement.                                                                                                                                                                             |

### Safety Score: **5.8/10** (current state) vs. **3.5/10** (vanilla)

The +2.3 improvement comes primarily from:

- **Egress default-deny** (biggest single improvement)
- **Auth hardening** (no mode:none)
- **Command blocklist** (prevents obvious destructive commands)
- **Network bind fixes** (MS Teams/Nextcloud Talk)
- **Anomaly detection** (now functional with singleton + bounded buffer)

---

<a id="architectural-assessment"></a>

## Architectural Assessment

### What Was Done Right

1. **Namespace isolation** — All ClawGuard code in `src/clawguard/`, upstream files get minimal `// CLAWGUARD:` markers. Excellent fork hygiene.

2. **Upstream merge guide** — Detailed OURS/SAFE file classification, conflict resolution procedure, and cherry-pick strategy. Professional-grade fork maintenance documentation.

3. **Security audit first** — The 693-line security audit that drove the implementation is thorough and correctly identified the real risks. The prioritization (CRITICAL/HIGH/MEDIUM) was sound.

4. **Config-driven feature flags** — Every feature can be toggled off. Secure-by-default with opt-out is the right pattern.

5. **Test isolation** — Global mocks in `test/setup.ts` to prevent ClawGuard from breaking upstream tests, with `vi.unmock()` in ClawGuard's own tests. Correct approach.

6. **Hash-chain audit logger** — Genuinely well-engineered with sync writes, file descriptors, genesis blocks, and verification.

7. **[FIXED] Singleton management** — Anomaly monitor and egress guard now use lazy singletons (`monitor-global.ts`, `egress-guard-global.ts`) following the existing `hook-runner-global.ts` pattern.

### What Still Needs Improvement

1. **Pipeline integration** — The biggest gap. 5 features are libraries without enforcement. The system is like a security alarm that's been wired but not plugged into the power outlet.

2. **IP-based egress bypass** — The egress guard only checks hostnames from `new URL()`. Direct IP requests have no explicit private-range blocking.

3. **PII internationalization** — Heavily German-focused. An enterprise deployment outside DACH would need significant pattern additions.

4. **The `elevated=true` elephant** — This bypasses ALL security controls (`ask=off`, `security=full` in `bash-tools.exec.ts:320-328`). ClawGuard doesn't address this CRITICAL finding from its own audit.

5. **Persistence** — Approval gate, taint registry, and anomaly state are all in-memory. Process restart loses everything.

---

<a id="path-to-90"></a>

## Path to Security Score 9.0/10

A score of 9.0+ means: **an informed security professional would approve this for production use with regulated data, with only minor reservations.**

### Tier 1: Wire Existing Libraries (5.8 -> 6.5-7.0)

| Task                                            | Complexity                              | Effort          | Risk                            |
| ----------------------------------------------- | --------------------------------------- | --------------- | ------------------------------- |
| Wire Approval Hook + channel dispatcher         | High — touches every channel adapter    | 3-5 days        | Medium (channel diversity)      |
| Wire PII Middleware into message pipeline       | Medium — two insertion points           | 1-2 days        | Low                             |
| Wire Taint Middleware with source tagging       | High — requires message intake refactor | 3-4 days        | Medium (upstream compatibility) |
| Wire Audit Logger as gateway singleton          | Medium — lifecycle management           | 2-3 days        | Low                             |
| Wire Egress Logger into fetch-guard             | Low — small code change                 | 0.5 days        | Low                             |
| Integration testing across all wired components | High — cross-cutting                    | 3-5 days        | Medium                          |
| **Total**                                       |                                         | **~13-20 days** |                                 |

### Tier 2: Close the CRITICAL Gaps (7.0 -> 8.0)

| Action                               | What It Means Concretely                                                                                                                                                                                                                                                                               | Effort     |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------- |
| **Eliminate `elevated=true` bypass** | Remove the `bypassApprovals` code path entirely, or: (a) require HITL confirmation even in elevated mode, (b) add a separate `clawguard.elevated.override=false` config that ClawGuard enforces regardless of upstream elevation, (c) log all elevated calls to the audit trail with CRITICAL severity | 2-3 days   |
| **Cron tool hardening**              | Max job count per agent, mandatory TTL on all cron entries, HITL approval for cron creation, audit logging of cron mutations, no shell expansion in cron commands                                                                                                                                      | 3-5 days   |
| **Plugin process isolation**         | Replace jiti in-process loading with a subprocess model (child_process/worker_threads). Plugin runs in a separate Node.js process with restricted filesystem, no access to gateway env vars, communication only via structured IPC. This is the single hardest engineering task.                       | 10-15 days |
| **Plugin scanner enforcement**       | Change from warn-only to block-on-suspicious. Add severity levels, configurable policy, mandatory review for new plugin installations                                                                                                                                                                  | 2-3 days   |

### Tier 3: Close the HIGH Gaps (8.0 -> 8.5)

| Action                            | What It Means Concretely                                                                                                                                                                                                                     | Effort   |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| **Credential encryption at rest** | Encrypt `~/.openclaw/credentials/` using a master key derived from OS keychain (macOS Keychain, Linux libsecret). Fallback: passphrase-derived key with PBKDF2/Argon2.                                                                       | 5-7 days |
| **Device token TTL enforcement**  | Mandatory expiration (configurable, default 90 days). Automatic rotation workflow. Revocation propagation.                                                                                                                                   | 2-3 days |
| **Browser tool URL allowlist**    | Default-deny URL policy for browser navigation. Category-based allowlist (like egress guard). Block RFC1918/link-local ranges.                                                                                                               | 2-3 days |
| **Gateway bind: fail-closed**     | **[CORRECTED]** Validation already partially catches this in `server-runtime-config.ts`, but the fallback code path in `gateway/net.ts` still exists. Remove the `0.0.0.0` fallback entirely — if requested bind fails, **refuse to start**. | 0.5 days |
| **Egress guard IP blocking**      | Block direct IP-based requests. Resolve hostnames and validate against private ranges. Add DNS rebinding protection.                                                                                                                         | 2-3 days |

### Tier 4: Enterprise Capabilities (8.5 -> 9.0)

| Action                                                                                        | Effort    |
| --------------------------------------------------------------------------------------------- | --------- |
| Persistence layer for security state (approval gate, taint registry, anomaly state -> SQLite) | 5-7 days  |
| Auth token entropy validation (zxcvbn or similar)                                             | 1 day     |
| Blocklist encoding bypass hardening (hex escapes, variable expansion, unicode normalization)  | 2-3 days  |
| PII: ML-based NER (supplement regex with lightweight NER model)                               | 5-7 days  |
| Compliance reporting engine (EU AI Act-ready reports from audit logs)                         | 7-10 days |
| Runtime config loading (`clawguard.json5`)                                                    | 2-3 days  |
| Admin notification channel (anomaly events -> admin Telegram/Slack)                           | 3-5 days  |

### Tier 5: Polish to 9.5

| Action                                           | Effort                  |
| ------------------------------------------------ | ----------------------- |
| External penetration test by qualified firm      | 2-4 weeks + remediation |
| SOC 2 Type I or ISO 27001 preparation            | 2-3 months              |
| Formal threat model documentation (STRIDE/PASTA) | 1-2 weeks               |
| Automated security regression tests in CI        | 1-2 weeks               |
| Red team exercise: prompt injection campaigns    | 1-2 weeks               |

### Total Effort Estimate

| Phase                           | Effort                  | Cumulative Score |
| ------------------------------- | ----------------------- | ---------------- |
| Wire existing libraries         | ~15 days                | 6.5-7.0          |
| Tier 2: CRITICAL gaps           | ~20-25 days             | 7.5-8.0          |
| Tier 3: HIGH gaps               | ~12-17 days             | 8.0-8.5          |
| Tier 4: Enterprise capabilities | ~25-35 days             | 8.5-9.0          |
| **Total to 9.0**                | **~72-92 working days** | **9.0/10**       |
| Tier 5: Polish to 9.5           | +2-4 months             | 9.0-9.5          |

**Realistically: 4-5 months of focused security engineering to reach 9.0/10, assuming one senior security-focused developer.**

---

<a id="minimum-security-score"></a>

## Minimum Security Score Before Adding Features

### The Short Answer: **7.5/10 — But It's Not Just a Number**

There are three thresholds that matter:

#### Threshold 1: **6.5/10 — Internal Use Only (Dogfooding)**

This is where you are after wiring the existing libraries. At this level:

- You can run your own ClawGuard instance as a showcase
- You can develop business skills internally
- You should NOT serve external customers
- You should NOT handle customer PII

**What 6.5 gets you:** Blocklist + egress default-deny + auth hardening + HITL approval + PII detection + audit logging. Still has the elevated bypass and no plugin sandbox.

#### Threshold 2: **7.5/10 — Pilot Customers (Starter Tier)**

This requires: everything in 6.5 **plus** elevated bypass fixed, cron hardening, gateway bind fail-closed, and device token TTL. At this level:

- You can serve pilot customers with limited scope (E-Mail, Kalender, Briefing)
- The Starter tier (149 EUR/month) is viable
- Customers must sign an informed consent acknowledging beta status
- No banking, no DATEV, no write-access to external systems

**Why 7.5 and not 8.0:** The Starter tier is "1 channel, basic skills." The blast radius is limited. The customers you're targeting (Solopreneure, Freelancer) have a higher risk tolerance than Enterprise.

#### Threshold 3: **8.5/10 — Enterprise / Regulated Data**

This requires: everything in 7.5 **plus** plugin sandboxing, credential encryption, browser allowlisting, compliance reporting, and persistence layer. At this level:

- Professional and Enterprise tiers are viable
- Banking integration (read-only) is acceptable
- DATEV integration is acceptable
- EU AI Act compliance claims are defensible

### Gate Criteria (Concrete Checklists)

#### Gate for Pilot Customers (must ALL be true):

- [ ] All 5 unwired libraries are integrated into the production pipeline
- [ ] `elevated=true` bypass is eliminated or gated by HITL
- [ ] **[CORRECTED]** Gateway bind `0.0.0.0` fallback code path removed (validation partially catches it now but fallback code still exists)
- [ ] Cron tool has TTL + HITL approval for creation
- [ ] Device tokens have mandatory expiration
- [ ] Audit logger produces verifiable hash-chain logs
- [x] **[FIXED]** Anomaly monitor persists state across tool calls (singleton)
- [ ] Integration test suite passes (15+ cross-module E2E flows)

#### Gate for Enterprise Customers (must ALL be true):

- [ ] All pilot gates pass
- [ ] Plugin execution is process-isolated
- [ ] Credentials are encrypted at rest
- [ ] Browser tool has URL allowlist
- [ ] Compliance reports can be generated from audit logs
- [ ] PII detection covers all DSGVO-relevant categories
- [ ] External security assessment completed

### Recommendation

**Start building business skills in parallel with security hardening, but don't ship to customers until 7.5.** The business skills (E-Mail-Manager, Kalender, Briefing) don't need the security layer to be _developed_ — they need it to be _deployed_. Use the 4-6 weeks of security wiring time to also build the Phase 1 skills on your internal dogfood instance.

---

<a id="pm-roadmap"></a>

## PM Roadmap

### Program Structure

```
PROGRAM: ClawGuard Managed Secure AI Agent Platform
├── Workstream 1: Security Hardening (blocking)
├── Workstream 2: Business Skills (parallel where possible)
├── Workstream 3: Compliance Layer (starts Month 2)
├── Workstream 4: Infrastructure & DevOps
└── Workstream 5: Adaptive Skill Learning (see Addendum)
```

### Phase 0: Foundation Sprint (Week 1-2) — "Wire & Harden"

**Objective:** Get from 5.8/10 to 6.5/10. Make ClawGuard actually enforce what it claims.

| WK  | Task                                                       | Owner    | Deliverable                         | DoD                                                             |
| --- | ---------------------------------------------------------- | -------- | ----------------------------------- | --------------------------------------------------------------- |
| 1   | Wire Approval Hook into tool pipeline + channel dispatcher | Security | HITL working on Telegram + WhatsApp | HIGH/CRITICAL tools show approval prompt, deny without response |
| 1   | Wire Egress Logger into fetch-guard                        | Security | Logged egress requests              | Every allowed/blocked request has an audit entry                |
| 1   | Wire Audit Logger as gateway singleton                     | Security | Hash-chain log file active          | `verifyHashChain()` passes on production logs                   |
| 2   | Wire PII Middleware into message + tool pipeline           | Security | PII redacted before storage         | German IBAN, phone, Steuer-ID redacted in logs                  |
| 2   | Wire Taint Middleware with source tagging                  | Security | Trust labels on all content         | web_fetch output tagged UNTRUSTED, escalation working           |
| 2   | Integration testing                                        | QA       | 15+ E2E test scenarios              | All cross-module flows pass                                     |

> **[FIXED]** Anomaly monitor singleton and egress guard singleton are already resolved —
> removed from this sprint.

**Exit Criteria:** Internal dogfood instance running with all libraries wired. Score: 6.5/10.

**Risks:**

| Risk                                                                      | Likelihood | Impact | Mitigation                                                  |
| ------------------------------------------------------------------------- | ---------- | ------ | ----------------------------------------------------------- |
| Channel dispatcher complexity (each channel has different message format) | High       | Medium | Start with Telegram only, add channels incrementally        |
| Upstream OpenClaw release breaks ClawGuard hooks                          | Medium     | High   | Pin to specific upstream commit, merge guide already exists |
| Taint middleware requires message intake refactor                         | Medium     | Medium | Start with web_fetch + email_read only, expand later        |

### Phase 1: Security Critical Path (Week 3-6) — "Close the CRITICALs"

**Objective:** Get from 6.5/10 to 7.5/10. Reach pilot-customer readiness.

| WK  | Task                                       | Owner    | Deliverable                      | DoD                                                           |
| --- | ------------------------------------------ | -------- | -------------------------------- | ------------------------------------------------------------- |
| 3   | Eliminate `elevated=true` bypass           | Security | ClawGuard override for elevation | `elevated=true` still requires HITL for CRITICAL tools        |
| 3   | Gateway bind fail-closed                   | Security | Error on bind failure            | Gateway refuses to start if requested bind unavailable        |
| 3-4 | Cron tool hardening (TTL, HITL, max count) | Security | Hardened cron                    | No cron creation without approval, all entries have TTL       |
| 4   | Device token TTL enforcement               | Security | Mandatory expiration             | Tokens expire after configurable period (default 90d)         |
| 4   | Egress guard IP blocking + DNS rebinding   | Security | No IP-based bypass               | Direct IP requests blocked, private ranges blocked            |
| 5   | Blocklist encoding bypass hardening        | Security | Extended blocklist               | Hex escapes, variable expansion, unicode normalization caught |
| 5   | Auth token entropy validation              | Security | Entropy check                    | Low-entropy tokens rejected at config time                    |
| 6   | Security regression test suite             | QA       | Automated attack tests           | CI runs blocklist bypasses, elevation attacks, egress evasion |

**In Parallel — Workstream 2: Core Business Skills**

| WK  | Task                                                                  | Owner   | Deliverable                               |
| --- | --------------------------------------------------------------------- | ------- | ----------------------------------------- |
| 3-4 | E-Mail-Manager skill (Gmail/IMAP read, categorize, summarize, draft)  | Product | Working E-Mail skill on dogfood instance  |
| 3-4 | Kalender-Koordinator skill (Google/CalDAV read, create, modify)       | Product | Working Calendar skill                    |
| 5-6 | Tägliches Morgen-Briefing skill (weather, calendar, top emails, news) | Product | Daily briefing running on schedule        |
| 5-6 | Content-Pipeline skill (LinkedIn posts, blog drafts)                  | Product | Content generation with approval workflow |

**In Parallel — Workstream 4: Infrastructure**

| WK  | Task                                        | Owner  | Deliverable               |
| --- | ------------------------------------------- | ------ | ------------------------- |
| 3   | Hetzner VPS provisioning + Ansible playbook | DevOps | Reproducible deployment   |
| 3-4 | Tailscale mesh setup + ACL configuration    | DevOps | Zero-public-port access   |
| 4   | Docker isolation + resource limits          | DevOps | Container hardened        |
| 5   | LiteLLM proxy setup (credential brokering)  | DevOps | Agent never sees API keys |
| 6   | Monitoring stack (ClawMetry or equivalent)  | DevOps | Health + cost dashboards  |

**Milestone: PILOT-READY (End of Week 6)**

Gate review checklist:

- [ ] Security score verified at 7.5/10 by independent assessment
- [ ] All pilot gate criteria pass
- [ ] 4 core skills functional (E-Mail, Kalender, Briefing, Content)
- [ ] Infrastructure deployed and hardened
- [ ] Pricing page and terms of service ready

### Phase 2: Pilot & Iterate (Month 2-3) — "First Customers"

**Objective:** Onboard 3-5 Starter-tier pilot customers. Validate product-market fit. Build toward 8.0/10.

| Month | Task                                                    | Owner         | Deliverable                         |
| ----- | ------------------------------------------------------- | ------------- | ----------------------------------- |
| 2     | Onboard 3-5 pilot customers (Starter tier, 149 EUR)     | Sales/Product | Paying customers using the system   |
| 2     | Context-Taint-Tracker persistence layer                 | Security      | SQLite-backed taint + anomaly state |
| 2     | Approval gate persistence                               | Security      | Pending approvals survive restart   |
| 2     | Config file loading (`clawguard.json5`)                 | Security      | Per-customer configuration          |
| 2     | Compliance Logger MVP (structured decision protocols)   | Compliance    | EU AI Act-ready log format          |
| 2     | Transparenz-Middleware (AI disclosure on first message) | Compliance    | Automatic disclaimer per channel    |
| 2-3   | Outreach-Engine with templates + approval workflow      | Product       | Lead generation skill               |
| 2-3   | CRM-Light (structured contact DB maintained by agent)   | Product       | Contact management                  |
| 3     | Angebotserstellung (branded PDF generation)             | Product       | Quote generation skill              |
| 3     | Wettbewerbs-Monitor (weekly competitor reports)         | Product       | Monitoring skill                    |
| 3     | Admin notification channel for anomaly events           | Security      | Real-time alerts to admin           |
| 3     | PII pattern expansion (international formats)           | Security      | Broader PII coverage                |

**Milestone: PMF-VALIDATED (End of Month 3)**

### Phase 3: Enterprise Readiness (Month 4-6) — "Scale & Harden"

**Objective:** Reach 8.5/10 security score. Launch Professional and Enterprise tiers.

| Month | Task                                                     | Owner      | Deliverable                                 |
| ----- | -------------------------------------------------------- | ---------- | ------------------------------------------- |
| 4     | Plugin process isolation (subprocess model)              | Security   | Sandboxed plugin execution                  |
| 4     | Credential encryption at rest (OS keychain integration)  | Security   | Encrypted credential store                  |
| 4     | Browser tool URL allowlist                               | Security   | Default-deny browser navigation             |
| 4     | Plugin scanner enforcement (block, not warn)             | Security   | Malicious plugins blocked                   |
| 4-5   | Banking integration (Read-Only via PSD2: Qonto, Kontist) | Product    | Account balance + transactions              |
| 4-5   | Buchhaltung (sevDesk/lexoffice integration)              | Product    | Invoice categorization + booking            |
| 5     | DATEV Integration MVP                                    | Product    | DATEV Unternehmen Online connection         |
| 5     | Compliance Dashboard Web-UI                              | Compliance | Searchable audit logs, retention management |
| 5-6   | Rechnungseingang OCR + categorization                    | Product    | Invoice processing skill                    |
| 5-6   | Adaptive Skill Learning Engine                           | Product    | Agent creates/adapts skills via chat        |
| 6     | External security review (focused assessment)            | Security   | Third-party validation                      |

**Milestone: ENTERPRISE-READY (End of Month 6)**

### Phase 4-5: Advanced Features (Month 7-12+)

- Banking write operations (with HITL security gate)
- DATEV Premium + ELSTER integration
- Voice integration (ElevenLabs)
- ML-based NER for PII (replacing pure regex)
- Proaktive Assistenz (domain expiry, payment reminders, calendar optimization)
- Multi-Entity-Management (Privat vs. Geschäft)
- Branchenspezifische Module (Handwerk, IT, Maschinenbau)
- SOC 2 Type I preparation
- Security score target: 9.0-9.5/10

### Risk Register

| #   | Risk                                                   | Likelihood | Impact | Mitigation                                                                                       |
| --- | ------------------------------------------------------ | ---------- | ------ | ------------------------------------------------------------------------------------------------ |
| R1  | Upstream OpenClaw release breaks ClawGuard hooks       | High       | High   | Pin upstream version, maintain merge guide, run upstream test suite against fork before updating |
| R2  | EU AI Act interpretation changes before August 2026    | Medium     | High   | Monitor BNetzA/BfDI guidance, design for configurability                                         |
| R3  | Plugin sandbox introduces performance regression       | Medium     | Medium | Benchmark before/after, offer "trusted plugin" fast-path for audited plugins                     |
| R4  | Pilot customers churn due to limited skill set         | Medium     | High   | Prioritize high-value skills (E-Mail, Kalender) first, fast iteration on feedback                |
| R5  | Single security engineer becomes bottleneck            | High       | High   | Document everything, cross-train, consider second hire at Month 3                                |
| R6  | Prompt injection defeats ClawGuard despite mitigations | High       | High   | Defense-in-depth (5 layers), accept residual risk, HITL as ultimate backstop                     |

### KPI Dashboard

| KPI                 | Target (Month 3) | Target (Month 6) | Target (Month 12) |
| ------------------- | ---------------- | ---------------- | ----------------- |
| Security Score      | 8.0/10           | 8.5/10           | 9.0/10            |
| Paying Customers    | 5                | 20               | 75                |
| MRR                 | 745 EUR          | 6,000 EUR        | 30,000 EUR        |
| Security Incidents  | 0                | 0                | 0                 |
| Skills Available    | 6                | 15               | 30+               |
| Audit Log Integrity | 100%             | 100%             | 100%              |
| Uptime              | 99%              | 99.5%            | 99.9%             |

---

<a id="adaptive-skill-learning"></a>

## Addendum: Adaptive Skill Learning via Chat

### The Requirement

> "I want the agents to be able to learn, create and adapt new skills just by chatting with him."

This is a **strategically important differentiator** — and a **security minefield**. It needs careful design.

### Three Levels of Adaptive Learning

**Level 1: Workflow Memory (Low Risk, Week 3-4)**

- Agent remembers multi-step procedures as structured workflows in memory
- "When I say X, do Y then Z" -> stored as a named workflow
- No code generation, no new tool calls — just sequencing existing capabilities
- **Security impact:** Minimal. Uses existing tools within existing permissions.

**Level 2: Parameterized Skill Templates (Medium Risk, Month 3-4)**

- Pre-built skill shells that the agent configures via conversation
- Example: "Monitor skill" template -> user specifies: target, frequency, output channel
- Agent fills in parameters, doesn't write code
- **Security impact:** Moderate. Templates are pre-audited. Parameters need validation.

**Level 3: Generative Skill Creation (High Risk, Month 5-6)**

- Agent generates TypeScript skill code from conversational requirements
- Generated code runs through: (1) static analysis, (2) sandbox test execution, (3) HITL review with diff view, (4) ClawGuard security scan
- **Security impact:** High. Generative skills MUST run in process isolation. Plugin sandboxing is a prerequisite.

### Security Guardrails

| Guardrail                 | Level 1                  | Level 2                           | Level 3                          |
| ------------------------- | ------------------------ | --------------------------------- | -------------------------------- |
| HITL approval to activate | No (just memory)         | Yes (parameter review)            | Yes (code review + test results) |
| Runs in sandbox           | N/A                      | No (templates pre-audited)        | **Mandatory**                    |
| Can access external APIs  | Via existing tools only  | Via template-defined integrations | Only allowlisted APIs            |
| Audit logged              | Yes (workflow execution) | Yes (parameter changes)           | Yes (full code + execution)      |
| Max complexity            | 10-step workflows        | Single-purpose templates          | 500 LOC limit                    |

### Recommended Rollout

| Phase   | Level                             | Timeline  | Prerequisite            |
| ------- | --------------------------------- | --------- | ----------------------- |
| Phase 1 | Level 1 (Workflow Memory)         | Week 3-4  | Audit logger wired      |
| Phase 2 | Level 2 (Parameterized Templates) | Month 3-4 | HITL approval working   |
| Phase 3 | Level 3 (Generative Skills)       | Month 5-6 | Plugin sandbox complete |

---

<a id="recommendations"></a>

## Summary of Recommendations

1. **The current score is 5.8/10** (post singleton/performance fixes). The gap to "fully wired" is integration work, not greenfield development — the security logic is already built and tested.

2. **After full wiring, realistic score is 6.5-7.0/10.** The `elevated=true` bypass caps the score. Until that's addressed, no honest assessment can exceed 7.0.

3. **Reaching 9.0/10 requires ~4-5 months of focused work**, with plugin process isolation being the single hardest engineering task.

4. **Ship Starter tier at 7.5/10** (after ~6 weeks), but gate Enterprise at 8.5/10 (after ~6 months). Start skill development in parallel — the security layer and the business skills are independent workstreams until deployment.

5. **Adaptive skill learning is a killer feature** — start with low-risk workflow memory immediately, gate generative skills on the plugin sandbox completion.

6. **The EU AI Act deadline (August 2026) is real.** The compliance layer (Month 2-3) must not slip.

### Immediate Next Steps (Priority Order)

1. Wire the approval hook into the tool pipeline (HIGH priority)
2. Wire the PII middleware into message processing (MEDIUM priority)
3. Wire the audit logger into tool-call and session events (MEDIUM priority)
4. Wire the egress logger into fetch-guard (LOW effort, quick win)
5. Wire the taint middleware with source tagging (MEDIUM priority)
6. Add IP-address blocking to egress guard (HIGH priority)
7. Address `elevated=true` bypass (CRITICAL)

---

_Analysis prepared for elevenworks — Boutique AI & Web Agency_
_Contact: Noah Kellner_
