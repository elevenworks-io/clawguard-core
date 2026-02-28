# ClawGuard — Strategic Security Analysis & Project Roadmap

**Analyst:** Claude (Opus 4.6)
**Date:** 2026-02-28
**Inputs:** CLAWGUARD_REVIEW.md, OpenClaw codebase analysis, Concept Paper v0.1, SECURITY.md
**Classification:** Internal — elevenworks

---

## Table of Contents

1. [Q1: Wiring the Unwired Libraries — Effort & True Security Score](#q1)
2. [Q2: Path to Security Score 9.0–9.5/10](#q2)
3. [Q3: Minimum Viable Security Score Before Feature Development](#q3)
4. [Q4: Professional PM Roadmap](#q4)
5. [Addendum: Adaptive Skill Learning via Chat](#addendum)

---

<a id="q1"></a>

## Q1: What Would It Take to Wire the Unwired Libraries, and Is 7.5/10 Realistic?

### Current State: The "Alarm Not Plugged In" Problem

The CLAWGUARD_REVIEW.md identifies a **5.5/10 current score** (vs. 3.5/10 vanilla OpenClaw). Five major security libraries exist as working, tested code but are **never called from the production pipeline**:

| Library                                        | What It Does                                            | What's Missing for Wiring                                                                                                                                                                                                  |
| ---------------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Approval Hook** (`createApprovalHook`)       | HITL gate for HIGH/CRITICAL tools with HMAC tokens      | Needs `sendChallenge` callback wired into each messaging channel (Telegram, WhatsApp, Slack, etc.), a channel-agnostic dispatcher, and response listener integration in the message pipeline                               |
| **PII Middleware** (`createPiiMiddleware`)     | Detects/redacts German PII (IBAN, phone, Steuer-ID)     | Needs insertion into both the inbound message pipeline and the outbound tool-parameter pipeline. Requires a decision point: redact-before-LLM or redact-before-storage                                                     |
| **Taint Middleware** (`createTaintMiddleware`) | Tags content with trust levels (TRUSTED/SEMI/UNTRUSTED) | Needs every content source (user message, web_fetch, email_read, file_read, skill output) to call the taint registry at ingestion time. Requires refactoring the message intake to pass source metadata                    |
| **Audit Logger** (`createAuditLogger`)         | SHA-256 hash-chain tamper-evident log                   | Needs a singleton instance created at gateway startup, then called from: tool-call hooks (before + after), session events, auth events, anomaly events. The `tool-audit-hook.ts` concept file exists but is never imported |
| **Egress Logger** (`createEgressLogger`)       | PII-aware request logging                               | Needs integration into the egress guard's allow/block path in `fetch-guard.ts` — a ~5-line change per path                                                                                                                 |

Additionally, the **Anomaly Monitor** is _partially_ wired but broken: `createAnomalyMonitor()` creates a new instance per hook invocation, meaning the event buffer and session profile reset on every tool call. This needs a **module-level singleton** or dependency injection via `createDefaultDeps`.

### Realistic Effort Estimate

| Task                                            | Complexity                              | Effort          | Risk                            |
| ----------------------------------------------- | --------------------------------------- | --------------- | ------------------------------- |
| Wire Approval Hook + channel dispatcher         | High — touches every channel adapter    | 3–5 days        | Medium (channel diversity)      |
| Wire PII Middleware into message pipeline       | Medium — two insertion points           | 1–2 days        | Low                             |
| Wire Taint Middleware with source tagging       | High — requires message intake refactor | 3–4 days        | Medium (upstream compatibility) |
| Wire Audit Logger as gateway singleton          | Medium — lifecycle management           | 2–3 days        | Low                             |
| Wire Egress Logger into fetch-guard             | Low — small code change                 | 0.5 days        | Low                             |
| Fix Anomaly Monitor singleton                   | Low — memoization pattern               | 0.5 days        | Low                             |
| Integration testing across all wired components | High — cross-cutting                    | 3–5 days        | Medium                          |
| **Total**                                       |                                         | **~13–20 days** |                                 |

### Is 7.5/10 Realistic After Full Wiring?

**No. The 7.5/10 score in the review is optimistic.** Here's why:

The review's scoring methodology evaluates 8 dimensions, but the composite score calculation implicitly assumes the **8 unaddressed CRITICAL/HIGH findings** from the security audit are acceptable risks. They are not:

| Unaddressed Finding                             | Severity | Impact on Score                                                                                                                                                                                                                                                                                                 |
| ----------------------------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`elevated=true` bypasses ALL controls** (T-1) | CRITICAL | This is a complete security bypass. When `elevated=true` + `defaultLevel="full"`, `ask` is set to `"off"` in `bash-tools.exec.ts:326-329`. The blocklist, approval gate, anomaly detection — everything — is skipped. A single prompt injection that triggers elevated mode defeats the entire ClawGuard stack. |
| **Cron tool persistent backdoors** (T-3)        | CRITICAL | A compromised agent can schedule recurring commands that survive restarts. No expiration, no cleanup.                                                                                                                                                                                                           |
| **Plugin in-process execution** (PL-1)          | CRITICAL | `plugins/loader.ts` uses Jiti to execute plugins directly in the gateway process. Full access to Node.js APIs, filesystem, env vars, network. `skill-policy.ts` only checks source = "local" — it doesn't sandbox execution.                                                                                    |
| **Plugin scanner warn-only** (PL-2)             | CRITICAL | Suspicious code patterns generate warnings but don't block loading.                                                                                                                                                                                                                                             |
| **Plaintext credentials** (F-1)                 | HIGH     | `~/.openclaw/credentials/` stores tokens/passwords without encryption at rest.                                                                                                                                                                                                                                  |
| **No device token TTL** (H-4)                   | HIGH     | Compromised device tokens grant indefinite access.                                                                                                                                                                                                                                                              |
| **No browser URL allowlist** (T-5)              | HIGH     | Browser tool can navigate to any URL including internal services (SSRF vector).                                                                                                                                                                                                                                 |
| **Gateway bind silent fallback** (N-13)         | HIGH     | `gateway/net.ts:221-271` — when loopback bind fails, silently falls back to `0.0.0.0`. Admin thinks gateway is local-only; it's actually internet-facing.                                                                                                                                                       |

**Adjusted realistic score after full wiring: 6.5–7.0/10**

The `elevated=true` bypass alone caps the score. It's an architectural "god mode" that makes every other security layer theoretically bypassable. Until that's addressed, no honest assessment can exceed 7.0.

### What "Fully Wired" Actually Gets You

After ~15 working days of wiring work, you would have:

- Human-in-the-loop approval for dangerous tool calls (real enforcement, not just classification)
- PII detection/redaction in the live pipeline (German-focused, regex-based — good but not perfect)
- Trust propagation so the system treats web-fetched content differently from user messages
- Cryptographic audit trail of all agent actions
- Logged egress requests (not just blocked ones)
- Persistent anomaly detection across tool calls within a session

This is genuinely valuable. It moves ClawGuard from "security theater with good libraries" to "defense-in-depth with known, documented gaps."

---

<a id="q2"></a>

## Q2: What Would It Take to Reach 9.0–9.5/10?

A score of 9.0+ means: **an informed security professional would approve this for production use with regulated data, with only minor reservations.** That requires addressing every CRITICAL finding and most HIGH findings, plus adding capabilities that don't exist yet.

### Tier 1: Close the CRITICAL Gaps (7.0 → 8.0)

| Action                               | What It Means Concretely                                                                                                                                                                                                                                                                               | Effort     |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------- |
| **Eliminate `elevated=true` bypass** | Remove the `bypassApprovals` code path entirely, or: (a) require HITL confirmation even in elevated mode, (b) add a separate `clawguard.elevated.override=false` config that ClawGuard enforces regardless of upstream elevation, (c) log all elevated calls to the audit trail with CRITICAL severity | 2–3 days   |
| **Cron tool hardening**              | Add: max job count per agent, mandatory TTL on all cron entries, HITL approval for cron creation, audit logging of cron mutations, no shell expansion in cron commands                                                                                                                                 | 3–5 days   |
| **Plugin process isolation**         | Replace Jiti in-process loading with a subprocess model (child_process/worker_threads). Plugin runs in a separate Node.js process with: restricted filesystem (chroot/namespace), no access to gateway env vars, communication only via structured IPC. This is the single hardest engineering task.   | 10–15 days |
| **Plugin scanner enforcement**       | Change from warn-only to block-on-suspicious. Add: severity levels for scan findings, configurable policy (block/warn/allow per severity), mandatory review for new plugin installations                                                                                                               | 2–3 days   |

### Tier 2: Close the HIGH Gaps (8.0 → 8.5)

| Action                            | What It Means Concretely                                                                                                                                                                                 | Effort   |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| **Credential encryption at rest** | Encrypt `~/.openclaw/credentials/` using a master key derived from OS keychain (macOS Keychain, Linux Secret Service/libsecret). Fallback: passphrase-derived key with PBKDF2/Argon2.                    | 5–7 days |
| **Device token TTL enforcement**  | Mandatory expiration (configurable, default 90 days). Automatic rotation workflow. Revocation propagation.                                                                                               | 2–3 days |
| **Browser tool URL allowlist**    | Default-deny URL policy for browser navigation. Category-based allowlist (like egress guard). Block RFC1918/link-local ranges.                                                                           | 2–3 days |
| **Gateway bind: fail-closed**     | Change `gateway/net.ts` fallback behavior: if requested bind fails, **throw an error and refuse to start** instead of silently binding to `0.0.0.0`. This is a one-day fix with massive security impact. | 1 day    |
| **Egress guard IP blocking**      | Block direct IP-based requests. Resolve hostnames and validate against private ranges. Add DNS rebinding protection.                                                                                     | 2–3 days |

### Tier 3: Add Missing Enterprise Capabilities (8.5 → 9.0)

| Action                                   | What It Means Concretely                                                                                                                                 | Effort    |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| **Persistence layer for security state** | Approval gate, taint registry, anomaly state → persist to SQLite or similar. Survive process restarts.                                                   | 5–7 days  |
| **Auth token entropy validation**        | Reject low-entropy tokens (not just length). Use zxcvbn or similar entropy estimator.                                                                    | 1 day     |
| **Blocklist encoding bypass hardening**  | Add: hex escape detection (`$'\x72\x6d'`), variable expansion detection (`${cmd}`), unicode normalization, base64 nested decoding                        | 2–3 days  |
| **PII: ML-based NER**                    | Supplement regex PII detection with a lightweight NER model (e.g., spaCy German model or Compromise.js). Reduces false positives/negatives dramatically. | 5–7 days  |
| **Compliance reporting engine**          | Generate EU AI Act-ready reports from audit logs: decision protocols, PII handling reports, retention compliance, human oversight documentation.         | 7–10 days |
| **Runtime config loading**               | Load ClawGuard config from `clawguard.json5` (not just programmatic). Enable per-customer configuration.                                                 | 2–3 days  |
| **Admin notification channel**           | Anomaly events, CRITICAL tool attempts, PII detections → push to a dedicated admin Telegram/Slack channel.                                               | 3–5 days  |

### Tier 4: Polish to 9.5 (9.0 → 9.5)

| Action                                                                                                   | Effort                  |
| -------------------------------------------------------------------------------------------------------- | ----------------------- |
| External penetration test by qualified firm (e.g., Dvuln, who already does OpenClaw security)            | 2–4 weeks + remediation |
| SOC 2 Type I or ISO 27001 preparation (documentation, controls, evidence)                                | 2–3 months              |
| Formal threat model documentation (STRIDE/PASTA)                                                         | 1–2 weeks               |
| Automated security regression tests in CI (blocklist bypass attempts, elevation attacks, egress evasion) | 1–2 weeks               |
| Red team exercise: prompt injection campaigns against the full ClawGuard stack                           | 1–2 weeks               |

### Total Effort Estimate: Current State → 9.0/10

| Phase                           | Effort                  | Cumulative Score |
| ------------------------------- | ----------------------- | ---------------- |
| Wire existing libraries (Q1)    | ~15 days                | 6.5–7.0          |
| Tier 1: CRITICAL gaps           | ~20–25 days             | 7.5–8.0          |
| Tier 2: HIGH gaps               | ~12–17 days             | 8.0–8.5          |
| Tier 3: Enterprise capabilities | ~25–35 days             | 8.5–9.0          |
| **Total to 9.0**                | **~72–92 working days** | **9.0/10**       |
| Tier 4: Polish to 9.5           | +2–4 months             | 9.0–9.5          |

**Realistically: 4–5 months of focused security engineering to reach 9.0/10, assuming one senior security-focused developer.**

---

<a id="q3"></a>

## Q3: What Minimum Security Score Is Needed Before Adding Features?

### The Short Answer: **7.5/10 — But It's Not Just a Number**

### The Reasoning

There are three thresholds that matter, and they correspond to different risk profiles:

#### Threshold 1: **6.5/10 — Internal Use Only (Dogfooding)**

This is where you are after wiring the existing libraries + fixing the anomaly singleton. At this level:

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

**Why 7.5 and not 8.0:** Your concept paper positions the Starter tier as "1 channel, basic skills." The blast radius is limited. A security incident at this tier is embarrassing but not catastrophic. The customers you're targeting (Solopreneure, Freelancer) have a higher risk tolerance than Enterprise.

#### Threshold 3: **8.5/10 — Enterprise / Regulated Data**

This requires: everything in 7.5 **plus** plugin sandboxing, credential encryption, browser allowlisting, compliance reporting, and persistence layer. At this level:

- Professional and Enterprise tiers are viable
- Banking integration (read-only) is acceptable
- DATEV integration is acceptable
- EU AI Act compliance claims are defensible

**Why 8.5 and not 9.0:** Perfect is the enemy of shipped. At 8.5, you have defense-in-depth across all layers, all CRITICAL and HIGH findings addressed, persistence for security state, and a compliance reporting engine. The remaining gap to 9.0 is polish (NER-based PII, external pentest, formal threat model) — important but not blocking.

### The Gate Criteria (Not Just a Score)

A number alone is insufficient. Here are the **concrete gate criteria** before each phase:

#### Gate for Pilot Customers (must ALL be true):

- [ ] All 5 unwired libraries are integrated into the production pipeline
- [ ] `elevated=true` bypass is eliminated or gated by HITL
- [ ] Gateway bind fails closed (no silent `0.0.0.0` fallback)
- [ ] Cron tool has TTL + HITL approval for creation
- [ ] Device tokens have mandatory expiration
- [ ] Audit logger produces verifiable hash-chain logs
- [ ] Anomaly monitor persists state across tool calls
- [ ] Integration test suite passes (9+ cross-module E2E flows)
- [ ] `openclaw security audit --deep` returns zero CRITICAL findings

#### Gate for Enterprise Customers (must ALL be true):

- [ ] All pilot gates pass
- [ ] Plugin execution is process-isolated
- [ ] Credentials are encrypted at rest
- [ ] Browser tool has URL allowlist
- [ ] Compliance reports can be generated from audit logs
- [ ] PII detection covers all DSGVO-relevant categories
- [ ] External security assessment completed (doesn't have to be full pentest — could be a focused review by a qualified consultant)

### Recommendation

**Start building business skills in parallel with security hardening, but don't ship to customers until 7.5.** The business skills (E-Mail-Manager, Kalender, Briefing) don't need the security layer to be _developed_ — they need it to be _deployed_. Use the 4–6 weeks of security wiring time to also build the Phase 1 skills on your internal dogfood instance.

---

<a id="q4"></a>

## Q4: Professional PM Roadmap

### Methodology

This roadmap follows **SAFe-lite** principles (without the overhead): time-boxed iterations, milestone-gated phase transitions, explicit Definition of Done, risk registers, and dependency tracking. It integrates the Concept Paper's 5-phase plan with the security reality from Q1–Q3.

### Program Structure

```
PROGRAM: ClawGuard Managed Secure AI Agent Platform
├── Workstream 1: Security Hardening (blocking)
├── Workstream 2: Business Skills (parallel where possible)
├── Workstream 3: Compliance Layer (starts Month 2)
├── Workstream 4: Infrastructure & DevOps
└── Workstream 5: Adaptive Skill Learning (new — see Addendum)
```

### Phase 0: Foundation Sprint (Week 1–2) — "Wire & Harden"

**Objective:** Get from 5.5/10 to 6.5/10. Make ClawGuard actually enforce what it claims.

| WK  | Task                                                       | Owner    | Deliverable                         | DoD                                                             |
| --- | ---------------------------------------------------------- | -------- | ----------------------------------- | --------------------------------------------------------------- |
| 1   | Wire Approval Hook into tool pipeline + channel dispatcher | Security | HITL working on Telegram + WhatsApp | HIGH/CRITICAL tools show approval prompt, deny without response |
| 1   | Fix Anomaly Monitor singleton                              | Security | Module-level singleton              | State persists across tool calls within session                 |
| 1   | Wire Egress Logger into fetch-guard                        | Security | Logged egress requests              | Every allowed/blocked request has an audit entry                |
| 1   | Wire Audit Logger as gateway singleton                     | Security | Hash-chain log file active          | `verifyHashChain()` passes on production logs                   |
| 2   | Wire PII Middleware into message + tool pipeline           | Security | PII redacted before storage         | German IBAN, phone, Steuer-ID redacted in logs                  |
| 2   | Wire Taint Middleware with source tagging                  | Security | Trust labels on all content         | web_fetch output tagged UNTRUSTED, escalation working           |
| 2   | Integration testing                                        | QA       | 15+ E2E test scenarios              | All cross-module flows pass                                     |

**Exit Criteria:** Internal dogfood instance running with all libraries wired. Score: 6.5/10.

**Risks:**
| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Channel dispatcher complexity (each channel has different message format) | High | Medium | Start with Telegram only, add channels incrementally |
| Upstream OpenClaw release breaks ClawGuard hooks | Medium | High | Pin to specific upstream commit, merge guide already exists |
| Taint middleware requires message intake refactor | Medium | Medium | Start with web_fetch + email_read only, expand later |

---

### Phase 1: Security Critical Path (Week 3–6) — "Close the CRITICALs"

**Objective:** Get from 6.5/10 to 7.5/10. Reach pilot-customer readiness.

| WK  | Task                                       | Owner    | Deliverable                      | DoD                                                           |
| --- | ------------------------------------------ | -------- | -------------------------------- | ------------------------------------------------------------- |
| 3   | Eliminate `elevated=true` bypass           | Security | ClawGuard override for elevation | `elevated=true` still requires HITL for CRITICAL tools        |
| 3   | Gateway bind fail-closed                   | Security | Error on bind failure            | Gateway refuses to start if requested bind unavailable        |
| 3–4 | Cron tool hardening (TTL, HITL, max count) | Security | Hardened cron                    | No cron creation without approval, all entries have TTL       |
| 4   | Device token TTL enforcement               | Security | Mandatory expiration             | Tokens expire after configurable period (default 90d)         |
| 4   | Egress guard IP blocking + DNS rebinding   | Security | No IP-based bypass               | Direct IP requests blocked, private ranges blocked            |
| 5   | Blocklist encoding bypass hardening        | Security | Extended blocklist               | Hex escapes, variable expansion, unicode normalization caught |
| 5   | Auth token entropy validation              | Security | Entropy check                    | Low-entropy tokens rejected at config time                    |
| 6   | Security regression test suite             | QA       | Automated attack tests           | CI runs blocklist bypasses, elevation attacks, egress evasion |

**In Parallel — Workstream 2: Core Business Skills**

| WK  | Task                                                                  | Owner   | Deliverable                               |
| --- | --------------------------------------------------------------------- | ------- | ----------------------------------------- |
| 3–4 | E-Mail-Manager skill (Gmail/IMAP read, categorize, summarize, draft)  | Product | Working E-Mail skill on dogfood instance  |
| 3–4 | Kalender-Koordinator skill (Google/CalDAV read, create, modify)       | Product | Working Calendar skill                    |
| 5–6 | Tägliches Morgen-Briefing skill (weather, calendar, top emails, news) | Product | Daily briefing running on schedule        |
| 5–6 | Content-Pipeline skill (LinkedIn posts, blog drafts)                  | Product | Content generation with approval workflow |

**In Parallel — Workstream 4: Infrastructure**

| WK  | Task                                        | Owner  | Deliverable               |
| --- | ------------------------------------------- | ------ | ------------------------- |
| 3   | Hetzner VPS provisioning + Ansible playbook | DevOps | Reproducible deployment   |
| 3–4 | Tailscale mesh setup + ACL configuration    | DevOps | Zero-public-port access   |
| 4   | Docker isolation + resource limits          | DevOps | Container hardened        |
| 5   | LiteLLM proxy setup (credential brokering)  | DevOps | Agent never sees API keys |
| 6   | Monitoring stack (ClawMetry or equivalent)  | DevOps | Health + cost dashboards  |

**Milestone: PILOT-READY (End of Week 6)**

Gate review checklist:

- [ ] Security score verified at 7.5/10 by independent assessment
- [ ] All pilot gate criteria from Q3 pass
- [ ] 4 core skills functional (E-Mail, Kalender, Briefing, Content)
- [ ] Infrastructure deployed and hardened
- [ ] Pricing page and terms of service ready
- [ ] `openclaw security audit --deep` returns zero CRITICAL

---

### Phase 2: Pilot & Iterate (Month 2–3) — "First Customers"

**Objective:** Onboard 3–5 Starter-tier pilot customers. Validate product-market fit. Build toward 8.0/10.

| Month | Task                                                    | Owner         | Deliverable                         |
| ----- | ------------------------------------------------------- | ------------- | ----------------------------------- |
| 2     | Onboard 3–5 pilot customers (Starter tier, 149 EUR)     | Sales/Product | Paying customers using the system   |
| 2     | Context-Taint-Tracker persistence layer                 | Security      | SQLite-backed taint + anomaly state |
| 2     | Approval gate persistence                               | Security      | Pending approvals survive restart   |
| 2     | Config file loading (`clawguard.json5`)                 | Security      | Per-customer configuration          |
| 2     | Compliance Logger MVP (structured decision protocols)   | Compliance    | EU AI Act-ready log format          |
| 2     | Transparenz-Middleware (AI disclosure on first message) | Compliance    | Automatic disclaimer per channel    |
| 2–3   | Outreach-Engine with templates + approval workflow      | Product       | Lead generation skill               |
| 2–3   | CRM-Light (structured contact DB maintained by agent)   | Product       | Contact management                  |
| 3     | Angebotserstellung (branded PDF generation)             | Product       | Quote generation skill              |
| 3     | Wettbewerbs-Monitor (weekly competitor reports)         | Product       | Monitoring skill                    |
| 3     | Admin notification channel for anomaly events           | Security      | Real-time alerts to admin           |
| 3     | PII pattern expansion (international formats)           | Security      | Broader PII coverage                |

**Milestone: PMF-VALIDATED (End of Month 3)**

Gate review:

- [ ] 3+ paying customers retained past first month
- [ ] NPS > 30 from pilot customers
- [ ] Zero security incidents
- [ ] Compliance Logger producing structured output
- [ ] Security score at 8.0/10

---

### Phase 3: Enterprise Readiness (Month 4–6) — "Scale & Harden"

**Objective:** Reach 8.5/10 security score. Launch Professional and Enterprise tiers.

| Month | Task                                                     | Owner      | Deliverable                                 |
| ----- | -------------------------------------------------------- | ---------- | ------------------------------------------- |
| 4     | Plugin process isolation (subprocess model)              | Security   | Sandboxed plugin execution                  |
| 4     | Credential encryption at rest (OS keychain integration)  | Security   | Encrypted credential store                  |
| 4     | Browser tool URL allowlist                               | Security   | Default-deny browser navigation             |
| 4     | Plugin scanner enforcement (block, not warn)             | Security   | Malicious plugins blocked                   |
| 4–5   | Banking integration (Read-Only via PSD2: Qonto, Kontist) | Product    | Account balance + transactions              |
| 4–5   | Buchhaltung (sevDesk/lexoffice integration)              | Product    | Invoice categorization + booking            |
| 5     | DATEV Integration MVP                                    | Product    | DATEV Unternehmen Online connection         |
| 5     | Compliance Dashboard Web-UI                              | Compliance | Searchable audit logs, retention management |
| 5     | Report generator for Aufsichtsbehörden                   | Compliance | Exportable compliance reports               |
| 5–6   | Rechnungseingang OCR + categorization                    | Product    | Invoice processing skill                    |
| 5–6   | Adaptive Skill Learning Engine (see Addendum)            | Product    | Agent creates/adapts skills via chat        |
| 6     | External security review (focused assessment)            | Security   | Third-party validation                      |

**Milestone: ENTERPRISE-READY (End of Month 6)**

Gate review:

- [ ] Security score verified at 8.5/10
- [ ] All enterprise gate criteria from Q3 pass
- [ ] Plugin sandbox demonstrated with hostile test plugin
- [ ] Banking read-only working with security gate
- [ ] DATEV MVP validated with test Steuerberater
- [ ] Compliance dashboard functional
- [ ] External security review completed with no CRITICAL findings

---

### Phase 4: Advanced Features (Month 7–12) — "Differentiate"

| Quarter | Task                                                                          | Owner      |
| ------- | ----------------------------------------------------------------------------- | ---------- |
| Q3      | Banking write operations (with HITL security gate)                            | Product    |
| Q3      | DATEV Premium + ELSTER integration                                            | Product    |
| Q3      | Steuervorbereitung (tax prep for Steuerberater)                               | Product    |
| Q3      | Voice integration (ElevenLabs)                                                | Product    |
| Q3      | ML-based NER for PII (replacing pure regex)                                   | Security   |
| Q3      | Formal threat model (STRIDE)                                                  | Security   |
| Q4      | Proaktive Assistenz (domain expiry, payment reminders, calendar optimization) | Product    |
| Q4      | Multi-Entity-Management (Privat vs. Geschäft)                                 | Product    |
| Q4      | Branchenspezifische Module (Handwerk, IT, Maschinenbau)                       | Product    |
| Q4      | GPU-Server option with local LLMs (Hetzner)                                   | DevOps     |
| Q4      | SOC 2 Type I preparation                                                      | Compliance |
| Q4      | Security score target: 9.0/10                                                 | Security   |

---

### Phase 5: Scale (12+ Months) — "Grow"

- Sub-Agenten-Delegation (parallel task execution)
- Automated phone calls (voice agent)
- Fördermittel-Recherche-Engine (KfW, BAFA, Landesförderbanken)
- Handelsregister/Bundesanzeiger integration
- Partner network (Steuerberater, IT-Dienstleister)
- Investor/Angel evaluation
- Security score target: 9.5/10 (with external pentest + red team)

---

### Risk Register (Program-Level)

| #   | Risk                                                        | Likelihood | Impact | Mitigation                                                                                               | Owner      |
| --- | ----------------------------------------------------------- | ---------- | ------ | -------------------------------------------------------------------------------------------------------- | ---------- |
| R1  | Upstream OpenClaw release breaks ClawGuard hooks            | High       | High   | Pin upstream version, maintain merge guide, run upstream test suite against fork before updating         | Security   |
| R2  | EU AI Act interpretation changes before August 2026         | Medium     | High   | Monitor BNetzA/BfDI guidance, maintain relationship with compliance counsel, design for configurability  | Compliance |
| R3  | Plugin sandbox introduces performance regression            | Medium     | Medium | Benchmark before/after, offer "trusted plugin" fast-path for audited plugins                             | Security   |
| R4  | Pilot customers churn due to limited skill set              | Medium     | High   | Prioritize high-value skills (E-Mail, Kalender) first, fast iteration on feedback                        | Product    |
| R5  | LLM provider API changes break routing                      | Medium     | Medium | OpenRouter abstraction layer, fallback models configured, monitoring for API deprecation                 | DevOps     |
| R6  | Single security engineer becomes bottleneck                 | High       | High   | Document everything, cross-train, consider second hire at Month 3                                        | Management |
| R7  | Prompt injection defeats ClawGuard despite mitigations      | High       | High   | Defense-in-depth (5 layers), accept residual risk, document in customer terms, HITL as ultimate backstop | Security   |
| R8  | Competitor (SecureClaw/Adversa AI) launches managed service | Low        | Medium | Speed advantage, German market focus, compliance layer as differentiator                                 | Strategy   |

---

### KPI Dashboard

| KPI                         | Target (Month 3) | Target (Month 6) | Target (Month 12) |
| --------------------------- | ---------------- | ---------------- | ----------------- |
| Security Score              | 8.0/10           | 8.5/10           | 9.0/10            |
| Paying Customers            | 5                | 20               | 75                |
| MRR                         | 745 EUR          | 6,000 EUR        | 30,000 EUR        |
| Security Incidents          | 0                | 0                | 0                 |
| Customer Churn (monthly)    | < 15%            | < 10%            | < 5%              |
| Skills Available            | 6                | 15               | 30+               |
| Audit Log Integrity         | 100%             | 100%             | 100%              |
| HITL Response Time (median) | < 5 min          | < 3 min          | < 2 min           |
| Uptime                      | 99%              | 99.5%            | 99.9%             |

---

### RACI Matrix (Key Decisions)

| Decision                         | Responsible   | Accountable   | Consulted             | Informed  |
| -------------------------------- | ------------- | ------------- | --------------------- | --------- |
| Security architecture changes    | Security Lead | CTO/Noah      | External reviewer     | Team      |
| Customer onboarding (Starter)    | Product       | Noah          | Security              | Team      |
| Customer onboarding (Enterprise) | Product       | Noah          | Security + Compliance | Team      |
| Upstream version update          | Security Lead | CTO           | Product               | Team      |
| Skill deployment to production   | Product       | Security Lead | QA                    | Customers |
| Compliance claim changes         | Compliance    | Noah          | Legal counsel         | Team      |
| Pricing changes                  | Noah          | Noah          | Product               | Team      |
| Plugin allowlist changes         | Security Lead | Security Lead | Product               | Team      |

---

<a id="addendum"></a>

## Addendum: Adaptive Skill Learning via Chat

### The Requirement

> "I want the agents to be able to learn, create and adapt new skills just by chatting with him."

This is a **strategically important differentiator** — and a **security minefield**. It needs careful design.

### What This Means Technically

OpenClaw already has a skills system where TypeScript-based plugins can be loaded. The concept paper describes business skills as pre-built modules. The user's requirement goes further: the agent should be able to:

1. **Learn** new workflows from conversational instruction ("When I say 'Wochenbericht', compile this week's emails, meetings, and open tasks into a PDF")
2. **Create** new skills autonomously ("Build me a skill that monitors Handelsregister for changes to my competitors")
3. **Adapt** existing skills based on feedback ("The Briefing should also include open invoices from sevDesk")

### Implementation Architecture

```
┌─────────────────────────────────────────────────┐
│              ADAPTIVE SKILL ENGINE               │
│                                                  │
│  ┌──────────────┐  ┌──────────────────────────┐ │
│  │ Conversation │  │ Skill Template Library    │ │
│  │ Analyzer     │──│ (parametric skill shells) │ │
│  └──────┬───────┘  └──────────────────────────┘ │
│         │                                        │
│  ┌──────▼───────┐  ┌──────────────────────────┐ │
│  │ Skill        │  │ Sandbox Test Environment  │ │
│  │ Generator    │──│ (validate before deploy)  │ │
│  └──────┬───────┘  └──────────────────────────┘ │
│         │                                        │
│  ┌──────▼───────┐  ┌──────────────────────────┐ │
│  │ HITL         │  │ Skill Version Control     │ │
│  │ Review Gate  │──│ (rollback, diff, history) │ │
│  └──────┬───────┘  └──────────────────────────┘ │
│         │                                        │
│  ┌──────▼───────┐                                │
│  │ Skill        │                                │
│  │ Registry     │  (deployed, active skills)     │
│  └──────────────┘                                │
└─────────────────────────────────────────────────┘
```

### Three Levels of Adaptive Learning

**Level 1: Workflow Memory (Low Risk, Week 3–4)**

- Agent remembers multi-step procedures as structured workflows in memory
- "When I say X, do Y then Z" → stored as a named workflow in `MEMORY.md` or structured memory
- No code generation, no new tool calls — just sequencing existing capabilities
- **Security impact:** Minimal. Uses existing tools within existing permissions.

**Level 2: Parameterized Skill Templates (Medium Risk, Month 3–4)**

- Pre-built skill shells that the agent configures via conversation
- Example: "Monitor skill" template → user specifies: target (competitor URL), frequency (weekly), output (Telegram summary)
- Agent fills in parameters, doesn't write code
- **Security impact:** Moderate. Templates are pre-audited. Parameters need validation (no injection in URLs, domains, etc.).

**Level 3: Generative Skill Creation (High Risk, Month 5–6)**

- Agent generates TypeScript skill code from conversational requirements
- Generated code runs through: (1) static analysis, (2) sandbox test execution, (3) HITL review with diff view, (4) ClawGuard security scan
- **Security impact:** High. This is the plugin sandbox problem. Generative skills MUST run in process isolation. This is why plugin sandboxing (Phase 3) is a prerequisite.

### Security Guardrails for Adaptive Skills

| Guardrail                 | Level 1                       | Level 2                           | Level 3                          |
| ------------------------- | ----------------------------- | --------------------------------- | -------------------------------- |
| HITL approval to activate | No (just memory)              | Yes (parameter review)            | Yes (code review + test results) |
| Runs in sandbox           | N/A                           | No (templates pre-audited)        | **Mandatory**                    |
| Can access external APIs  | Via existing tools only       | Via template-defined integrations | Only allowlisted APIs            |
| Can modify filesystem     | No (uses existing write tool) | Template-scoped only              | Workspace-scoped only            |
| Audit logged              | Yes (workflow execution)      | Yes (parameter changes)           | Yes (full code + execution)      |
| Rollback capability       | Delete from memory            | Revert to previous config         | Full version history             |
| Max complexity            | 10-step workflows             | Single-purpose templates          | 500 LOC limit                    |

### Integration with Concept Paper

This feature should be **prominently marketed** because it addresses a key objection: "But my business is unique, a generic AI assistant won't work."

**Revised Pitch:**

> "Sie bekommen einen digitalen Assistenten, der nicht nur vorgefertigte Aufgaben beherrscht — er lernt Ihre individuellen Arbeitsabläufe durch einfache Unterhaltung. Sagen Sie ihm einmal, wie Ihr Wochenbericht aussehen soll, und er erstellt ihn ab sofort jeden Freitag automatisch."

### Recommended Rollout

| Phase   | Level                             | Timeline  | Prerequisite            |
| ------- | --------------------------------- | --------- | ----------------------- |
| Phase 1 | Level 1 (Workflow Memory)         | Week 3–4  | Audit logger wired      |
| Phase 2 | Level 2 (Parameterized Templates) | Month 3–4 | HITL approval working   |
| Phase 3 | Level 3 (Generative Skills)       | Month 5–6 | Plugin sandbox complete |

---

## Summary of Recommendations

1. **The 7.5/10 score is optimistic.** After full wiring, realistic score is 6.5–7.0. The `elevated=true` bypass is a showstopper that must be addressed to honestly claim 7.5.

2. **Reaching 9.0/10 requires ~4–5 months of focused work**, with plugin process isolation being the single hardest engineering task.

3. **Ship Starter tier at 7.5/10** (after ~6 weeks), but gate Enterprise at 8.5/10 (after ~6 months). Start skill development in parallel — the security layer and the business skills are independent workstreams until deployment.

4. **The roadmap is aggressive but achievable** with a dedicated team of 2–3 (security engineer + product developer + DevOps). The biggest risk is the single-person bottleneck on security engineering.

5. **Adaptive skill learning is a killer feature** — start with low-risk workflow memory immediately, gate generative skills on the plugin sandbox completion.

6. **The EU AI Act deadline (August 2026) is real.** The compliance layer (Month 2–3) must not slip. Start the Transparenz-Middleware and Compliance Logger MVP no later than Month 2.

---

_Analysis prepared for elevenworks — Boutique AI & Web Agency_
_Contact: Noah Kellner_
