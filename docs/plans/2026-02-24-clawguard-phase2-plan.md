# ClawGuard Phase 2 Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add cryptographic HITL tool approval, trust propagation through the pipeline, and DSGVO-compliant PII detection to ClawGuard.

**Architecture:** Three modules in `src/clawguard/` — `approval/` (HMAC token confirmation), `taint/` (trust propagation), `privacy/` (PII detection/redaction). Each module is self-contained with feature flags in the central config. Upstream gets minimal `// CLAWGUARD:` hooks. The HITL system models the existing approval pattern (`src/agents/bash-tools.exec-approval-request.ts`) but adds HMAC token validation.

**Tech Stack:** TypeScript (ESM), Vitest, Node.js 22+, pnpm, node:crypto (HMAC-SHA256)

---

## Task 1: Extend ClawGuard Config for Phase 2

**Files:**

- Modify: `src/clawguard/config.ts`
- Modify: `src/clawguard/config.test.ts`

**Step 1: Write the failing test**

Add these tests to the existing test file `src/clawguard/config.test.ts`:

```typescript
it("returns defaults for approval config", () => {
  const cfg = loadClawGuardConfig();
  expect(cfg.approval.enabled).toBe(true);
  expect(cfg.approval.ttlSeconds).toBe(300);
  expect(cfg.approval.tokenLength).toBe(6);
  expect(cfg.approval.onTimeout).toBe("reject");
  expect(cfg.approval.maxPending).toBe(10);
});

it("returns defaults for privacy config", () => {
  const cfg = loadClawGuardConfig();
  expect(cfg.privacy.enabled).toBe(true);
  expect(cfg.privacy.logDetections).toBe(true);
  expect(cfg.privacy.redactInLogs).toBe(true);
  expect(cfg.privacy.categories.IBAN).toBe("redact");
  expect(cfg.privacy.categories.EMAIL).toBe("warn");
  expect(cfg.privacy.categories.NAME).toBe("allow");
});

it("merges partial approval overrides", () => {
  const cfg = loadClawGuardConfig({
    approval: { ttlSeconds: 600 },
  });
  expect(cfg.approval.ttlSeconds).toBe(600);
  expect(cfg.approval.enabled).toBe(true);
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/config.test.ts`
Expected: FAIL — `cfg.approval` is undefined

**Step 3: Extend implementation**

In `src/clawguard/config.ts`, add the new types and extend existing types/defaults:

- Add `PiiAction` type: `"redact" | "warn" | "allow"`
- Add `ClawGuardApprovalConfig` type with: `enabled`, `ttlSeconds`, `tokenLength`, `onTimeout`, `maxPending`
- Add `ClawGuardPrivacyConfig` type with: `enabled`, `categories` (Record of PiiAction), `logDetections`, `redactInLogs`
- Add `approval` and `privacy` to `ClawGuardConfig` type
- Add defaults to `DEFAULT_CLAWGUARD_CONFIG`
- Update `loadClawGuardConfig` to merge `approval` and `privacy` (with nested `categories` merge for privacy)

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/config.test.ts`
Expected: PASS (all 7+ tests)

**Step 5: Commit**

```bash
git add src/clawguard/config.ts src/clawguard/config.test.ts
git commit -m "feat(clawguard): extend config with approval and privacy settings"
```

---

## Task 2: HMAC Token Generator

**Files:**

- Create: `src/clawguard/approval/token-generator.ts`
- Create: `src/clawguard/approval/token-generator.test.ts`

**Step 1: Write the failing test**

```typescript
// src/clawguard/approval/token-generator.test.ts
import { describe, expect, it } from "vitest";
import {
  generateApprovalToken,
  validateApprovalToken,
  createTokenSecret,
} from "./token-generator.js";

describe("HMAC Token Generator", () => {
  const secret = createTokenSecret();

  it("generates a token with CG- prefix", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(result.displayToken).toMatch(/^CG-[A-Z0-9]{6}$/);
  });

  it("generates different tokens for different tool calls", () => {
    const t1 = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    const t2 = generateApprovalToken({ secret, toolCallId: "tc-2", toolName: "exec" });
    expect(t1.displayToken).not.toBe(t2.displayToken);
  });

  it("validates a correct token", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(
      validateApprovalToken({
        displayToken: result.displayToken,
        hmac: result.hmac,
      }),
    ).toBe(true);
  });

  it("rejects a tampered token", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(
      validateApprovalToken({
        displayToken: "CG-FAKEEE",
        hmac: result.hmac,
      }),
    ).toBe(false);
  });

  it("rejects a token with wrong HMAC", () => {
    const result = generateApprovalToken({ secret, toolCallId: "tc-1", toolName: "exec" });
    expect(
      validateApprovalToken({
        displayToken: result.displayToken,
        hmac: "0".repeat(64),
      }),
    ).toBe(false);
  });

  it("createTokenSecret returns 32 bytes hex", () => {
    const s = createTokenSecret();
    expect(s).toHaveLength(64);
    expect(s).toMatch(/^[0-9a-f]{64}$/);
  });

  it("respects custom token length", () => {
    const result = generateApprovalToken({
      secret,
      toolCallId: "tc-1",
      toolName: "exec",
      tokenLength: 8,
    });
    expect(result.displayToken).toMatch(/^CG-[A-Z0-9]{8}$/);
  });
});
```

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/approval/token-generator.test.ts`
Expected: FAIL — module not found

**Step 3: Write implementation**

Create `src/clawguard/approval/token-generator.ts`:

- `createTokenSecret()` — returns `crypto.randomBytes(32).toString("hex")`
- `generateApprovalToken({ secret, toolCallId, toolName, tokenLength? })` — creates a nonce, HMACs `toolCallId:toolName:nonce`, derives a display token from HMAC bytes using a charset without ambiguous chars (no 0/O/1/I). Returns `{ displayToken: "CG-XXXXXX", hmac: string }`
- `validateApprovalToken({ displayToken, hmac })` — re-derives display chars from stored HMAC, uses `crypto.timingSafeEqual` for comparison

Charset: `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (32 chars, no confusion)

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/approval/token-generator.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/approval/token-generator.ts src/clawguard/approval/token-generator.test.ts
git commit -m "feat(clawguard): add HMAC-SHA256 approval token generator"
```

---

## Task 3: Approval Gate (Pending Store with TTL)

**Files:**

- Create: `src/clawguard/approval/approval-gate.ts`
- Create: `src/clawguard/approval/approval-gate.test.ts`

**Step 1: Write the failing test**

Test `createApprovalGate({ secret, ttlSeconds, maxPending })` with:

- `requestApproval({ toolCallId, toolName, toolParams })` — returns `{ id, displayToken, toolName, toolCallId }`
- `submitToken(displayToken)` — returns `{ approved: boolean, toolCallId?, reason? }`
- `waitForApproval(id, timeoutMs)` — returns Promise that resolves on submit or timeout
- `pendingCount()` — returns count
- `shutdown()` — cleans up

Tests to write:

1. Creates pending approval and returns challenge info
2. Resolves approval with correct token
3. Rejects wrong token
4. Enforces single-use (replay rejected)
5. Expires after TTL (use `vi.useFakeTimers()`)
6. Rejects when max pending reached
7. `waitForApproval` resolves on submit (use `setTimeout` to submit after 10ms)
8. `waitForApproval` rejects on timeout (use fake timers)

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/approval/approval-gate.test.ts`
Expected: FAIL — module not found

**Step 3: Write implementation**

Create `src/clawguard/approval/approval-gate.ts`:

- In-memory `Map<string, PendingApproval>` + `Map<displayToken, id>` index
- `requestApproval` generates token via `generateApprovalToken`, stores pending entry
- `submitToken` validates via `validateApprovalToken`, removes entry (single-use), resolves waiting promise
- `waitForApproval` returns a Promise, stores resolve callback on the pending entry, sets up timeout timer with `.unref()`
- Cleanup interval (1s) expires old entries
- `shutdown` clears interval, resolves all pending as denied

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/approval/approval-gate.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/approval/approval-gate.ts src/clawguard/approval/approval-gate.test.ts
git commit -m "feat(clawguard): add approval gate with TTL, single-use, and async wait"
```

---

## Task 4: Approval Challenge Formatter

**Files:**

- Create: `src/clawguard/approval/challenge-formatter.ts`
- Create: `src/clawguard/approval/challenge-formatter.test.ts`

**Step 1: Write the failing test**

Test two functions:

- `formatApprovalChallenge({ toolName, toolParams, displayToken, ttlSeconds })` — returns formatted message string
- `extractApprovalToken(message)` — extracts `CG-XXXXXX` pattern from user reply

Tests:

1. Formats challenge with tool info, token, and TTL
2. Truncates long command params (>200 chars)
3. Extracts token from exact match
4. Extracts token from surrounding text ("yes CG-A7X3K9 please")
5. Normalizes lowercase to uppercase
6. Returns null when no token found
7. Returns null for empty input

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/approval/challenge-formatter.test.ts`
Expected: FAIL

**Step 3: Write implementation**

- `formatApprovalChallenge` — builds a markdown message with tool name, param summary (truncated), display token, and expiry
- `extractApprovalToken` — regex `CG-[A-Z0-9]{4,12}` with case-insensitive flag, returns uppercased match

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/approval/challenge-formatter.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/approval/challenge-formatter.ts src/clawguard/approval/challenge-formatter.test.ts
git commit -m "feat(clawguard): add approval challenge formatter and token extractor"
```

---

## Task 5: Approval Hook (Integration Layer)

**Files:**

- Create: `src/clawguard/approval/approval-hook.ts`
- Create: `src/clawguard/approval/approval-hook.test.ts`

**Step 1: Write the failing test**

Test `createApprovalHook({ sendChallenge, enabled? })`:

- `checkApproval({ toolName, toolCallId, params, ttlMs? })` — async, returns `{ blocked: false }` or `{ blocked: true, reason }`
- `handleIncomingMessage(message)` — checks for CG- token, submits to gate
- `shutdown()` — cleanup

Use a mock `sendChallenge: async (msg) => { sentMessages.push(msg) }` to capture messages.

Tests:

1. Allows LOW risk tools without approval (no message sent)
2. Allows MEDIUM risk tools without approval
3. Sends challenge for CRITICAL tools, extracts token from sent message, submits back via `handleIncomingMessage` — resolves as not blocked
4. Blocks when approval times out (fake timers)
5. Does nothing when disabled

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/approval/approval-hook.test.ts`
Expected: FAIL

**Step 3: Write implementation**

Create `src/clawguard/approval/approval-hook.ts`:

- Exports `SendChallengeFunc` type: `(message: string) => Promise<void>`
- `createApprovalHook` — creates gate, checks tool risk via `classifyToolRisk` + `requiresHumanApproval`, if approval needed: requests approval from gate, formats challenge, calls sendChallenge, awaits `waitForApproval`
- `handleIncomingMessage` — calls `extractApprovalToken`, if found calls `gate.submitToken`
- When disabled: all methods are no-ops

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/approval/approval-hook.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/approval/approval-hook.ts src/clawguard/approval/approval-hook.test.ts
git commit -m "feat(clawguard): add approval hook with channel bridge abstraction"
```

---

## Task 6: Taint Registry

**Files:**

- Create: `src/clawguard/taint/taint-registry.ts`
- Create: `src/clawguard/taint/taint-registry.test.ts`

**Step 1: Write the failing test**

Test `createTaintRegistry(opts?)`:

- `register(contentId, { trustLevel, source })` — stores entry
- `getTrust(contentId)` — returns trust level, defaults to UNTRUSTED for unknown
- `entries()` — returns all entries

Tests:

1. Registers TRUSTED content and retrieves it
2. Returns UNTRUSTED for unknown content IDs
3. Registers UNTRUSTED email content
4. Registers SEMI_TRUSTED web_fetch
5. Updates trust level on re-register
6. Evicts oldest entries at max size (test with `maxEntries: 3`)
7. Lists all entries

Types: `TrustLevel = "TRUSTED" | "SEMI_TRUSTED" | "UNTRUSTED"`, `TaintSource = "user_chat" | "email" | "webhook" | "api" | "browser" | "web_search" | "web_fetch" | "tool_output" | "unknown"`

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/taint/taint-registry.test.ts`
Expected: FAIL

**Step 3: Write implementation**

In-memory `Map<contentId, TaintEntry>` with LRU eviction (delete oldest when full).

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/taint/taint-registry.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/taint/taint-registry.ts src/clawguard/taint/taint-registry.test.ts
git commit -m "feat(clawguard): add taint registry for content trust tracking"
```

---

## Task 7: Trust Propagation Rules

**Files:**

- Create: `src/clawguard/taint/propagation.ts`
- Create: `src/clawguard/taint/propagation.test.ts`

**Step 1: Write the failing test**

Test `computeOutputTrust(inputLevels: TrustLevel[]): TrustLevel`:

- TRUSTED + TRUSTED = TRUSTED
- TRUSTED + SEMI_TRUSTED = SEMI_TRUSTED
- TRUSTED + UNTRUSTED = UNTRUSTED
- SEMI_TRUSTED + SEMI_TRUSTED = SEMI_TRUSTED
- SEMI_TRUSTED + UNTRUSTED = UNTRUSTED
- Single UNTRUSTED contaminates all
- Empty input defaults to UNTRUSTED
- Single TRUSTED stays TRUSTED

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/taint/propagation.test.ts`
Expected: FAIL

**Step 3: Write implementation**

Rank system: TRUSTED=2, SEMI_TRUSTED=1, UNTRUSTED=0. Output = `min(ranks)` mapped back to TrustLevel.

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/taint/propagation.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/taint/propagation.ts src/clawguard/taint/propagation.test.ts
git commit -m "feat(clawguard): add trust propagation rules (min-trust)"
```

---

## Task 8: Taint Middleware

**Files:**

- Create: `src/clawguard/taint/taint-middleware.ts`
- Create: `src/clawguard/taint/taint-middleware.test.ts`

**Step 1: Write the failing test**

Test `createTaintMiddleware()`:

- `tagInput(contentId, source)` — maps source to trust level automatically
- `getInputTrust(contentId)` — returns trust
- `computeToolOutputTrust(inputIds)` — computes from registry
- `registerToolOutput(outputId, inputIds)` — stores with propagated trust

Tests:

1. User chat = TRUSTED
2. Email = UNTRUSTED
3. Web_fetch = SEMI_TRUSTED
4. Tool output trust from mixed inputs
5. Chained tool calls propagate taint
6. Mixed chain produces lowest trust

Source-to-trust mapping: `user_chat→TRUSTED`, `email→UNTRUSTED`, `webhook→UNTRUSTED`, `api→SEMI_TRUSTED`, `browser→SEMI_TRUSTED`, `web_search→SEMI_TRUSTED`, `web_fetch→SEMI_TRUSTED`, `unknown→UNTRUSTED`

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/taint/taint-middleware.test.ts`
Expected: FAIL

**Step 3: Write implementation**

Wraps `createTaintRegistry` + `computeOutputTrust`. `tagInput` maps source to trust via lookup table.

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/taint/taint-middleware.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/taint/taint-middleware.ts src/clawguard/taint/taint-middleware.test.ts
git commit -m "feat(clawguard): add taint middleware with source-to-trust mapping"
```

---

## Task 9: PII Detector

**Files:**

- Create: `src/clawguard/privacy/pii-detector.ts`
- Create: `src/clawguard/privacy/pii-detector.test.ts`

**Step 1: Write the failing test**

Test `detectPii(text): PiiMatch[]` where `PiiMatch = { category, value, start, end }`:

Positive detections:

1. Email addresses (single and multiple)
2. German phone (+49, 0151)
3. German IBAN (with and without spaces)
4. Visa credit card (Luhn-validated)
5. German Tax ID (11 digits)
6. IPv4 addresses

No false positives: 7. Normal text 8. Short numbers ("3 items at $42")

Match quality: 9. Includes value, start, and end positions

Categories: `EMAIL`, `PHONE`, `IBAN`, `CREDIT_CARD`, `TAX_ID`, `IP_ADDRESS`

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/privacy/pii-detector.test.ts`
Expected: FAIL

**Step 3: Write implementation**

Pattern array with regex + optional `postValidate` function per category:

- EMAIL: RFC 5322 simplified regex
- PHONE: `+49`/`0049`/`01[5-7]x` patterns, validate min 10 digits
- IBAN: `DE` + 22 digits (with optional spaces)
- CREDIT_CARD: 4-digit groups, Luhn checksum validation
- TAX_ID: 11 digits, first digit not 0
- IP_ADDRESS: standard IPv4 regex

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/privacy/pii-detector.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/privacy/pii-detector.ts src/clawguard/privacy/pii-detector.test.ts
git commit -m "feat(clawguard): add PII detector with German-focused patterns"
```

---

## Task 10: PII Redactor

**Files:**

- Create: `src/clawguard/privacy/pii-redactor.ts`
- Create: `src/clawguard/privacy/pii-redactor.test.ts`

**Step 1: Write the failing test**

Test `redactPii(text, categoryActions): { redacted, detections }`:

1. Redacts email when action is "redact" → `[EMAIL-1]`
2. Does not redact when "allow"
3. Marks as detected but doesn't redact when "warn"
4. IBAN redaction with numbered placeholder
5. Numbers multiple redactions sequentially (`[EMAIL-1]`, `[EMAIL-2]`)
6. Mixed actions across categories
7. Clean text returns no detections

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/privacy/pii-redactor.test.ts`
Expected: FAIL

**Step 3: Write implementation**

- Calls `detectPii`, filters by category action
- For "redact": replaces text at match positions with `[CATEGORY-N]` placeholders
- For "warn": records detection but leaves text unchanged
- Applies replacements from end to start to preserve positions

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/privacy/pii-redactor.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/privacy/pii-redactor.ts src/clawguard/privacy/pii-redactor.test.ts
git commit -m "feat(clawguard): add PII redactor with configurable per-category actions"
```

---

## Task 11: PII Middleware (Dual-Layer)

**Files:**

- Create: `src/clawguard/privacy/pii-middleware.ts`
- Create: `src/clawguard/privacy/pii-middleware.test.ts`

**Step 1: Write the failing test**

Test `createPiiMiddleware(overrides?)`:

- `scanMessage(text)` — returns `{ redacted, detections }`
- `scanToolInput(params)` — scans all string values in params, returns `{ redactedParams, detections }`

Tests:

1. Scans and redacts tool input (IBAN in command string)
2. Scans message text for EMAIL
3. Redacts in message when category is "redact"
4. Preserves message when category is "warn"
5. Does nothing when disabled
6. Scans all string values in nested tool params

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/privacy/pii-middleware.test.ts`
Expected: FAIL

**Step 3: Write implementation**

Loads config, iterates string values in params/message, calls `redactPii` with category actions from config. When disabled, returns input unchanged.

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/privacy/pii-middleware.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/privacy/pii-middleware.ts src/clawguard/privacy/pii-middleware.test.ts
git commit -m "feat(clawguard): add dual-layer PII middleware with configurable actions"
```

---

## Task 12: Extend Audit Logger for Phase 2 Events

**Files:**

- Modify: `src/clawguard/logging/audit-logger.ts`
- Modify: `src/clawguard/logging/audit-logger.test.ts`

**Step 1: Add failing tests for new action types**

Add to existing `audit-logger.test.ts`:

- Logs `taint_propagation` events
- Logs `pii_detection` events
- Logs `approval_request` events

**Step 2: Run test to verify it fails**

Run: `pnpm vitest run src/clawguard/logging/audit-logger.test.ts`
Expected: FAIL — new action type strings not in ActionType union

**Step 3: Extend ActionType union**

In `src/clawguard/logging/audit-logger.ts`, add to the `ActionType` union:

```
| "taint_propagation"
| "pii_detection"
| "approval_request"
| "approval_result"
```

**Step 4: Run test to verify it passes**

Run: `pnpm vitest run src/clawguard/logging/audit-logger.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add src/clawguard/logging/audit-logger.ts src/clawguard/logging/audit-logger.test.ts
git commit -m "feat(clawguard): extend audit logger with Phase 2 event types"
```

---

## Task 13: Documentation Update

**Files:**

- Modify: `CHANGELOG_CLAWGUARD.md`
- Modify: `UPSTREAM_MERGE_GUIDE.md`

**Step 1: Update CHANGELOG**

Add `## v0.2 — Phase 2: Security Depth + DSGVO` section documenting all new modules.

**Step 2: Update merge guide**

Add `src/clawguard/approval/**`, `src/clawguard/taint/**`, `src/clawguard/privacy/**` to OURS namespace.

**Step 3: Commit**

```bash
git add CHANGELOG_CLAWGUARD.md UPSTREAM_MERGE_GUIDE.md
git commit -m "docs(clawguard): update changelog and merge guide for Phase 2"
```

---

## Task 14: Final Verification

**Step 1: Run all ClawGuard tests**

Run: `pnpm vitest run src/clawguard/`
Expected: ALL PASS (~115 tests)

**Step 2: Run linting**

Run: `pnpm check`
Expected: PASS

**Step 3: Type check**

Run: `pnpm build`
Expected: PASS

**Step 4: Push**

```bash
git push origin clawguard/main
```
