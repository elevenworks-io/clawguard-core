# ClawGuard — Upstream Merge Guide

How to safely merge upstream OpenClaw changes into the ClawGuard fork.

---

## Principles

1. **ClawGuard code lives in `src/clawguard/`** — upstream will never touch this directory.
2. **Upstream modifications are marked** with `// CLAWGUARD:` comments — search for these when resolving conflicts.
3. **Feature flags, not deletions** — upstream features are disabled via config, not removed.

---

## File Classification

### OURS — Never Auto-Merge (Manual Review Required)

These files contain `// CLAWGUARD:` modifications. Always resolve conflicts manually.

| File                                           | ClawGuard Change                                              |
| ---------------------------------------------- | ------------------------------------------------------------- |
| `src/gateway/auth.ts`                          | Auth hardening hook at end of `assertGatewayAuthConfigured()` |
| `src/agents/pi-tools.before-tool-call.ts`      | Blocklist check in `runBeforeToolCallHook()`                  |
| `src/infra/net/fetch-guard.ts`                 | Egress guard hook in `fetchWithSsrFGuard()`                   |
| `src/web/media.test.ts`                        | Egress guard `vi.mock` at top of file                         |
| `src/web/auto-reply.*.test.ts`                 | Egress guard `vi.mock` at top of file                         |
| `src/telegram/bot.create-telegram-bot.test.ts` | Egress guard `vi.mock` at top of file                         |
| `extensions/tlon/src/urbit/auth.ssrf.test.ts`  | Egress guard `vi.mock` at top of file                         |
| `extensions/tlon/src/urbit/sse-client.test.ts` | Egress guard `vi.mock` at top of file                         |
| `extensions/msteams/src/monitor.ts`            | Loopback bind `"127.0.0.1"` in `listen()`                     |
| `extensions/nextcloud-talk/src/monitor.ts`     | `DEFAULT_WEBHOOK_HOST = "127.0.0.1"`                          |

### OURS — ClawGuard Namespace (No Upstream Conflicts)

These files are entirely owned by ClawGuard. Upstream will never create files in this path.

```
src/clawguard/**
  src/clawguard/config.ts              # Central config
  src/clawguard/security/**            # Auth, blocklist, tool-risk, exec-guard, skill-policy
  src/clawguard/logging/**             # Audit logger, tool-audit-hook
  src/clawguard/approval/**            # HITL token generator, gate, formatter, hook (Phase 2)
  src/clawguard/taint/**               # Taint registry, propagation, middleware (Phase 2)
  src/clawguard/privacy/**             # PII detector, redactor, middleware (Phase 2)
  src/clawguard/egress/**              # Egress filtering, categories, guard, logger (Phase 3)
  src/clawguard/anomaly/**             # Anomaly rules, engine, profile, restrictor, monitor (Phase 3)
CHANGELOG_CLAWGUARD.md
UPSTREAM_MERGE_GUIDE.md
SECURITY_AUDIT.md
elevenworks/**
docs/plans/2026-02-24-clawguard-*     # Design + implementation plans
```

### SAFE — Auto-Merge (No ClawGuard Changes)

All other files can be auto-merged from upstream. This includes:

- `src/cli/**`
- `src/commands/**`
- `src/config/**` (except if upstream changes `types.gateway.ts` bind defaults — review)
- `src/agents/**` (except the two files listed above)
- `src/gateway/**` (except `auth.ts`)
- `src/security/**`
- `src/infra/**` (except `net/fetch-guard.ts` which has CLAWGUARD egress hook)
- `extensions/**` (except `msteams` and `nextcloud-talk` monitors)
- `docs/**`
- `scripts/**`
- `package.json` / `pnpm-lock.yaml`

---

## Merge Procedure

### 1. Fetch upstream

```bash
git remote add upstream https://github.com/openclaw/openclaw.git  # once
git fetch upstream main
```

### 2. Create merge branch

```bash
git checkout -b merge/upstream-YYYY-MM-DD
git merge upstream/main --no-commit
```

### 3. Resolve conflicts in OURS files

For each file in the "OURS" table above:

```bash
# Check if it has conflicts
git diff --name-only --diff-filter=U | grep -E "(auth\.ts|pi-tools\.before-tool-call\.ts|msteams.*monitor|nextcloud.*monitor)"
```

For each conflicted file:

1. Open the file
2. Find the `// CLAWGUARD:` sections
3. Keep our additions, accept upstream changes around them
4. Verify the hook/import is still correctly placed

### 4. Run verification

```bash
pnpm vitest run src/clawguard/       # ClawGuard tests still pass
pnpm test                             # Full suite still passes
pnpm check                            # Lint passes
pnpm build                            # Type check passes
```

### 5. Commit and merge

```bash
git add .
git commit -m "merge: upstream openclaw YYYY-MM-DD into clawguard"
git checkout main
git merge merge/upstream-YYYY-MM-DD
```

---

## Upstream Changes to Watch

When reviewing upstream diffs, pay special attention to:

| Upstream Change                                | Impact on ClawGuard                        |
| ---------------------------------------------- | ------------------------------------------ |
| New tools added to `createOpenClawCodingTools` | Need risk classification in `tool-risk.ts` |
| Changes to `assertGatewayAuthConfigured`       | Our hook at the end may need repositioning |
| Changes to `runBeforeToolCallHook`             | Our blocklist check may need repositioning |
| Changes to `fetchWithSsrFGuard`                | Our egress hook may need repositioning     |
| New auth modes added                           | Review if they need ClawGuard policy       |
| Changes to `GatewayBindMode`                   | Verify loopback is still default           |
| New extensions with webhook servers            | Check if they bind to `0.0.0.0`            |
| Changes to skill/plugin loading                | Review against our skill policy            |

---

## Cherry-Pick Strategy

For targeted upstream fixes (e.g., security patches):

```bash
git cherry-pick <commit-hash>
# If conflicts in OURS files, resolve as above
pnpm vitest run src/clawguard/   # verify
```

---

## Quick Reference: Finding ClawGuard Changes

```bash
# All CLAWGUARD markers in upstream files
grep -rn "CLAWGUARD" src/ extensions/ --include="*.ts" | grep -v "src/clawguard/"

# All ClawGuard-owned files
find src/clawguard/ -name "*.ts" | sort
```
