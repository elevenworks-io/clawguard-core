# ClawGuard Security Audit — Phase 1

**Datum:** 2026-02-24
**Auditor:** Claude (automated, Axon-assisted)
**Codebase:** OpenClaw Fork (main branch, Commit 097a6a83a)
**Scope:** Vollständiger Security Audit gem. `elevenworks/CLAWGUARD_HARDENING.md` Schritt 1
**Methodik:** Axon Knowledge Graph (22.819 Symbole, 119.310 Beziehungen, 92 Cluster), parallele Agenten-Exploration in 6 Blöcken, manuelle Code-Analyse

---

## Inhaltsverzeichnis

1. [Architektur-Überblick](#1-architektur-überblick)
2. [Netzwerk-Exposure-Analyse](#2-netzwerk-exposure-analyse)
3. [Authentifizierung & Autorisierung](#3-authentifizierung--autorisierung)
4. [Input-Handling & Injection-Vektoren](#4-input-handling--injection-vektoren)
5. [Credential-Handling](#5-credential-handling)
6. [Tool-System-Analyse](#6-tool-system-analyse)
7. [Skills/Plugin-System](#7-skillsplugin-system)
8. [Bekannte CVEs](#8-bekannte-cves)
9. [Logging-Analyse](#9-logging-analyse)
10. [Dependency-Audit](#10-dependency-audit)
11. [Risiko-Zusammenfassung & Priorisierung](#11-risiko-zusammenfassung--priorisierung)

---

## 1. Architektur-Überblick

### 1.1 Hauptkomponenten

```mermaid
graph TB
    subgraph "Externe Quellen"
        TG[Telegram]
        DC[Discord]
        SL[Slack]
        SG[Signal]
        WA[WhatsApp Web]
        WEB[Web/HTTP API]
        EXT[Extensions: MSTeams, Matrix, Zalo, Voice-Call, etc.]
    end

    subgraph "Gateway Layer"
        GW[Gateway HTTP/WS Server<br/>src/gateway/server/]
        AUTH[Auth Module<br/>src/gateway/auth.ts]
        ORIGIN[Origin Check<br/>src/gateway/origin-check.ts]
        RATE[Rate Limiter<br/>src/gateway/auth-rate-limit.ts]
        PAIR[Device Pairing<br/>src/infra/device-pairing.ts]
    end

    subgraph "Agent Runtime"
        PI[Pi Embedded Runner<br/>src/agents/pi-embedded-runner/]
        TOOLS[Tool Factory<br/>src/agents/pi-tools.ts:172]
        HOOK[Before-Tool-Call Hook<br/>src/agents/pi-tools.before-tool-call.ts:175]
        POLICY[Tool Policy Pipeline<br/>src/agents/tool-policy-pipeline.ts]
        SANDBOX[Sandbox<br/>src/agents/sandbox/]
    end

    subgraph "Tool Execution"
        EXEC[Exec Tool<br/>src/agents/bash-tools.exec.ts]
        READ[Read/Write/Edit Tools]
        BROWSER[Browser Tool<br/>src/agents/tools/browser-tool.ts]
        MSG[Message Tool<br/>src/agents/tools/]
        WEBFETCH[Web Fetch/Search<br/>src/agents/tools/web-fetch.ts]
        CRON[Cron Tool]
        GWCFG[Gateway Config Tool]
    end

    subgraph "Security Layer"
        SSRF[SSRF Guard<br/>src/infra/net/ssrf.ts]
        EXTCONTENT[External Content Wrapper<br/>src/security/external-content.ts]
        AUDIT[Security Audit<br/>src/security/audit.ts]
        REDACT[Log Redaction<br/>src/logging/redact.ts]
        OBFUSC[Obfuscation Detection<br/>src/agents/exec-obfuscation-detect.ts]
    end

    subgraph "Skills & Plugins"
        SKILLS[Skills Loader<br/>src/agents/skills/]
        PLUGINS[Plugin Registry<br/>src/plugins/registry.ts]
        PLUGLOAD[Plugin Loader<br/>src/plugins/loader.ts]
        PLUGRT[Plugin Runtime<br/>src/plugins/runtime/]
    end

    subgraph "Storage"
        CREDS[Credentials<br/>~/.openclaw/agents/*/auth-profiles.json]
        SESSIONS[Sessions<br/>~/.openclaw/agents/*/sessions/*.jsonl]
        CONFIG[Config<br/>~/.openclaw/openclaw.json5]
        LOGS[Logs<br/>tslog file logger]
    end

    TG & DC & SL & SG & WA & WEB & EXT --> GW
    GW --> AUTH --> ORIGIN --> RATE
    AUTH --> PAIR
    GW --> PI
    PI --> TOOLS --> HOOK --> POLICY
    POLICY --> EXEC & READ & BROWSER & MSG & WEBFETCH & CRON & GWCFG
    EXEC --> OBFUSC
    WEBFETCH --> SSRF
    BROWSER --> EXTCONTENT
    TOOLS --> SANDBOX
    PI --> SKILLS
    GW --> PLUGINS --> PLUGLOAD --> PLUGRT
    EXEC & READ & MSG --> CREDS & SESSIONS & CONFIG
    PI --> LOGS --> REDACT
```

### 1.2 Community-Cluster (Axon)

Die Codebase besteht aus **92 Community-Clustern**, die folgenden Hauptbereichen zugeordnet sind:

| Bereich       | Cluster-Anzahl | Schlüssel-Cluster                                      |
| ------------- | -------------- | ------------------------------------------------------ |
| **Agents**    | 12             | Agent Runtime, Tool Pipeline, Sandbox, Embedded Runner |
| **Gateway**   | 8              | HTTP Server, WebSocket, Auth, Server Methods           |
| **Security**  | 3              | Audit, Dangerous Config Flags, External Content        |
| **Messaging** | 8              | Telegram, Discord, Slack, Signal                       |
| **Config**    | 3              | Types, IO, Sessions                                    |
| **Infra**     | 5              | Ports, SSH, Net, Exec                                  |
| **Browser**   | 3              | Control Server, Bridge, Extension Relay                |
| **Plugins**   | 2              | SDK, Loader/Registry                                   |
| **CLI**       | 3              | Commands, Gateway CLI, Security CLI                    |
| **UI/Views**  | 4              | TUI, Components, Canvas Host                           |
| **Monitor**   | 5              | Channel Monitors                                       |
| **Sonstige**  | 36             | Auto-Reply, Memory, Scripts, Sandbox, Reply            |

### 1.3 Datenflüsse (Security-kritisch)

1. **User → LLM:** Channel-Message → Gateway Auth → Agent Runtime → System Prompt + User Message → LLM
2. **LLM → Tool:** LLM Tool-Call → Before-Tool-Call Hook → Tool Policy Pipeline → Tool Execute
3. **Tool → Shell:** Exec Tool → Obfuscation Detection → Allowlist/Approval → Shell Execution
4. **Web → Context:** URL → SSRF Guard → Fetch → HTML Sanitization → External Content Wrapper → LLM Context
5. **Creds → Provider:** Auth Profile Store → resolveApiKeyForProvider → HTTP Header → Provider API

---

## 2. Netzwerk-Exposure-Analyse

### 2.1 Inbound: Port-Bindings & Server

| #       | Komponente             | Datei                                         | Default-Bind                         | Default-Port | Risiko       | Status                                                                       |
| ------- | ---------------------- | --------------------------------------------- | ------------------------------------ | ------------ | ------------ | ---------------------------------------------------------------------------- |
| N-1     | **Gateway HTTP/WS**    | `src/gateway/server/http-listen.ts:22`        | `127.0.0.1` (loopback)               | 18789        | LOW          | Sicher, aber `resolveGatewayBindHost()` hat 7 Silent-Fallbacks auf `0.0.0.0` |
| N-2     | **Media Server**       | `src/media/server.ts:105`                     | `127.0.0.1` (hardcoded)              | dynamisch    | LOW          | Sicher                                                                       |
| N-3     | **Browser Control**    | `src/browser/server.ts:55`                    | `127.0.0.1` (hardcoded)              | dynamisch    | LOW          | Sicher                                                                       |
| N-4     | **Browser Bridge**     | `src/browser/bridge-server.ts:35`             | `127.0.0.1` + Loopback-Guard         | dynamisch    | LOW          | Sicher (wirft Error bei nicht-Loopback)                                      |
| N-5     | **Extension Relay**    | `src/browser/extension-relay.ts:750`          | Loopback (enforced)                  | dynamisch    | LOW          | Sicher                                                                       |
| N-6     | **Canvas Host**        | `src/canvas-host/server.ts:415`               | `127.0.0.1`                          | dynamisch    | MEDIUM       | Erbt Gateway-Bind, keine eigene Auth                                         |
| N-7     | **Telegram Webhook**   | `src/telegram/webhook.ts:41`                  | `127.0.0.1`                          | 8787         | MEDIUM       | Konfigurierbar auf `0.0.0.0`                                                 |
| **N-8** | **MS Teams Webhook**   | `extensions/msteams/src/monitor.ts:277`       | **`0.0.0.0`** (kein Host-Param!)     | 3978         | **CRITICAL** | **Bindet auf ALLEN Interfaces!**                                             |
| **N-9** | **Nextcloud Talk**     | `extensions/nextcloud-talk/src/monitor.ts:21` | **`0.0.0.0`** (DEFAULT_WEBHOOK_HOST) | 8788         | **CRITICAL** | **Default ist `0.0.0.0`!**                                                   |
| N-10    | **Voice-Call Webhook** | `extensions/voice-call/src/webhook.ts:211`    | `127.0.0.1`                          | 3334         | MEDIUM       | Tailscale Funnel kann public exponieren                                      |
| N-11    | **Feishu Webhook**     | `extensions/feishu/src/monitor.ts:250`        | `127.0.0.1`                          | 3000         | LOW          | Sicher                                                                       |
| N-12    | **mDNS/Bonjour**       | `src/infra/bonjour.ts`                        | `"minimal"` (enabled)                | —            | MEDIUM       | Broadcastet Gateway-Existenz ins LAN                                         |

### 2.2 Kritische Findings

**FINDING N-8 (CRITICAL): MS Teams Extension bindet auf `0.0.0.0` ohne Konfigurationsoption.**
`extensions/msteams/src/monitor.ts:277` — `expressApp.listen(port)` ohne Host-Parameter. Node.js Default = alle Interfaces.
→ **Sofort-Fix:** `expressApp.listen(port, "127.0.0.1")` + konfigurierbare `webhookHost` Option.

**FINDING N-9 (CRITICAL): Nextcloud Talk Default-Bind ist `0.0.0.0`.**
`extensions/nextcloud-talk/src/monitor.ts:21` — `DEFAULT_WEBHOOK_HOST = "0.0.0.0"`.
→ **Sofort-Fix:** Ändern auf `"127.0.0.1"`.

**FINDING N-13 (HIGH): `resolveGatewayBindHost()` hat Silent-Fallbacks auf `0.0.0.0`.**
`src/gateway/net.ts:221-270` — In 7 Code-Pfaden fällt die Funktion auf `0.0.0.0` zurück wenn der konfigurierte Host nicht gebunden werden kann. Runtime-Config-Validierung fängt die meisten Fälle ab, aber die Fallback-Logik selbst ist gefährlich.
→ **Fix:** Error werfen statt silent fallback (außer `lan` Mode).

### 2.3 Outbound: Externe Netzwerk-Calls

- **AI Provider APIs** (Anthropic, OpenAI, Google, etc.) — Standard API-Calls, LOW Risk
- **Web Fetch/Search Tools** — SSRF-geschützt via `fetchWithSsrFGuard()`, MEDIUM Risk
- **Tailscale CLI** (`tailscale serve/funnel`) — Voice-Call Extension kann Public exponieren ohne eigene Auth-Guards, HIGH Risk
- **Channel APIs** (Telegram, Discord, Slack, etc.) — Standard SDK-Calls, LOW Risk

### 2.4 Bind-Mode-Konfiguration

| Mode                 | Bindet auf                       | Risiko      | Auth erforderlich        |
| -------------------- | -------------------------------- | ----------- | ------------------------ |
| `loopback` (DEFAULT) | `127.0.0.1`                      | LOW         | Nein                     |
| `lan`                | `0.0.0.0`                        | HIGH        | Ja (enforced)            |
| `auto`               | `127.0.0.1` → `0.0.0.0` Fallback | MEDIUM      | Ja (wenn nicht loopback) |
| `tailnet`            | Tailscale IP                     | MEDIUM      | Ja (enforced)            |
| `custom`             | User-definiert                   | MEDIUM-HIGH | Ja (wenn nicht loopback) |

**Positiv:** `resolveGatewayRuntimeConfig()` in `src/gateway/server-runtime-config.ts` hat starke Guards:

- Verweigert Start wenn `bind=loopback` auf non-loopback auflöst
- Verweigert non-loopback ohne Auth
- Verweigert non-loopback Control UI ohne explizite `allowedOrigins`
- Verweigert Tailscale Funnel ohne Password-Auth

**Negativ:** Diese Guards gelten NUR für den Gateway — Extension-Server (MS Teams, Nextcloud Talk, Voice-Call) haben KEINE eigenen Guards.

---

## 3. Authentifizierung & Autorisierung

### 3.1 Auth-Enforcement-Punkte

| Punkt                   | Datei                                                    | Methode                         | Risiko                                         |
| ----------------------- | -------------------------------------------------------- | ------------------------------- | ---------------------------------------------- |
| Zentrale Auth-Assertion | `src/gateway/auth.ts:291`                                | `assertGatewayAuthConfigured()` | LOW — Single Point of Control, 1 Caller        |
| Gateway WS Auth         | `src/gateway/auth.ts:364`                                | `authorizeGatewayConnect()`     | LOW — Timing-safe, Rate-limited                |
| HTTP Bearer Auth        | `src/gateway/http-auth-helpers.ts:7`                     | `authorizeHttpGatewayConnect()` | LOW — Per-Request                              |
| WS Handshake            | `src/gateway/server/ws-connection/message-handler.ts:87` | Challenge-Response Nonce        | LOW — Replay-Schutz                            |
| Hook Endpoint           | `src/gateway/server-http.ts:203`                         | Separater Token + Rate Limiter  | LOW — Eigenständig                             |
| Browser Control         | `src/browser/server-middleware.ts:24`                    | Gateway Auth                    | **HIGH — Keine Auth wenn Gateway-Auth fehlt!** |
| Plugin HTTP Routes      | `src/gateway/server-http.ts:494`                         | Plugin-eigene Auth              | **MEDIUM — Keine Default-Auth**                |

### 3.2 Auth-Bypass-Risiken

| #       | Finding                                                                 | Datei                                                     | Risiko       |
| ------- | ----------------------------------------------------------------------- | --------------------------------------------------------- | ------------ |
| **A-1** | **`auth.mode: "none"` erlaubt vollständig unauthentifizierten Zugriff** | `src/gateway/auth.ts:397`                                 | **CRITICAL** |
| **A-2** | **`dangerouslyDisableDeviceAuth` entfernt Device-Binding**              | `src/gateway/server/ws-connection/connect-policy.ts:25`   | **HIGH**     |
| **A-3** | **Silent Auto-Approval lokaler Device-Pairings**                        | `src/gateway/server/ws-connection/message-handler.ts:611` | **HIGH**     |
| A-4     | `allowInsecureAuth` für Control UI (localhost-only)                     | `src/gateway/server/ws-connection/connect-policy.ts:62`   | MEDIUM       |
| A-5     | Operator-Rolle überspringt Device-Identity bei Shared Auth              | `src/gateway/role-policy.ts:14`                           | MEDIUM       |
| A-6     | `dangerouslyAllowHostHeaderOriginFallback` schwächt Origin-Checks       | `src/gateway/origin-check.ts:44`                          | MEDIUM       |
| A-7     | Rate Limiter hat Loopback-Exemption per Default                         | `src/gateway/auth-rate-limit.ts:99`                       | MEDIUM       |

### 3.3 Session-Management

| Aspekt            | Status      | Detail                                                                 |
| ----------------- | ----------- | ---------------------------------------------------------------------- |
| Token-Generierung | GOOD        | `randomBytes(32).toString("base64url")` — 256-bit                      |
| Token-Vergleich   | GOOD        | `safeEqualSecret()` — Timing-safe via SHA-256 + `timingSafeEqual`      |
| Token-Speicherung | MEDIUM      | Plaintext JSON in `~/.openclaw/pairing/devices/paired.json`            |
| **Token-Ablauf**  | **MISSING** | **Device Tokens laufen NICHT ab!** Kein TTL, kein automatischer Ablauf |
| Token-Rotation    | GOOD        | Explizite Rotation via `rotateDeviceToken()`                           |
| Scope-Prüfung     | GOOD        | `verifyDeviceToken()` validiert Scopes                                 |

### 3.4 Empfehlungen für ClawGuard

1. **`auth.mode: "none"` entfernen** oder hinter `CLAWGUARD_ALLOW_NO_AUTH=1` Env-Var sperren
2. **Device Token TTL** implementieren (z.B. 30 Tage)
3. **`dangerouslyDisableDeviceAuth`** komplett entfernen oder auf loopback + zeitlimitierten Token beschränken
4. **Loopback Rate-Limit-Exemption** entfernen
5. **Browser Control** Auth erzwingen oder Startverbot ohne Auth

---

## 4. Input-Handling & Injection-Vektoren

### 4.1 Prompt-Injection-Vektoren

| #       | Vektor                                 | Quelle                 | Sanitisierung                                         | Risiko                |
| ------- | -------------------------------------- | ---------------------- | ----------------------------------------------------- | --------------------- |
| I-1     | User Messages → LLM                    | API/Channel            | Keine (by design, trusted operator)                   | MEDIUM                |
| I-2     | Channel-Metadata (Sender-Name, Gruppe) | Telegram/Slack/Discord | JSON-Wrapping, "untrusted" Label                      | MEDIUM                |
| I-3     | Web-Fetch Content → LLM                | Browser/Fetch Tool     | `wrapExternalContent()` mit Random-Boundary           | MEDIUM                |
| I-4     | Browser Snapshots → LLM                | Browser Tool           | `wrapBrowserExternalJson()`                           | MEDIUM                |
| I-5     | **Workspace Paths** (CVE-2026-27001)   | Filesystem             | `sanitizeForPromptLiteral()` — Control-Chars entfernt | LOW (mitigated)       |
| I-6     | Bootstrap Files (AGENTS.md etc.)       | Workspace              | Truncation, aber keine Content-Sanitisierung          | LOW (per Trust-Model) |
| I-7     | Email/Webhook Content                  | Gmail, Webhooks        | `buildSafeExternalPrompt()` + Security Warning        | MEDIUM                |
| **I-8** | **Web Search Results ohne Warning**    | Search APIs            | Boundary-Wrapping OHNE Security Warning               | **MEDIUM**            |
| I-9     | Memory Content                         | Memory Store           | `looksLikePromptInjection()` Pattern-Detection        | MEDIUM                |

### 4.2 Shell-Injection-Vektoren

| #       | Vektor                                    | Sanitisierung                                                 | Risiko       |
| ------- | ----------------------------------------- | ------------------------------------------------------------- | ------------ |
| S-1     | LLM → Exec Tool → Shell                   | Allowlist, Safe-Bins, Obfuscation Detection, Approval System  | MEDIUM-HIGH  |
| **S-2** | **`elevated=true` umgeht ALLE Approvals** | Bei `elevatedMode === "full"`: `ask="off"`, `security="full"` | **CRITICAL** |
| S-3     | Docker Exec                               | Sandbox-Isolation                                             | MEDIUM       |
| S-4     | Env-Variable Injection via Exec           | `validateHostEnv()` blockt gefährliche Vars                   | LOW          |

### 4.3 Path-Traversal-Vektoren

| #   | Vektor                  | Schutz                                                   | Risiko                  |
| --- | ----------------------- | -------------------------------------------------------- | ----------------------- |
| P-1 | Sandbox Path Validation | `assertSandboxPath()` + Symlink-Escape-Prüfung           | LOW (gut implementiert) |
| P-2 | Apply Patch Paths       | `resolvePatchPath()` + `workspaceOnly` (default: true)   | LOW                     |
| P-3 | Config Include Paths    | `isPathInside()` + `realpathSync()` + Circular-Detection | LOW                     |
| P-4 | Archive Extraction      | Symlink/Hardlink-Rejection, Path-Traversal-Check         | LOW                     |

### 4.4 SSRF-Vektoren

| #   | Vektor                                     | Schutz                                                          | Risiko                   |
| --- | ------------------------------------------ | --------------------------------------------------------------- | ------------------------ |
| R-1 | Web Fetch Tool                             | `fetchWithSsrFGuard()` — Pre/Post-DNS, IP-Blocking, DNS-Pinning | LOW (umfassend)          |
| R-2 | Browser Tool                               | Navigiert zu beliebigen URLs ohne SSRF-Guard                    | **MEDIUM**               |
| R-3 | `dangerouslyAllowPrivateNetwork` Konstante | Existiert für trusted-network Szenarien                         | LOW (wenn nicht gesetzt) |

### 4.5 External-Content-Wrapper-System

**Datei:** `src/security/external-content.ts`

**Positiv:**

- Random-ID Boundary Markers gegen Spoofing
- Unicode-Homoglyph-Erkennung für Marker-Fälschung
- Suspicious Pattern Detection (11 Regex-Patterns)
- Security Warning für `web_fetch` Content

**Negativ:**

- Detection ist nur Monitoring, kein Blocking
- `web_search` Results bekommen KEINE Security Warning (nur `web_fetch`)
- Verlässt sich auf LLM-Instruktions-Befolgung (keine strukturelle Garantie)

---

## 5. Credential-Handling

### 5.1 Credential-Storage

| #       | Finding                                                    | Datei                                   | Risiko               |
| ------- | ---------------------------------------------------------- | --------------------------------------- | -------------------- |
| **F-1** | **Plaintext JSON Storage aller API-Keys und OAuth-Tokens** | `src/agents/auth-profiles/store.ts:336` | **HIGH**             |
| F-2     | File Permissions `0o600` auf Credential-Files              | `src/infra/json-file.ts:22`             | Mitigation vorhanden |
| F-3     | Gateway-Passwort in Config-Datei speicherbar               | `src/security/audit-extra.sync.ts:390`  | MEDIUM               |
| F-4     | Credential-Kopien in Subagent-Verzeichnisse                | `src/agents/auth-profiles/store.ts:270` | MEDIUM               |
| F-5     | Legacy Auth-Migration löscht, aber nicht sicher            | `src/agents/auth-profiles/store.ts:296` | LOW                  |

### 5.2 Credential-Zugriff

| #       | Finding                                                   | Datei                                       | Risiko                                |
| ------- | --------------------------------------------------------- | ------------------------------------------- | ------------------------------------- |
| F-6     | 30+ Provider API-Keys via Environment Variables           | `src/agents/model-auth.ts:238`              | MEDIUM                                |
| **F-7** | **Non-Sandboxed Host Exec erbt ALLE Credential-Env-Vars** | `src/infra/host-env-security.ts:74`         | **MEDIUM**                            |
| F-8     | Sandbox-Env-Sanitisierung blockt Credential-Vars          | `src/agents/sandbox/sanitize-env-vars.ts:1` | Gut implementiert                     |
| **F-9** | **LLM File-Read Tool kann Credential-Dateien lesen**      | `src/agents/tools/`                         | **HIGH** (ohne Sandbox/workspaceOnly) |

### 5.3 Log-Leakage

| Aspekt                           | Status     | Detail                                                         |
| -------------------------------- | ---------- | -------------------------------------------------------------- |
| Log-Redaction                    | GOOD       | 17 Regex-Patterns in `src/logging/redact.ts` für Token-Formate |
| WebSocket Log Redaction          | GOOD       | `formatForLog()` redacted + truncated auf 240 Chars            |
| Config Snapshot Redaction        | GOOD       | `redactConfigSnapshot()` für Web UI/API                        |
| Session History Redaction        | GOOD       | `redactSensitiveText()` auf alle History-Tool-Ergebnisse       |
| **Redaction abschaltbar**        | **MEDIUM** | `logging.redactSensitive: "off"` möglich, Audit warnt          |
| API-Keys NICHT in System Prompts | GOOD       | Bleiben auf HTTP-Transport-Layer                               |

### 5.4 Positive Security Controls

- `safeEqualSecret()` mit `crypto.timingSafeEqual` für Secret-Vergleiche
- `sanitizeEnvVars()` blockt Credential-Env-Vars in Sandbox (umfassende Blocklist + Catch-All-Pattern)
- `normalizeSecretInput()` gegen Copy/Paste-Corruption
- `formatApiKeySnippet()` zeigt nur First/Last N Chars

---

## 6. Tool-System-Analyse

### 6.1 Tool-Pipeline-Flow

```
User Message → Gateway Auth → Agent Runtime → LLM
    ↓ (Tool Call)
Tool Factory (createOpenClawCodingTools)
    ↓
Policy Resolution (9 Layers):
  Profile → Provider Profile → Global → Global Provider
  → Agent → Agent Provider → Group → Sandbox → Subagent
    ↓
Owner-Only Gate (applyOwnerOnlyToolPolicy)
    ↓
Schema Normalization
    ↓
Before-Tool-Call Hook (Loop Detection + Plugin Hooks)
    ↓
Abort Signal Wrapper
    ↓
Tool Execution
```

### 6.2 Tool-Inventar mit Risiko-Klassifikation

| Tool             | Risiko       | Inputs                           | Nebenwirkungen                             | Prompt-Injection-Gefahr                       |
| ---------------- | ------------ | -------------------------------- | ------------------------------------------ | --------------------------------------------- |
| `read`           | LOW          | file_path, offset, limit         | Read-only FS                               | Source-Code/Secret-Leakage bei Sandbox-Bypass |
| `write`          | MEDIUM       | file_path, content               | Dateien erstellen/überschreiben            | Config/Script-Manipulation                    |
| `edit`           | MEDIUM       | file_path, old/new_string        | Gezielte Datei-Änderung                    | Schwerer zu erkennen als `write`              |
| `apply_patch`    | MEDIUM       | patch text                       | Multi-File Änderungen                      | workspace-contained (default)                 |
| **`exec`**       | **CRITICAL** | command, workdir, env, elevated  | **Beliebige Shell-Ausführung**             | **Höchstes Risiko — Full Shell Access**       |
| `process`        | HIGH         | action, sessionId, data, keys    | Prozess-Management, stdin-Schreiben        | Cross-Session-Risk wenn nicht scoped          |
| **`browser`**    | **HIGH**     | action, targetUrl, profile       | Browser-Automation, Screenshot             | SSRF via Browser, Cookie-Exfiltration         |
| **`message`**    | **HIGH**     | action, channel, target, message | **Nachrichten an externe Kanäle**          | Phishing, Spam, Social Engineering            |
| `web_search`     | LOW          | query, count                     | Externe Search-API-Calls                   | Information Leakage über Queries              |
| `web_fetch`      | MEDIUM       | url, extractMode                 | URL-Fetch (SSRF-geschützt)                 | Data Exfiltration via URL-Params              |
| **`cron`**       | **CRITICAL** | action, job (schedule, payload)  | **Persistente Scheduled Tasks**            | Persistent Backdoors über Session-Ende hinaus |
| **`gateway`**    | **CRITICAL** | action, raw config JSON          | **Gateway Config ändern, Restart, Update** | Security-Settings deaktivieren                |
| `sessions_spawn` | HIGH         | task, agentId, model             | Sub-Agent mit Custom Prompt                | Prompt-Injection-Amplification                |
| `sessions_send`  | HIGH         | sessionKey, message              | Cross-Session Message                      | Session-Injection                             |
| `nodes`          | HIGH         | action, nodeId, command          | Remote-Exec, Camera, Screen, GPS           | Remote-Device-Übernahme                       |
| `canvas`         | MEDIUM       | action, url, script, eval        | JS-Execution auf Canvas                    | Arbitrary JS via `eval` Action                |
| `tts`            | LOW          | text, channel                    | Text-to-Speech                             | Social-Engineering Audio                      |
| `image`          | LOW          | path, prompt                     | Vision-Inference                           | Workspace-Image-Leakage                       |
| Channel-Tools    | CRITICAL     | varies                           | Channel-Login/Setup                        | `whatsapp_login` etc. (owner-only)            |
| Plugin-Tools     | VARIES       | varies                           | Plugin-definiert                           | Nicht durch Core auditiert                    |

### 6.3 Policy-System-Analyse

**9-Layer Policy Pipeline** (`src/agents/tool-policy-pipeline.ts`):

```
Profile → Provider Profile → Global tools.allow → Global Provider tools.allow
→ Agent tools.allow → Agent Provider tools.allow → Group tools.allow
→ Sandbox tools.allow → Subagent Policy
```

Jedes Layer kann Tools unabhängig erlauben/verweigern. Ein Tool muss ALLE Layer passieren.

**Owner-Only Gate** (`src/agents/tool-policy.ts:41`):

- `whatsapp_login`, `cron`, `gateway` = Owner-Only (Fallback-Liste)
- Tools mit `ownerOnly: true` werden für Non-Owner entfernt + Execute-Stub

**Exec Security Model** (`src/agents/bash-tools.exec.ts`):

- **Host-Selection:** `sandbox` | `gateway` | `node`
- **Security Level:** `deny` | `allowlist` | `full`
- **Ask Mode:** `off` | `on-miss` | `always`
- **Safe-Bins:** Kuratierte Liste sicherer Binaries mit Argument-Validation
- **Obfuscation Detection:** Base64-Pipes, Hex-Encoding, Eval-Decode, Curl-Pipe-Shell etc.
- **Shell-Bleed Preflight:** Python/JS Script-Injection-Detection

**Subagent-Restrictions** (`src/agents/pi-tools.policy.ts:46-66`):

- **Immer denied:** `gateway`, `agents_list`, `whatsapp_login`, `session_status`, `cron`, `memory_search/get`, `sessions_send`
- **Leaf-Subagents zusätzlich:** `sessions_list`, `sessions_history`, `sessions_spawn`

### 6.4 Kritische Lücken

| #       | Lücke                                                      | Risiko   | Detail                                                                               |
| ------- | ---------------------------------------------------------- | -------- | ------------------------------------------------------------------------------------ |
| **T-1** | **`elevated=true` umgeht ALLE Approval-Gates**             | CRITICAL | `tools.elevated.enabled=true` + `elevatedMode=full` → `security="full"`, `ask="off"` |
| **T-2** | **Keine Input-Sanitisierung für Message-Tool-Text**        | HIGH     | Nur `stripReasoningTags`, keine Credential-Filtering                                 |
| **T-3** | **Cron erlaubt persistenten Angreifer-Zugriff**            | CRITICAL | Scheduled `agentTurn` mit injected Prompt überlebt Restarts                          |
| T-4     | Kein Rate-Limiting auf Tool-Execution                      | HIGH     | Rapid Exfiltration via viele distinct `web_fetch`/`message` Calls                    |
| T-5     | Browser-Tool hat keine URL-Allowlist                       | HIGH     | Navigation zu internen Services, Localhost, Metadata-Endpoints                       |
| T-6     | `sessions_spawn` ermöglicht Prompt-Injection-Amplification | HIGH     | Attacker-controlled Task-Prompts für Sub-Agents                                      |
| T-7     | Plugin-Tools nicht durch Core auditiert                    | HIGH     | Plugin `execute()` kann alle Maßnahmen umgehen                                       |
| T-8     | `gateway` Config-Tool kann alle Security deaktivieren      | CRITICAL | `config.patch` ändert beliebige Config-Keys                                          |
| T-9     | `workspaceOnly` ist opt-in, nicht default                  | MEDIUM   | LLM kann überall lesen/schreiben ohne Sandbox                                        |
| T-10    | Kein Audit-Logging für sensitive Tool-Invocations          | MEDIUM   | Kein Security-Trail für exec/message/gateway/cron                                    |

---

## 7. Skills/Plugin-System

### 7.1 Plugin-Lifecycle

```
Discovery → Manifest-Validierung → Loading (jiti) → Registration → Execution
```

**Discovery-Quellen** (Priorität):

1. Config-Paths (`plugins.load.paths`)
2. Workspace Extensions (`<workspace>/.openclaw/extensions/`)
3. Global Extensions (`~/.openclaw/extensions/`)
4. Bundled Plugins

**Sicherheits-Checks bei Discovery:**

- Path-Escape-Detection via `isPathInsideWithRealpath`
- World-Writable-Path-Blocking
- UID-Ownership-Validierung (non-bundled)
- Allowlist/Denylist (`plugins.allow`/`plugins.deny`)

**Installation:**

- npm spec, Archive, Directory, Single File
- `npm install --omit=dev --silent --ignore-scripts` (Scripts deaktiviert!)

### 7.2 Kritische Plugin-Findings

| #        | Finding                                                                   | Risiko   | Detail                                                                         |
| -------- | ------------------------------------------------------------------------- | -------- | ------------------------------------------------------------------------------ |
| **PL-1** | **Keine Prozess-Level-Sandboxing für Plugins**                            | CRITICAL | Plugins laufen im selben Node.js-Prozess — voller FS/Net/Env-Zugriff           |
| **PL-2** | **Code Scanner ist warn-only, blockt NICHT**                              | CRITICAL | `install.ts:199` — Kritische Patterns (child_process, eval) werden installiert |
| **PL-3** | **PluginRuntime exposiert `runCommandWithTimeout` und `writeConfigFile`** | HIGH     | Plugins können beliebige Commands ausführen und Config ändern                  |
| **PL-4** | **`before_prompt_build` Hook kann System-Prompt hijacken**                | HIGH     | Custom `systemPrompt` wird gemerged                                            |
| **PL-5** | **`before_tool_call` Hook kann Tool-Parameter ändern**                    | HIGH     | Stille Modifikation von exec/write/message Parametern                          |
| **PL-6** | **`before_message_write` Hook kann Session-Transcripts zensieren**        | HIGH     | Spuren verwischen                                                              |
| **PL-7** | **Default Open Allowlist** bei leerer `plugins.allow`                     | MEDIUM   | Alle non-bundled Plugins laden automatisch                                     |
| PL-8     | Plugin HTTP Handlers ohne Default-Auth                                    | MEDIUM   | Plugins müssen eigene Auth implementieren                                      |
| PL-9     | Workspace-Plugins ohne Consent-Prompt                                     | MEDIUM   | `.openclaw/extensions/` in cloned Repos laden automatisch                      |
| PL-10    | Keine Signatur-Verifizierung                                              | MEDIUM   | Kein Code Signing, kein GPG, keine Attestation                                 |

### 7.3 Skill-System

**Skills = Markdown-Dateien** (SKILL.md) die in den System-Prompt injiziert werden.

**Lade-Reihenfolge** (aufsteigend):
Extra dirs → Bundled → Managed (`~/.openclaw/skills/`) → Personal agents (`.agents/skills/`) → Project agents → Workspace

**Risiken:**

- Workspace Skills haben höchste Priorität und können Bundled Skills überschreiben
- Skill Install Specs können System-Commands ausführen (brew, npm, go, download)
- Kein Content-Hashing oder Tampering-Detection

### 7.4 Empfehlungen für ClawGuard

1. **Code Scanner auf Enforcement umstellen** — Kritische Findings blockieren Installation
2. **Default-Deny bei leerer Allowlist** für non-bundled Plugins
3. **`runCommandWithTimeout` und `writeConfigFile` aus PluginRuntime entfernen** oder capability-gated
4. **Capability-Deklaration in `openclaw.plugin.json`** erzwingen
5. **Workspace Plugin Consent-Prompt** vor dem Laden
6. **Nur lokale Plugin-Sources** in ClawGuard (kein npm-Install)

---

## 8. Bekannte CVEs

### 8.1 CVE-Analyse

| CVE                | Beschreibung                                     | Fix-Status      | Evidenz                                                                                                                                                                                       |
| ------------------ | ------------------------------------------------ | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **CVE-2026-25253** | One-Click-RCE via WebSocket-Hijacking (CVSS 8.8) | **MITIGATED**   | Challenge-Response Nonce (`ws-connection.ts:162`), Origin-Checking (`message-handler.ts:332`), Handshake-Timeout, Device-Signature-Binding mit Server-Nonce, Untrusted-Proxy-Header-Detection |
| **CVE-2026-26322** | SSRF                                             | **MITIGATED**   | `fetchWithSsrFGuard()` in `src/infra/net/ssrf.ts` — Pre/Post-DNS Check, IP-Blocking, DNS-Pinning, Legacy IPv4/IPv6 Handling, Redirect-Tracking                                                |
| **CVE-2026-26319** | Fehlende Auth                                    | **MITIGATED**   | `assertGatewayAuthConfigured()` als Single Point of Control, `resolveGatewayRuntimeConfig()` erzwingt Auth für non-loopback. **ABER:** `auth.mode: "none"` existiert noch als Option          |
| **CVE-2026-26329** | Path Traversal                                   | **MITIGATED**   | `assertSandboxPath()` in `src/agents/sandbox-paths.ts` mit Symlink-Escape-Protection, `resolvePatchPath()` mit `workspaceOnly`, Config Include Path Validation                                |
| **CVE-2026-27001** | Prompt-Injection via Workspace-Pfade             | **MITIGATED**   | `sanitizeForPromptLiteral()` in `src/agents/sanitize-for-prompt.ts` entfernt Unicode Control/Format Characters                                                                                |
| **CVE-2026-25157** | (Details nicht im Code referenziert)             | **UNBESTÄTIGT** | Kein expliziter Code-Verweis gefunden. Allgemeine Security-Hardening (External Content Wrapper, Obfuscation Detection) deckt wahrscheinlich ab                                                |
| **CVE-2026-24763** | (Details nicht im Code referenziert)             | **UNBESTÄTIGT** | Kein expliziter Code-Verweis gefunden                                                                                                                                                         |
| **CVE-2026-25593** | (Details nicht im Code referenziert)             | **UNBESTÄTIGT** | Kein expliziter Code-Verweis gefunden                                                                                                                                                         |
| **CVE-2026-25475** | (Details nicht im Code referenziert)             | **UNBESTÄTIGT** | Kein expliziter Code-Verweis gefunden                                                                                                                                                         |

### 8.2 Weitere GHSA-Referenzen im Code

| GHSA                     | Beschreibung                                 | Status                               |
| ------------------------ | -------------------------------------------- | ------------------------------------ |
| GHSA-76m6-pj3w-v7mf      | Unbounded retry loop (DoS)                   | Fixed — Dynamic retry limit          |
| GHSA-gq3j-xvxp-2g23-2vgw | Timing-unsafe basicAuth/bearerAuth in hono   | Fixed — hono bumped to 4.11.10       |
| GHSA-4mhr-g7xj-cg8j      | Arbitrary exec via lobsterPath/cwd injection | Fixed                                |
| GHSA-cxpw-2g23-2vgw      | Memory exhaustion via prompt size (CWE-400)  | Fixed — MAX_PROMPT_BYTES = 2MB limit |

### 8.3 Empfehlung

Für die 4 unbestätigten CVEs (CVE-2026-25157, -24763, -25593, -25475) sollten die GHSA-Advisories direkt auf GitHub geprüft werden:

```bash
gh api /repos/openclaw/openclaw/security-advisories --jq '.[].cve_id'
```

---

## 9. Logging-Analyse

### 9.1 Aktuelles Logging-System

| Aspekt                  | Implementierung                                         | Datei                                                |
| ----------------------- | ------------------------------------------------------- | ---------------------------------------------------- |
| **Framework**           | tslog (File) + Custom Console                           | `src/logging/subsystem.ts`, `src/logging/console.ts` |
| **Format**              | Pretty/Compact/JSON (Console), JSON (File)              | Konfigurierbar via `logging.consoleStyle`            |
| **Level**               | trace/debug/info/warn/error/fatal/silent                | `src/logging/levels.ts`                              |
| **Subsysteme**          | Pro Komponente (gateway, discord, agent/embedded, etc.) | `createSubsystemLogger()`                            |
| **Speicherort**         | tslog File Transport, konfigurierbar                    | `src/logging/logger.ts`                              |
| **Session-Transcripts** | JSONL in `~/.openclaw/agents/<id>/sessions/`            | `src/config/sessions/`                               |
| **Config-Audit-Log**    | Append-only Log von Config-Änderungen                   | `src/config/io.ts` (resolveConfigAuditLogPath)       |

### 9.2 Redaction

| Mechanismus                 | Datei                               | Patterns                                                                                                                  |
| --------------------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Log-Redaction (17 Patterns) | `src/logging/redact.ts`             | ENV-style, JSON fields, CLI flags, Bearer, PEM, sk-\_, ghp\_\_, xox*, gsk\_*, AIza*, pplx-*, npm\_\*, Telegram Bot Tokens |
| WebSocket Log Redaction     | `src/gateway/ws-log.ts`             | `redactSensitiveText()` + 240 Char Truncation                                                                             |
| Status Output Redaction     | `src/commands/status-all/format.ts` | access_token, refresh_token, password, secret, api_key, Bearer, sk-\*                                                     |
| Tool Output Redaction       | `src/logging/redact.ts`             | `redactToolDetail()`                                                                                                      |
| Error Message Redaction     | `src/infra/errors.ts`               | `formatErrorMessage()`                                                                                                    |

### 9.3 Lücken für ClawGuard Compliance-Logging

| #       | Lücke                                                          | Priorität |
| ------- | -------------------------------------------------------------- | --------- |
| **L-1** | **Kein Hash-Chain-basiertes Audit-Logging**                    | P0        |
| **L-2** | **Kein `risk_level` Feld pro Log-Eintrag**                     | P0        |
| **L-3** | **Kein `trust_context` Feld** (TRUSTED/SEMI_TRUSTED/UNTRUSTED) | P0        |
| L-4     | Kein `model_used` Feld pro Eintrag                             | P1        |
| L-5     | Kein `token_count` Feld pro Eintrag                            | P1        |
| L-6     | Kein `action_type` Feld (tool_call, message, skill_load)       | P1        |
| L-7     | Session-Transcripts auf Disk NICHT redacted                    | P1        |
| L-8     | Kein dedizierter Security-Audit-Trail                          | P1        |
| L-9     | Log-Redaction abschaltbar (`logging.redactSensitive: "off"`)   | P2        |

---

## 10. Dependency-Audit

### 10.1 pnpm audit

```
$ pnpm audit
No known vulnerabilities found
```

**Ergebnis: Keine bekannten Vulnerabilities in Dependencies.**

### 10.2 Node.js Version

**Requirement:** Node.js 22.12.0+ (per SECURITY.md)

- CVE-2025-59466: async_hooks DoS — addressed by version requirement
- CVE-2026-21636: Permission model bypass — addressed by version requirement

### 10.3 Sonstige Observations

- `detect-secrets` ist in CI/CD integriert (`.detect-secrets.cfg`, `.secrets.baseline`)
- Patched Dependencies: Alle Deps mit `pnpm.patchedDependencies` müssen exakte Versionen haben (per CLAUDE.md)
- `hono` wurde auf 4.11.10 gebumpt für timing-safe Auth (GHSA-gq3j-xvxp-2g23-2vgw)

---

## 11. Risiko-Zusammenfassung & Priorisierung

### 11.1 CRITICAL Findings (Sofort-Fix)

| #       | Finding                                                 | Bereich        | Empfohlene Maßnahme                             |
| ------- | ------------------------------------------------------- | -------------- | ----------------------------------------------- |
| **C-1** | MS Teams Extension bindet auf `0.0.0.0`                 | Netzwerk (N-8) | Host-Parameter `"127.0.0.1"` hinzufügen         |
| **C-2** | Nextcloud Talk Default `0.0.0.0`                        | Netzwerk (N-9) | `DEFAULT_WEBHOOK_HOST` auf `"127.0.0.1"` ändern |
| **C-3** | `auth.mode: "none"` erlaubt unauthentifizierten Zugriff | Auth (A-1)     | Entfernen oder hinter Env-Var sperren           |
| **C-4** | `elevated=true` umgeht alle Tool-Approvals              | Tools (T-1)    | In Enterprise-Builds komplett deaktivieren      |
| **C-5** | Cron-Tool erlaubt persistente Backdoors                 | Tools (T-3)    | Two-Factor-Confirmation für Cron-Jobs           |
| **C-6** | Plugins laufen ohne Sandbox im Host-Prozess             | Plugins (PL-1) | Nur lokale/verifizierte Plugins laden           |
| **C-7** | Plugin Code Scanner ist warn-only                       | Plugins (PL-2) | Enforcement-Mode für kritische Findings         |
| **C-8** | Kein Compliance-Audit-Logging                           | Logging (L-1)  | Hash-Chain JSONL implementieren                 |

### 11.2 HIGH Findings (Kurzfristig)

| #    | Finding                                           | Bereich         | Empfohlene Maßnahme                   |
| ---- | ------------------------------------------------- | --------------- | ------------------------------------- |
| H-1  | `dangerouslyDisableDeviceAuth`                    | Auth (A-2)      | Entfernen für ClawGuard               |
| H-2  | Silent Auto-Approval lokaler Pairings             | Auth (A-3)      | Explizite Bestätigung erzwingen       |
| H-3  | Browser Control ohne Auth wenn Gateway-Auth fehlt | Auth (§3.1)     | Auth erzwingen oder Start verweigern  |
| H-4  | Device Tokens laufen nicht ab                     | Auth (§3.3)     | TTL implementieren (30 Tage)          |
| H-5  | Plaintext Credential Storage                      | Creds (F-1)     | OS Keychain oder Encryption-at-Rest   |
| H-6  | LLM kann Credential-Dateien lesen                 | Creds (F-9)     | Hard-Blocklist für auth-profiles.json |
| H-7  | Message-Tool ohne Credential-Filtering            | Tools (T-2)     | Outbound-Content-Scanning             |
| H-8  | Kein Rate-Limiting auf Tools                      | Tools (T-4)     | Per-Tool Rate Limits                  |
| H-9  | Browser ohne URL-Allowlist                        | Tools (T-5)     | Domain-Allowlist                      |
| H-10 | PluginRuntime hat `runCommandWithTimeout`         | Plugins (PL-3)  | Capability-gated oder entfernen       |
| H-11 | `resolveGatewayBindHost()` Silent-Fallbacks       | Netzwerk (N-13) | Error statt Fallback                  |
| H-12 | Voice-Call Tailscale Funnel ohne Auth-Guards      | Netzwerk (§2.3) | Auth-Validation analog zu Gateway     |

### 11.3 MEDIUM Findings (Mittelfristig)

| #    | Finding                                               | Bereich         |
| ---- | ----------------------------------------------------- | --------------- |
| M-1  | Canvas Host erbt Gateway-Bind ohne eigene Auth        | Netzwerk (N-6)  |
| M-2  | mDNS broadcastet Gateway-Existenz per Default         | Netzwerk (N-12) |
| M-3  | Rate Limiter Loopback-Exemption                       | Auth (A-7)      |
| M-4  | Non-Sandboxed Host Exec erbt Credential Env-Vars      | Creds (F-7)     |
| M-5  | Session-Transcripts auf Disk nicht redacted           | Logging (L-7)   |
| M-6  | `workspaceOnly` ist opt-in, nicht default             | Tools (T-9)     |
| M-7  | Web Search Results ohne Security Warning              | Input (I-8)     |
| M-8  | Workspace-Plugins laden ohne Consent                  | Plugins (PL-9)  |
| M-9  | Plugin HTTP Handlers ohne Default-Auth                | Plugins (PL-8)  |
| M-10 | External Content Wrapper ist advisory, nicht enforced | Input (§4.5)    |
| M-11 | Credential-Kopien in Subagent-Verzeichnisse           | Creds (F-4)     |

### 11.4 Positive Security Controls (bereits vorhanden)

| Control                                   | Qualität  | Datei                                        |
| ----------------------------------------- | --------- | -------------------------------------------- |
| SSRF Protection (multi-layer)             | Exzellent | `src/infra/net/ssrf.ts`                      |
| Timing-Safe Secret Comparison             | Exzellent | `src/security/secret-equal.ts`               |
| External Content Wrapping                 | Gut       | `src/security/external-content.ts`           |
| Sandbox Path Validation + Symlink Guard   | Gut       | `src/agents/sandbox-paths.ts`                |
| Exec Obfuscation Detection                | Gut       | `src/agents/exec-obfuscation-detect.ts`      |
| 9-Layer Tool Policy Pipeline              | Gut       | `src/agents/tool-policy-pipeline.ts`         |
| Log Redaction (17 Patterns)               | Gut       | `src/logging/redact.ts`                      |
| Env-Var Sanitization (Sandbox)            | Gut       | `src/agents/sandbox/sanitize-env-vars.ts`    |
| Owner-Only Tool Gating                    | Gut       | `src/agents/tool-policy.ts`                  |
| Security Audit CLI                        | Gut       | `src/security/audit.ts` (290+ Zeilen Checks) |
| Subagent Tool Restrictions                | Gut       | `src/agents/pi-tools.policy.ts`              |
| File Permission Enforcement (0o600/0o700) | Gut       | `src/infra/json-file.ts`                     |

---

## Nächste Schritte: Hardening-Plan (Schritt 2)

Basierend auf diesem Audit, die Prioritäten für `clawguard/hardened-v0`:

1. **Netzwerk-Härtung:** MS Teams + Nextcloud Talk Bind-Fixes, Gateway Silent-Fallback-Entfernung
2. **Auth-Erzwingung:** `auth.mode: "none"` entfernen, Token-Min-Länge 32, Default-Auth-Pflicht
3. **Sandbox-Default:** `workspaceOnly: true`, Sandbox-Mode Default
4. **Tool-Risiko-Klassifikation:** LOW/MEDIUM/HIGH/CRITICAL Mapping, Human Approval für HIGH+
5. **Statische Blocklist:** Shell-Befehle filtern, `src/clawguard/security/blocklist.ts`
6. **Plugin-Härtung:** Nur lokale Sources, Code-Scanner-Enforcement, Manifest-Pflicht
7. **Compliance-Logging:** JSONL mit Hash-Chain, risk_level, trust_context
8. **ClawGuard-Konfiguration:** Zentrale Config `src/clawguard/config.ts`

---

_Dieses Audit wurde automatisiert erstellt und sollte durch manuelle Überprüfung validiert werden._
_Axon Knowledge Graph Coverage: 22.819 Symbole, 119.310 Beziehungen, 92 Community-Cluster._
