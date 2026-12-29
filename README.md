# AEGIS-MEKO: Cross-Channel Web3 Account Takeover Defense Mesh

![Google Antigravity IDE](https://custom-icon-badges.demolab.com/badge/Google%20Antigravity%20IDE-4285F4?style=for-the-badge&logo=google-antigravity&logoColor=white)
![Antigravity CLI](https://custom-icon-badges.demolab.com/badge/Antigravity%20CLI-1A73E8?style=for-the-badge&logo=google-antigravity&logoColor=white)
![Meko](https://img.shields.io/badge/Meko-111827?style=for-the-badge&logo=cloudflare&logoColor=white)
![Rust Axum](https://img.shields.io/badge/Rust-Axum%200.7-000000?style=for-the-badge&logo=rust&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?style=for-the-badge&logo=postgresql&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-15.1-000000?style=for-the-badge&logo=next.js&logoColor=white)

Built for **ContextCon: Remember Everything (Challenge 3: Remember the Attacker)**.

**AEGIS-MEKO** is an autonomous 5-agent Web3 Account Takeover (ATO) and wallet-drainer defense platform powered by a **Rust (`Axum`)** real-time stream & EIP-1193 RPC firewall engine, **PostgreSQL** behavioral baseline & In-Context SQL velocity ledger, **Next.js 15** Security Operations Center (SOC) dashboard, and **Meko Cloud** as the governed Dual-Datapack shared memory, self-learning threat knowledge base, and auditable decision-trace layer.

- **Live Interactive Showcase (GitHub Pages)**: [`https://lightgo-la.github.io/aegis-meko-web3-ato-mesh/`](https://lightgo-la.github.io/aegis-meko-web3-ato-mesh/)
- **Demo Video (< 5 min, 3m 50s)**: [`https://youtu.be/3NrUvvkXRWs`](https://youtu.be/3NrUvvkXRWs)

---

## Why Web3 ATO Requires Collective Memory

On-chain drains (`ERC-20 approve(MAX_UINT256)`, gasless `Permit2` / `EIP-2612` / `EIP-3009` signatures, and zero-consideration `Seaport` orders) are **instant and irreversible**. Sophisticated attackers deliberately stay below single-channel block thresholds by splitting reconnaissance across isolated silos:

1. **Login Channel**: Low-rate credential stuffing, Tor/proxy exit login, or withdraw-scoped API key creation (`score 20–58`).
2. **Device Channel**: Trojanized Chrome extension CRX manifest digest, dangerous permission hooks, or headless automation (`score 26–56`).
3. **Support Channel**: Urgent social-engineering ticket requesting 2FA/Passkey reset and 24-hour withdrawal whitelist cooldown bypass (`score 34–48`).
4. **On-Chain Transaction Channel**: `$1.50` / `0.001 ETH` micro dust probe followed minutes later by a full-balance token drain (`score >= 80`, **too late**).

Without shared memory, each isolated channel agent sees an ambiguous local anomaly (`< 75` block threshold) and fails to stop the takeover before the final drain (`0 / 12` caught early). **AEGIS-MEKO** connects all 4 detection agents + 1 AI Security Copilot through **Meko Dual-Datapacks** and **PostgreSQL In-Context SQL**, intercepting **`12 / 12 (100%)`** multi-step takeovers an average of **`2.92` steps before asset loss** with **`0` false positives**.

---

## System Architecture

```mermaid
flowchart TD
    Stream["2,000 Chronological Web3 Events + EIP-1193 Pre-Sign RPC Firewall"] --> PG[("PostgreSQL 16 Ledger (Profiles, Events, Sandbox, Subnet & CRX Velocity SQL)")]
    PG --> Gate["Tier 1 Deterministic Fast Gate (~99.15% Benign Traffic Filtered)"]
    Gate --> Router["Rust Axum Async Router + SSE Benchmark Stream"]

    Router --> A1["login_agent (Cred Stuffing, Tor ASN, Geo Jump, API Key)"]
    Router --> A2["device_agent (CRX SHA-256 Digest, Permission Hooks, Headless)"]
    Router --> A3["support_agent (2FA/Passkey Reset, Whitelist Bypass, Ticket NLP)"]
    Router --> A4["transaction_agent (7 ABI Selectors + EIP-712 Permit2/Seaport/EIP-3009)"]

    A1 & A2 & A3 & A4 <-->|"Tier 2: memory_add, context_search, memory_get_all"| DPA["Meko Datapack A: web3-risk-signals (Signals & Guardrails)"]
    A1 & A2 & A3 & A4 <-->|"Tier 2: knowledgebase_search, memory_promote"| DPB["Meko Datapack B: web3-confirmed-patterns (Playbook KB & Learned Rings)"]
    PG <-->|"Live /24 Subnet & CRX Spread SQL + account_status Lock"| A1 & A2 & A3 & A4

    A1 & A2 & A3 & A4 --> LLM["Tier 3: Grey-Zone LLM Adjudicator (Score 24..75 JSON + Anti-Poisoning Floor)"]
    LLM --> Counter["Active Countermeasures (Revoke / Lockdown / Nonce Invalidate + SIEM JSON)"]

    Copilot["5th Agent: analyst_copilot_agent (Claude, OpenCode, OpenAI, Gemini, Heuristic)"] <-->|"Grounded RAG + HITL memory_promote + Decision Trace"| DPA & DPB & PG
```

### Core Architectural Layers

1. **PostgreSQL Behavioral Ledger & In-Context SQL (`db/schema.sql`, `backend/src/bootstrap.rs`)**
   - Stores **120 Web3 user profiles** (home city/country, baseline IP prefix, device hash, average transaction USD, portfolio balance, EIP-55 whitelisted cold vaults, relational `account_status`) and **2,000 chronological events** across `login`, `device`, `support`, and `transaction`.
   - Executes live SQL velocity telemetry during evaluation: `/24` IPv4, `/48` IPv6, and `::ffff:` IPv4-mapped subnet spread across distinct accounts, compromised CRX SHA-256 / spoofed `ext_*` extension spread, and transactional `NORMAL -> STEP_UP -> BLOCKED` state transitions.
   - Persists interactive sandbox accounts (`live_sandbox_accounts`), evaluations (`live_sandbox_events`), and restart-resilient session metadata (`live_sandbox_meta`: Meko conversation IDs, `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails, failed step-up patterns, and HITL analyst rules).

2. **5 Specialized Agents (`backend/src/agents.rs`, `backend/src/copilot.rs`)**
   - `login_agent`: Detects credential-stuffing bursts (`failed_attempts_15m >= 3`), Tor/VPN exit ASNs, impossible travel geo jumps (with WebAuthn Passkey travel attenuation), and withdraw-scoped API key creation (`api_key_creation_anomaly`).
   - `device_agent`: Verifies wallet extension CRX SHA-256 digests against official store manifests (`MetaMask/12.8.1`, `Rabby/0.92.98`, `Phantom/24.18.0`, `CoinbaseWallet/3.94.0`), blocks high-risk extension permission hooks (`eth_sign_raw`, `permit2_auto_approve`, `seed_clipboard_hook`, `background_rpc_hijack`), flags spoofed `ext_*` clones, unrecognized device hashes (attenuated by hardware key attestation), and headless automation (`HeadlessChrome`, `Playwright`, `Puppeteer`, `Selenium`).
   - `support_agent`: Flags security downgrade actions (`2FA`, `MFA`, `OTP`, `Passkey`, `Recovery`, `Whitelist` cooldown bypass) and inspects support ticket transcripts for social-engineering urgency markers.
   - `transaction_agent`: Decodes raw EVM hex calldata and gasless EIP-712 typed-data payloads pre-signature, detects micro dust probes (`<= $5` or `*_PROBE`), exact-balance / unlimited approvals, abnormal balance drain ratios (`>= 60%` of balance, `>= 6x` baseline spike, `$0`-balance high-value exits, or malformed negative/non-finite amounts), and synthesizes executable revocation calldata.
   - `analyst_copilot_agent`: Interactive investigation assistant (`POST /api/assistant/chat`) grounded in live Meko Dual-Datapack retrieval + PostgreSQL facts across selectable AI providers, with **Human-in-the-Loop (HITL)** rule promotion (`POST /api/assistant/memorize`).

3. **3-Tier Neuro-Symbolic Pipeline & Governed Dual-Datapacks (`backend/src/meko.rs`, `backend/src/agents.rs`)**
   - **Tier 1 (Deterministic Fast Gate)**: `99.15%` of clean baseline traffic exits on the Rust fast path (`~18–20` estimated tokens, `0` Meko writes), preventing memory noise pollution.
   - **Tier 2 (Meko Dual-Datapack + Postgres SQL Correlation)**:
     - **Datapack A (`web3-risk-signals`)**: Stores active per-account risk signals and epoch/user/device-scoped `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails (`memory_add`, `context_search`, plus paginated `memory_get_all` up to 500 records).
     - **Datapack B (`web3-confirmed-patterns`)**: Stores [`playbooks/web3_ato_playbook.md`](playbooks/web3_ato_playbook.md), seeded threat intel (`PAT-DRAINER-01`, `PAT-RING-02`), auto-promoted fraud-ring IOCs, and HITL analyst rules (`knowledgebase_search`, `memory_promote`, plus zero-sleep write-through caching).
   - **Tier 3 (Grey-Zone LLM Adjudication)**: Borderline signals in the `24..75` risk band invoke structured JSON adjudication (`score_delta` clamped to `-20..+35` + 1-sentence analyst brief). Hard malicious IOCs and confirmed Meko pattern hits enforce a non-negative `score_delta >= 0` floor so prompt injection or benign history can never downgrade an active drainer.

---

## 2,000-Event A/B Benchmark Results (`Without Meko` vs `With Meko`)

Evaluated across the identical chronological stream of **2,000 Web3 events** spanning **120 accounts**, **12 multi-step ATO attack cases** (`$194,420.72` total treasury at risk), and **20 planted benign edge cases** (10 overseas WebAuthn Passkey travel sessions + 10 attested hardware wallet upgrades):

| Metric | Without Meko (Isolated Agents) | With Meko + Postgres Context | Delta / Impact |
| :--- | :---: | :---: | :---: |
| **Attacks Caught Before Takeover** | `0 / 12` (`0.0%`) | **`12 / 12` (`100.0%`)** | **`+12` pre-drain interceptions** |
| **Missed Takeovers** | `12` | **`0`** | **`100%` drain elimination** |
| **Average Lead Time Before Drain** | `0.00 steps` (flagged at drain) | **`+2.92 steps earlier`** | **Stopped during recon/setup** |
| **False Positives (`1,948` Benign Events)** | `0 / 1,948` (`0.0%`) | **`0 / 1,948` (`0.0%`)** | **Zero false account locks** |
| **Risk Signals Written to Meko** | `0` | **`17` signals** | **`99.15%` benign noise filtered** |
| **Agent LLM Token Footprint** | `138,880` tokens | **`53,421` tokens** | **`2.60x` lower (`-61.5%` tokens)** |
| **Meko Cloud Hybrid Tokens Saved** | — | **`6,379,400+` tokens saved** | **`79.8%–93.5%` context compression** |
| **Web3 Treasury Assets Protected** | `$0` | **`$194,421` (`$194,420.72`)** | **Full victim balance preserved** |

### Breakdown by Attack Vector Family

| Scenario Family | Cases | Steps | Attack Chain | Without Meko | With Meko + Postgres |
| :--- | :---: | :---: | :--- | :---: | :---: |
| **Slow-Burn Cross-Channel ATO** (`ato_slow_burn`) | `ATO-SLOW-01..04` | 5 | Login stuffing -> Tampered CRX device -> Support 2FA/whitelist reset -> Dust probe -> `MAX_UINT256` drain | Reached Step 5/5 | **Blocked @ Step 2/5 (`+3` steps early)** via `login` + `device` Meko signal correlation |
| **Known Drainer Infrastructure** (`ato_repeat_attacker`) | `ATO-REPEAT-01..04` | 4 | Tor `AS205100` login (`dev_hijack_phantom_99`) -> Support 2FA reset -> `0.001 ETH` probe -> `Permit2` Inferno drain | Reached Step 4/4 | **Blocked @ Step 1/4 (`+3` steps early)** via `PAT-DRAINER-01` KB retrieval |
| **Unseeded Novel Fraud Ring** (`ato_fraud_ring`) | `ATO-RING-01..04` | 4 | Trojanized `Rabby` CRX attach -> Withdraw API key -> `$1.50` USDC probe -> Bridge exit drain | Reached Step 4/4 | **`ATO-RING-01` Blocked @ Step 2/4 (`memory_promote`) -> `ATO-RING-02..04` Blocked @ Step 1/4 (Herd Immunity)** |

---

## Meko Integration Across All 6 Context Pillars

| Meko Context Pillar | MCP Tools / REST Endpoints Used | Purpose in AEGIS-MEKO |
| :--- | :--- | :--- |
| **1. Governed Collective Memory** | `memory_add`, `memory_get_all` (paginated), `context_search` | Shares structured cross-channel risk signals and `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails in `web3-risk-signals`. |
| **2. Hybrid Threat Knowledge Base** | `knowledgebase_upload_document`, `knowledgebase_document_status`, `knowledgebase_search` | Indexes `playbooks/web3_ato_playbook.md` and queries semantic rules + exact IOC tokens (`ASN`, `CRX SHA-256`, EVM addresses, `/24` subnets) in `web3-confirmed-patterns`. |
| **3. Autonomous & HITL Self-Learning** | `memory_promote`, `selflearning_status`, `selflearning_query_log`, `selflearning_shortfalls`, `selflearning_verify` | Auto-promotes novel fraud-ring IOCs (`ATO-RING-01 -> 02..04`) and analyst HITL rules into shared memory; verifies retrieval quality improvements live from the dashboard. |
| **4. Multi-Agent Conversations** | `conversation_create`, `conversation_add_message` | Maintains dedicated Meko conversation streams per channel agent (`login`, `device`, `support`, `transaction`, `threat_intel`, `analyst_copilot`) across benchmark and sandbox epochs. |
| **5. Decision Tracing & Token Metering** | `track_token_usage`, `GET /api/v1/datapacks/{id}/conversations/{cid}/messages/{mid}/decision-trace`, `/metrics`, `/token-savings` | Links every flagged verdict to its Meko Cloud decision trace, retrieval provenance, and BPE/LLM token savings telemetry. |
| **6. Compliance Artifacts** | `artifact_put` | Archives full multi-format audit bundles (`PDF`, `TXT`, `CSV`, `JSON`, `XML`) directly into Meko Cloud datapack storage (`POST /api/artifacts/export`). |

---

## Web3 Pre-Sign Firewall & Protocol Coverage (`backend/src/web3.rs`)

`POST /api/web3/intercept` acts as an **EIP-1193 Pre-Sign JSON-RPC Firewall** for `eth_sendTransaction`, `eth_signTransaction`, `eth_signTypedData_v4`, `eth_signTypedData_v3`, and `eth_signTypedData` (supporting `dry_run: true` zero-mutation preflight checks and fail-closed `context` validation):

| Protocol / Payload | Selector / EIP-712 Type | Threat Signatures Detected | Synthesized Countermeasure |
| :--- | :--- | :--- | :--- |
| **ERC-20 `approve`** | `0x095ea7b3` | Unlimited (`>= 2^96`: `MAX_UINT256`, `MAX_UINT128`, `MAX_UINT96`) & unwhitelisted bounded approvals (`approve(spender, 0)` revocations allowed) | `0x095ea7b3...00` (`approve(spender, 0)`, 138-char ABI hex) |
| **ERC-20 `increaseAllowance`** | `0x39509351` | Unlimited (`>= 2^96`) & unwhitelisted allowance escalations | `0x095ea7b3...00` (`approve(spender, 0)`) |
| **DAI `permit` (Calldata)** | `0x8fcbaf0c` | On-chain boolean `allowed=true` gasless allowance drainers & far-future expiries (`> year 2096`) | `0x095ea7b3...00` (`approve(spender, 0)`) |
| **EIP-2612 `permit` (Calldata & EIP-712)** | `0xd505accf` / `Permit` | Off-chain & on-chain `Permit` signatures (including DAI boolean `allowed: true`, bounded exact-balance drains, & unbounded deadlines) | `0x095ea7b3...00` (`approve(spender, 0)`) |
| **ERC-721 / ERC-1155 `setApprovalForAll`** | `0xa22cb465` | Collection-wide operator hijack (`approved=true`) | `0xa22cb465...00` (`setApprovalForAll(operator, false)`) |
| **Uniswap `Permit2` AllowanceTransfer** | `PermitSingle`, `PermitBatch` | `MAX_UINT160` approvals, bounded unwhitelisted permits, `MAX_UINT48` expirations, and multi-token decoy batches | `0xcc53287f...` (`Permit2.lockdown((address,address)[])` batch ABI hex) |
| **Uniswap `Permit2` SignatureTransfer** | `PermitTransferFrom`, `PermitBatchTransferFrom`, `PermitWitnessTransferFrom`, `PermitBatchWitnessTransferFrom` | Single, batch, and witness gasless signature transfers with full 256-bit unordered nonces | `0x3ff9dcb1...` (`Permit2.invalidateUnorderedNonces(uint248,uint256)`) |
| **EIP-3009 Gasless Stablecoin Transfer** | `TransferWithAuthorization`, `ReceiveWithAuthorization` | Gasless USDC/EURC authorization drains & unbounded `validBefore` windows | `SESSION_FREEZE` + SIEM emergency hold |
| **Seaport NFT / Token Orders** | `OrderComponents` (`Seaport`) | Zero-consideration drains, consideration recipient-redirect drains (`offerer` excluded), and Dutch-auction-to-zero (`endAmount: "0"`) drains | `SESSION_FREEZE` + SIEM emergency hold |
| **ERC-20 / Native Value Exits** | `0xa9059cbb` (`transfer`), `0x23b872dd` (`transferFrom`), native `value` | Micro dust probes (`<= $5`), bridge exits, `>= 60%` balance sweeps, `>= 6x` average spikes | `SESSION_FREEZE` + 24h withdrawal pause |

---

## Security & Memory Governance Hardening

- **Anti-Poisoning Memory Governance**: `[FP-CLEARED]` and `[PASSKEY-VERIFIED]` clearances are prefix-anchored, scrubbed from attacker-controlled fields (`scrub_poison_markers`), scoped to `(run_id, user_id, device_hash | ip_subnet)`, capped below `BLOCK` in grey-zone adjudication, and bypassed completely whenever a hard malicious IOC (`crx_sha256` mismatch, dangerous permissions, `ext_*` clone, headless browser, `MAX_UINT256`/`Permit2` drainer, or confirmed attacker pattern) is present.
- **DNS-Pinned Multi-Provider SSRF Defense (`backend/src/llm.rs`)**: Validates custom LLM `base_url` overrides via WHATWG URL parsing, blocks redirects (`Policy::none()`), prevents stored API-key exfiltration across host changes, blocks cloud metadata and reserved/private ranges (`0.0.0.0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `198.18/15`, `240/4`, plus IPv6 loopback, ULA `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`, IPv4-mapped/compatible, NAT64 `64:ff9b::`, 6to4 `2002::/16`, Teredo `2001:0000::/32`, and RFC-5180 `2001:2::/48`), and pins resolved DNS socket addresses on custom endpoints.
- **Fail-Closed Auth, Rate Limiting & SQL Safety (`backend/src/routes.rs`)**: Constant-time `X-Admin-Key` / `Bearer` token verification when `ADMIN_API_KEY` is configured, separate public/admin sliding-window RPM rate limiters, 512 KB request body limit, strict parameterized SQL + escaped `LIKE` patterns, and atomic PostgreSQL transactions for benchmark runs.
- **Hybrid Live-First + Static Snapshot Failover (`frontend/src/lib/demoApi.ts`)**: Automatically probes cloud backends with a 30-second offline cooldown recovery and transparently fails over to a full browser-side Web3 decoder, sandbox state machine, and verified 2,000-event snapshot engine for zero-downtime demos on GitHub Pages.

---

## SOC Dashboard Views & Interactive Features

1. **ATO Case Comparison (`CasesTable.tsx`)**: Side-by-side `Without Meko` vs `With Meko` step chains across all 12 ATO cases, scenario filters, risk/lead-time sorting, inline Before/After drawers, one-click `Ask AI`, and scoped table exports.
2. **4-Agent Signal Replay (`ReplayMesh.tsx`)**: Interactive timeline scrubber and auto-play visualizer highlighting `Prior Signal Writer (memory_add)` vs `Active Evaluator (context_search)` and exact score composition.
3. **Decision Trace Audit (`TraceInspector.tsx`)**: Proportional stacked risk-score breakdown bar (`32` `STEP_UP` / `75` `BLOCK` thresholds), PostgreSQL In-Context SQL cards, Meko retrieval provenance, copy-ready countermeasure hex calldata, SIEM freeze webhook JSON, and chronological account timeline.
4. **Meko Self-Learning Telemetry (`MekoTelemetryPanel.tsx`)**: Live Meko token-savings & context-quality metrics, interactive **6 Context Pillars Active Across Dual-Datapacks** matrix, Fraud Ring Herd Immunity graph (`ATO-RING-01 -> 02..04`), 3-Tier gate diagnostics, live `selflearning_verify` replay button, and persistent cross-session benchmark trigger.
5. **Live Web3 Defense Sandbox (`LiveSandboxPanel.tsx`)**: 1-click 4-step herd immunity sequence, custom multi-channel & CRX/support evaluator, Adaptive WebAuthn Passkey Step-Up challenge resolver, `[FP-CLEARED]` guardrail trainer, and **6 1-click EIP-1193 Pre-Sign JSON-RPC Firewall presets** (`Permit2` Allowance & 256-bit SignatureTransfer, `Seaport` Dutch-Zero NFT drain, `EIP-3009` USDC auth, raw `0x095ea7b3` bytecode, and whitelisted Cold-Vault `ALLOW`).
6. **AI Security Copilot & Appearance Studio (`AiAssistantDrawer.tsx`, `SettingsDrawer.tsx`, `ExportMenu.tsx`)**: Multi-provider engine switcher (**Claude Haiku 5.5**, **OpenCode Zen**, **OpenAI**, **Gemini 2.5**, **Heuristic**), HITL rule promotion, 20 curated gradients + 6 tactical textures + custom wallpaper contrast controls, and 5-format exports (**PDF, TXT, CSV, JSON, XML**).

---

## REST & JSON-RPC API Reference

| Method & Path | Auth | Description |
| :--- | :---: | :--- |
| `GET /api/health` | Public | Liveness check (`?deep=true` probes Meko Datapack A & B status). |
| `GET /api/overview` | Public | Dataset totals, event-matched `with_meko` vs `without_meko` runs, Meko metrics, active LLM status. |
| `GET /api/cases` | Public | 12 ATO case comparisons (`without_meko` vs `with_meko` step lead & USD saved). |
| `GET /api/events` | Public | Paginated event stream (`limit`, `offset`, `attacks_only`, `scenario`). |
| `GET /api/runs` | Public | Recent benchmark run summaries. |
| `GET /api/runs/:run_id/decisions` | Public | Per-event agent decisions (`attacks_or_flagged_only`, `limit`). |
| `GET /api/traces/:decision_id` | Public | Full audit trace, user baseline, account timeline, Meko `/decision-trace`, countermeasure hex & SIEM JSON. |
| `GET /api/meko/telemetry` | Public | Meko token savings, KB/memory counts, `selflearning_status`, query logs, Postgres lock counts. |
| `POST /api/meko/selflearning/verify` | Admin* | Runs live Meko `selflearning_shortfalls` + `selflearning_verify` replay checks. |
| `POST /api/runs/benchmark` | Admin* | Executes synchronous `without_meko`, `with_meko`, or `both` A/B benchmark (`persistent_learning` optional). |
| `POST /api/runs/benchmark/stream` | Admin* | Streams real-time benchmark progress events over Server-Sent Events (SSE). |
| `GET /api/export` | Public | Downloads `pdf`, `txt`, `csv`, `json`, or `xml` report (`scope=full\|cases\|decisions`). |
| `POST /api/artifacts/export` | Admin* | Renders and uploads an audit report to Meko Cloud via `artifact_put`. |
| `GET /api/llm/config` | Public | Public multi-provider AI configuration status (API keys masked). |
| `POST /api/llm/config` | Admin* | Updates active AI provider, model ID, SSRF-validated `base_url`, or in-RAM API key. |
| `POST /api/llm/test` | Admin* | Tests live connectivity and latency for the selected AI provider. |
| `POST /api/assistant/chat` | Public / Admin* | Queries `analyst_copilot_agent` grounded in Meko Dual-Datapacks + Postgres facts. |
| `POST /api/assistant/memorize` | Admin* | Promotes human-verified HITL rules or signals to Meko shared memory. |
| `GET /api/live/state` | Public | Current `live_sandbox_accounts` states and recent `live_sandbox_events`. |
| `POST /api/live/evaluate` | Admin* | Evaluates a live multi-channel event against Meko Cloud + PostgreSQL sandbox tables. |
| `POST /api/live/stepup-resolve` | Admin* | Resolves a WebAuthn Passkey `STEP_UP` challenge (`verified: true` unlocks; `false` escalates to `BLOCKED`). |
| `POST /api/live/guardrail` | Admin* | Records a scoped `[FP-CLEARED]` false-positive guardrail in Meko & Postgres. |
| `POST /api/live/reset` | Admin* | Resets sandbox accounts, events, and session epoch cleanly. |
| `POST /api/web3/intercept` | Public (`dry_run`) / Admin* | EIP-1193 Pre-Sign JSON-RPC Firewall for `eth_sendTransaction` & `eth_signTypedData*`. |

*\*Admin endpoints are open in local demo mode when `ADMIN_API_KEY` is unset, and require `X-Admin-Key` (or `Authorization: Bearer`) when `ADMIN_API_KEY` is configured.*

### Example: Pre-Sign EIP-1193 JSON-RPC Firewall Call

```bash
curl -s -X POST http://127.0.0.1:8080/api/web3/intercept \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "dry_run": true,
    "method": "eth_signTypedData_v4",
    "params": [
      "0xAa1100000000000000000000000000000000aA11",
      {
        "domain": { "name": "Permit2", "chainId": 1 },
        "primaryType": "PermitSingle",
        "message": {
          "details": {
            "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "amount": "1461501637330902918203684832716283019655932542975",
            "expiration": "281474976710655",
            "nonce": 0
          },
          "spender": "0xDeadBeef0000000000000000000000000000D4A1",
          "sigDeadline": "281474976710655"
        }
      }
    ],
    "context": { "user_id": "sandbox_01", "is_tor_vpn": true }
  }'
```

---

## Repository Structure

```text
.
├── backend/
│   ├── Dockerfile                 # Multi-stage Debian slim Rust release container (non-root user)
│   ├── Cargo.toml                 # Axum 0.7, SQLx 0.8, Tokio, Reqwest (rustls), Serde arbitrary_precision
│   └── src/
│       ├── main.rs                # Startup, DB pool, CORS policy, sandbox & HITL state recovery
│       ├── bootstrap.rs           # Idempotent schema init & live_sandbox_meta persistence
│       ├── config.rs              # Multi-provider LLM & security environment configuration
│       ├── models.rs              # Domain structs, SQLx rows, API & RPC request/response models
│       ├── meko.rs                # Meko MCP JSON-RPC/SSE client & REST metrics/trace client
│       ├── web3.rs                # Native EVM ABI calldata & EIP-712 (Permit2/Seaport/EIP-3009/DAI) decoders
│       ├── agents.rs              # 4 channel agents, 3-Tier gate, Postgres velocity SQL, countermeasures
│       ├── llm.rs                 # Claude/OpenCode/OpenAI/Gemini/Heuristic gateway & DNS-pinned SSRF guard
│       ├── copilot.rs             # 5th agent (analyst_copilot_agent) grounded chat & HITL memory promotion
│       ├── export.rs              # Dependency-free ISO PDF 1.4, TXT, formula-safe CSV, JSON & XML writers
│       └── routes.rs              # 23 HTTP/SSE/JSON-RPC routes (24 handlers), auth guards, caches & rate limiters
├── frontend/
│   ├── next.config.mjs            # Dynamic SSR, standalone Docker, or static GitHub Pages export config
│   ├── vercel.json                # Vercel Next.js deployment manifest
│   ├── public/demo-snapshot/      # Verified 2,000-event snapshot & pre-rendered exports for offline failover
│   ├── scripts/
│   │   ├── qc_frontend.mjs        # 10,000-iteration score/CSS/snippet fuzz QC + demoApi regression suite
│   │   └── ui_e2e_browser.mjs     # Headless Edge/Chrome CDP E2E test (1440px desktop + 390px mobile + ARIA)
│   └── src/
│       ├── app/                   # Next.js 15 App Router entry, WAI-ARIA tabs, SSE stream handler
│       ├── components/            # KpiGrid, CasesTable, ReplayMesh, TraceInspector, MekoTelemetry, Sandbox, Copilot, Settings, Export
│       └── lib/                   # TypeScript types, score/snippet parsers, 20-gradient theme engine, hybrid demoApi
├── db/schema.sql                  # PostgreSQL 16 / YugabyteDB compatible relational schema & indexes
├── playbooks/web3_ato_playbook.md # Web3 ATO detection rules uploaded to Meko Knowledge Base
├── data/                          # Deterministic 120-user & 2,000-event synthetic dataset
├── scripts/
│   ├── generate_events.py         # Deterministic 2,000-event generator (12 ATO cases + 20 benign edge cases)
│   ├── seed_postgres.py           # Batched SQL generator & local Docker / remote psql seeder
│   ├── setup_meko.py              # Meko KB playbook uploader & historical confirmed pattern seeder
│   └── qc_qa_runner.py            # 1,000-request concurrent live HTTP/DB/RPC/Export QA runner
├── docs/
│   ├── ARCHITECTURE_AND_METRICS.md
│   ├── DEPLOYMENT_GUIDE.md
│   ├── QC_QA_REPORT.md
│   ├── PRESENTATION_SLIDES.md
│   └── DEMO_VIDEO_SCRIPT_5MIN.md
├── submission/                    # Hackathon presentation slides (.pdf / .pptx), audit exports & release bundles
├── docker-compose.yml             # Local PostgreSQL 16 container (127.0.0.1:5433)
└── render.yaml                    # Render cloud deployment blueprint for Rust backend + Postgres
```

---

## Quick Start (Local Full-Stack)

### 1. Configure Environment
Copy [`.env.example`](.env.example) to `.env` and populate `MEKO_API_KEY`, `MEKO_SIGNAL_DATAPACK_ID`, `MEKO_PATTERN_DATAPACK_ID`, `DATABASE_URL`, and an optional LLM key (`ANTHROPIC_API_KEY`, `OPENCODE_API_KEY`, `OPENAI_API_KEY`, or `GEMINI_API_KEY`; falls back automatically to deterministic `heuristic` mode with live Meko Cloud retrieval if omitted):

```bash
cp .env.example .env
```

### 2. Start PostgreSQL 16 & Seed 2,000 Web3 Events
```bash
docker compose up -d
python scripts/generate_events.py
python scripts/seed_postgres.py
```

### 3. Seed Meko Knowledge Base & Confirmed Threat Patterns
```bash
python scripts/setup_meko.py
```

### 4. Start the Rust (`Axum`) Backend (`:8080`)
```bash
cd backend
cargo test
cargo run --release
```

### 5. Start the Next.js 15 SOC Dashboard (`:3000`)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000` to run live 2,000-event A/B benchmarks, step through 4-agent signal replays, inspect 2-minute Decision Traces, test zero-day herd immunity and the EIP-1193 Pre-Sign RPC Firewall in **Live Sandbox**, and investigate cases with **AI Copilot**.

---

## Cloud & Static Showcase Deployment

- **Cloud Full-Stack (Render / Railway / Fly.io + YugabyteDB / Neon + Vercel)**: Follow the step-by-step production instructions in [`docs/DEPLOYMENT_GUIDE.md`](docs/DEPLOYMENT_GUIDE.md) using [`render.yaml`](render.yaml), [`backend/Dockerfile`](backend/Dockerfile), and [`frontend/vercel.json`](frontend/vercel.json).
- **Static Showcase Export (GitHub Pages)**:
  ```bash
  cd frontend
  NEXT_PUBLIC_STATIC_EXPORT=1 NEXT_PUBLIC_BASE_PATH=/aegis-meko-web3-ato-mesh npm run build
  ```

---

## 4-Layer Verification Suite

All 4 verification layers pass at **100%** (full defect log and reproduction details in [`docs/QC_QA_REPORT.md`](docs/QC_QA_REPORT.md)):

| Verification Layer | Command | Verified Result |
| :--- | :--- | :---: |
| **1. Rust Backend Unit + 20,000 Web3/SQL Fuzz + Strict Clippy** | `cd backend && cargo clippy --all-targets -- -D warnings && cargo test` | **31 / 31 Suites PASS (0 warnings)** |
| **2. Frontend TypeScript + 10,000 QC + `demoApi` Failover/Web3 Regressions** | `cd frontend && npx tsc --noEmit && node scripts/qc_frontend.mjs && npm run build` | **10,000 / 10,000 PASS + Build OK** |
| **3. Live 1,000-Request Concurrent HTTP / Postgres / RPC / Export QA** | `python scripts/qc_qa_runner.py` | **1,000 / 1,000 PASS (`~0.4–0.5s`)** |
| **4. Headless Browser CDP Desktop (`1440x900`) & Mobile (`390x844`) E2E** | `cd frontend && node scripts/ui_e2e_browser.mjs` | **PASSED (0 console/page/HTTP errors)** |

---

## Submission Deliverables

- **Live Interactive Showcase**: [`https://lightgo-la.github.io/aegis-meko-web3-ato-mesh/`](https://lightgo-la.github.io/aegis-meko-web3-ato-mesh/)
- **Demo Video (`3m 50s`, `< 5:00`)**: [`https://youtu.be/3NrUvvkXRWs`](https://youtu.be/3NrUvvkXRWs) (script in [`docs/DEMO_VIDEO_SCRIPT_5MIN.md`](docs/DEMO_VIDEO_SCRIPT_5MIN.md); MP4 also attached to GitHub Releases)
- **Presentation Deck**: [`submission/AEGIS_MEKO_Presentation.pdf`](submission/AEGIS_MEKO_Presentation.pdf), [`submission/AEGIS_MEKO_Presentation.pptx`](submission/AEGIS_MEKO_Presentation.pptx), and source slides [`docs/PRESENTATION_SLIDES.md`](docs/PRESENTATION_SLIDES.md)
- **Architecture, Metrics & QA Reports**: [`docs/ARCHITECTURE_AND_METRICS.md`](docs/ARCHITECTURE_AND_METRICS.md), [`docs/QC_QA_REPORT.md`](docs/QC_QA_REPORT.md), and [`docs/DEPLOYMENT_GUIDE.md`](docs/DEPLOYMENT_GUIDE.md)

---

## License

Released under the [Apache License 2.0](LICENSE).
