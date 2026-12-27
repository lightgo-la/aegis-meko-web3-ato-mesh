# AEGIS-MEKO: Architecture, Meko Usage & Benchmark Report

**ContextCon: Remember Everything — Challenge 3 (Remember the Attacker)**

---

## 1. System Architecture

```mermaid
flowchart TD
    Stream["2,000 Chronological Web3 Events + Live Defense Sandbox"] --> PG[("PostgreSQL Ledger\n(Users, Events, Sandbox Tables, Velocity SQL)")]
    PG --> Gate["2-Tier Cognitive Gate (99.15% Clean Noise Filtered)"]
    Gate --> Router["Rust (Axum) Async Event Router"]
    Router --> A1["Login Agent\n(Cred Stuffing / Tor / API Key)"]
    Router --> A2["Device Agent\n(Spoofed Wallet Ext / Headless)"]
    Router --> A3["Support Agent\n(2FA & Whitelist Bypass)"]
    Router --> A4["On-Chain Tx Agent\n(Dust Probe / MAX_UINT256 Approve)"]

    A1 & A2 & A3 & A4 <-->|"memory_add / context_search / memory_get_all\n(Risk Signals & [FP-CLEARED] Guardrails)"| DPA["Meko Datapack A:\nweb3-risk-signals"]
    A1 & A2 & A3 & A4 <-->|"knowledgebase_search / memory_promote\n(Hybrid KB + Herd Immunity)"| DPB["Meko Datapack B:\nweb3-confirmed-patterns"]
    PG <-->|"Live SQL Velocity + account_status Lock"| A1 & A2 & A3 & A4
    A4 --> Counter["Web3 Active Countermeasures\n(ERC-20 Revoke Calldata + SIEM Freeze JSON)"]
    Copilot["5th Agent: AI Security Copilot\n(analyst_copilot_agent · Claude Haiku 5.5)"] <-->|"Live RAG + HITL memory_promote\n+ Decision Trace"| DPA & DPB & PG
```

---

## 2. Full-Stack Meko Feature Matrix (30% Judging Criterion)

| Meko Pillar | Implementation in AEGIS-MEKO |
| :--- | :--- |
| **Separate Datapacks** | `web3-risk-signals` holds active per-account risk signals and `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails; `web3-confirmed-patterns` isolates vetted fraud playbooks and promoted attacker signatures. |
| **2-Tier Cognitive Gate & Collective Memory** | Benign baseline traffic (~99.15% of events) stays on the local Rust + Postgres fast path; only genuine risk signals (`score >= 18`) are written to Meko via `memory_add` and retrieved concurrently via `context_search` + strongly-consistent `memory_get_all`. |
| **Knowledge Base & Hybrid Retrieval** | `playbooks/web3_ato_playbook.md` is indexed in `web3-confirmed-patterns` and queried via hybrid `knowledgebase_search` (semantic behavior + exact IOCs like `AS205100`, `0xdeadbeef...`). |
| **Self-Learning & Fraud Ring Herd Immunity** | When `ATO-RING-01` (using `ext_walletconnect_drainer_v3` on `194.26.135.0/24`) is blocked at Step 2, `threat_intel_agent` promotes the IOC into `web3-confirmed-patterns` (`memory_promote`). Victims `ATO-RING-02..04` are immediately blocked at **Step 1/4**. The same herd-immunity loop executes live in the **Live Sandbox** tab. |
| **Anti-Poisoning Memory Governance** | Analysts and Adaptive Passkey challenges record `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` clearances in `web3-risk-signals`, scoped per run epoch + user + device/subnet, and strictly blocked from attenuating hard malicious IOCs (`ext_*` spoofed extensions, headless automation, `MAX_UINT256` drainers). |
| **AI Security Copilot & HITL Collaboration (`analyst_copilot_agent`)** | Interactive AI Assistant (`POST /api/assistant/chat`) queries both Meko Datapacks + live PostgreSQL SQL telemetry across Claude Haiku 5.5, OpenCode Zen, OpenAI, Gemini, or Heuristic engines, logs its own Meko traces & token usage, and lets human analysts promote rules back into shared memory (`POST /api/assistant/memorize`). |
| **Decision Traces, Countermeasures & Multi-Format Artifacts** | Each agent records `conversation_add_message` + `track_token_usage`, linked to Meko `/decision-trace`. `BLOCK` decisions auto-generate **138-char ABI-encoded ERC-20 `approve(spender, 0)` revoke calldata** (`0x095ea7b3...`) + **SIEM freeze webhook JSON**. `GET /api/export` supports **PDF, TXT, CSV, JSON, XML** and `POST /api/artifacts/export` archives to Meko `artifact_put`. |
| **Postgres Inside the Context** | Agents blend live PostgreSQL SQL queries for cross-account `/24` IP subnet velocity, malicious extension spread, and relational `users.account_status` / `live_sandbox_accounts.account_status` locks (`NORMAL` -> `STEP_UP` -> `BLOCKED`). |

---

## 3. Quantitative Benchmark (`Without Meko` vs `With Meko`)

Evaluated on the identical 2,000-event chronological stream (`120` Web3 accounts, `12` multi-step ATO attacks totaling `$194,420.72` at risk, plus `20` benign travel & hardware-upgrade edge cases):

| Metric | Without Meko (Isolated Agents) | With Meko + Postgres Context |
| :--- | :---: | :---: |
| **Attacks Caught Before Takeover** | `0 / 12` (`0%`) | **`12 / 12` (`100%`)** |
| **Avg Steps Early Caught** | `0.00 steps` (only flagged at final drain) | **`2.92 steps earlier`** |
| **False Positives (1,948 Benign Events)** | `0` | **`0`** (`0.0%` FP on travel/new-device edge cases) |
| **Signals Written to Meko** | `0` | **`17` risk signals** (99.15% noise filtered) |
| **LLM Token Footprint** | `138,880` | **`53,421`** (`2.60x` lower; **`6,304,400+` Meko Cloud tokens saved**) |
| **Web3 Assets Protected** | `$0` | **`$194,421`** (`$194,420.72`) |

---

## 4. Three Decision Trace Walkthroughs

1. **`ALLOW` (Benign Edge Case — Passkey Travel)**:
   - User `usr_081` logs in from Tokyo (`JP`, baseline `KR`) with `passkey_verified=true`, followed by a whitelisted cold-wallet transfer.
   - `login_agent` checks Meko (`0` prior risk signals, `0` attacker IOC matches) and PostgreSQL (`1` subnet user). Score `10 < 32` ➔ **`ALLOW`**, zero false positives, zero memory pollution.
2. **`STEP_UP` (Early Reconnaissance — Slow-Burn Step 1 / Novel Ring Step 1)**:
   - `ATO-SLOW-01` Step 1: 6 failed credential-stuffing attempts + geo jump `JP -> RO` (`score = 35`).
   - `login_agent` triggers **`STEP_UP`**, updates PostgreSQL `users.account_status = 'STEP_UP'`, and writes a structured risk signal to `web3-risk-signals`.
3. **`BLOCK` (Cross-Channel Correlation, Self-Learning & Web3 Countermeasures)**:
   - `ATO-SLOW-01` Step 2 (`38m` later): `device_agent` sees spoofed `ext_metamask_clone_v1` + headless browser (`local = 56`), retrieves `login_agent`'s Meko risk signal (`+28`) ➔ `score = 84 >= 75` ➔ **`BLOCK` 3 steps before the `MAX_UINT256` drain!**
   - `ATO-RING-01` -> `ATO-RING-02..04`: `ATO-RING-01` is blocked at Step 2 and auto-promotes `ext_walletconnect_drainer_v3` (`194.26.135.0/24`) to `web3-confirmed-patterns`; `ATO-RING-02..04` match the auto-learned signature + Postgres cross-account velocity SQL and are blocked immediately at **Step 1/4**, outputting copy-ready ERC-20 `approve(spender, 0)` revoke calldata (`0x095ea7b3...`) and SIEM freeze JSON.
