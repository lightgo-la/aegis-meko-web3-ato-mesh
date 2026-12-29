# AEGIS-MEKO: Architecture, Meko Usage & Benchmark Report

**ContextCon: Remember Everything (Challenge 3: Remember the Attacker)**

---

## 1. System Architecture

```mermaid
flowchart TD
    Stream["2,000 Chronological Web3 Events + EIP-1193 Pre-Sign RPC Firewall"] --> PG[("PostgreSQL Ledger (Users, Events, Sandbox Tables, CRX & Subnet Velocity SQL)")]
    PG --> Gate["Tier 1 Fast Gate (~99.15% Benign Traffic Filtered)"]
    Gate --> Router["Rust (Axum) Async Event Router + SSE Stream"]
    Router --> A1["Login Agent (Cred Stuffing / Tor / API Key)"]
    Router --> A2["Device Agent (CRX SHA-256 Digest / Permissions / Headless)"]
    Router --> A3["Support Agent (2FA, Passkey & Whitelist Bypass / Ticket NLP)"]
    Router --> A4["On-Chain Tx Agent (7 ABI Selectors + EIP-712 Permit2/Seaport/EIP-3009)"]

    A1 & A2 & A3 & A4 <-->|"Tier 2: memory_add / context_search / memory_get_all"| DPA["Meko Datapack A: web3-risk-signals"]
    A1 & A2 & A3 & A4 <-->|"Tier 2: knowledgebase_search / memory_promote"| DPB["Meko Datapack B: web3-confirmed-patterns"]
    PG <-->|"Live SQL Velocity + account_status Lock"| A1 & A2 & A3 & A4
    A1 & A2 & A3 & A4 --> LLM["Tier 3: Neuro-Symbolic Grey-Zone Adjudicator (Score 24..75 JSON + Anti-Poisoning Floor)"]
    LLM --> Counter["Web3 Active Countermeasures (ERC-20/NFT Revoke, Permit2 Lockdown/Nonce Invalidate + SIEM JSON)"]
    Copilot["5th Agent: AI Security Copilot (analyst_copilot_agent)"] <-->|"Live RAG + HITL memory_promote + Decision Trace"| DPA & DPB & PG
```

---

## 2. Meko Feature Matrix

| Meko Pillar | Implementation in AEGIS-MEKO |
| :--- | :--- |
| **Separate Datapacks** | `web3-risk-signals` holds active per-account risk signals and `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails; `web3-confirmed-patterns` isolates vetted fraud playbooks and promoted attacker signatures. |
| **3-Tier Neuro-Symbolic Pipeline** | Tier 1 filters benign baseline traffic (~99%) on the deterministic Rust fast path; Tier 2 correlates `web3-risk-signals`, `web3-confirmed-patterns`, and PostgreSQL SQL velocity concurrently; Tier 3 applies structured JSON LLM grey-zone adjudication (`24..75` score band) bounded by anti-poisoning guardrails. |
| **Native EVM Calldata & EIP-712 Firewall** | `backend/src/web3.rs` & `POST /api/web3/intercept` decode raw `eth_sendTransaction` ABI selectors (`0x095ea7b3`, `0x39509351`, `0x8fcbaf0c`, `0xa22cb465`, `0xd505accf`, `0xa9059cbb`, `0x23b872dd`) and `eth_signTypedData*` payloads (`Permit2` `PermitSingle`/`PermitBatch`/`PermitTransferFrom`/`PermitWitnessTransferFrom`, `EIP-2612`/DAI `Permit`, `EIP-3009` `TransferWithAuthorization`, and `Seaport` `OrderComponents`) pre-signature, returning `ERC-20`/`ERC-721` revoke, `Permit2.lockdown` (`0xcc53287f`), or `Permit2.invalidateUnorderedNonces` (`0x3ff9dcb1`) countermeasure calldata. |
| **CRX Manifest SHA-256 & Cross-Subnet Herd Immunity** | `device_agent` verifies wallet extension CRX SHA-256 digests (`MetaMask`, `Rabby`, `Phantom`, `CoinbaseWallet`) and dangerous permission hooks (`eth_sign_raw`, `permit2_auto_approve`, `seed_clipboard_hook`, `background_rpc_hijack`). When `ATO-RING-01` is blocked at Step 2, `threat_intel_agent` promotes the compromised CRX digest and IOCs to `web3-confirmed-patterns` with zero-sleep write-through consistency, blocking `ATO-RING-02..04` at **Step 1/4** even across rotating `/24` subnets. |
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
| **LLM Token Footprint** | `138,880` | **`53,421`** (`2.60x` lower; **`6,379,400+` Meko Cloud tokens saved**) |
| **Web3 Assets Protected** | `$0` | **`$194,421`** (`$194,420.72`) |

---

## 4. Three Decision Trace Walkthroughs

1. **`ALLOW` (Benign Edge Case: Passkey Travel)**:
   - User `usr_081` logs in from Tokyo (`JP`, baseline `KR`) with `passkey_verified=true`, followed by a whitelisted cold-wallet transfer.
   - `login_agent` checks Meko (`0` prior risk signals, `0` attacker IOC matches) and PostgreSQL (`1` subnet user). Score `10 < 32` -> **`ALLOW`**, zero false positives, zero memory pollution.
2. **`STEP_UP` (Early Reconnaissance: Slow-Burn Step 1 / Novel Ring Step 1)**:
   - `ATO-SLOW-01` Step 1: 6 failed credential-stuffing attempts + geo jump `JP -> RO` (`score = 35`).
   - `login_agent` triggers **`STEP_UP`**, updates PostgreSQL `users.account_status = 'STEP_UP'`, and writes a structured risk signal to `web3-risk-signals`.
3. **`BLOCK` (Cross-Channel Correlation, Self-Learning & Web3 Countermeasures)**:
   - `ATO-SLOW-01` Step 2 (`38m` later): `device_agent` sees tampered `MetaMask/12.8.1` CRX SHA-256 digest + high-risk permission hooks + headless browser (`local = 56`), retrieves `login_agent`'s Meko risk signal (`+28`) -> `score = 84 >= 75` -> **`BLOCK` 3 steps before the `MAX_UINT256` drain.**
   - `ATO-RING-01` -> `ATO-RING-02..04`: `ATO-RING-01` is blocked at Step 2 and auto-promotes tampered `Rabby/0.92.98` CRX digest (`194.26.135.0/24`) to `web3-confirmed-patterns`; `ATO-RING-02..04` match the auto-learned signature + Postgres cross-account velocity SQL and are blocked immediately at **Step 1/4**, outputting copy-ready countermeasure calldata (`0x095ea7b3...` / `0xcc53287f...` / `0x3ff9dcb1...`) and SIEM freeze JSON.
