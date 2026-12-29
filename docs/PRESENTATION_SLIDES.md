---
marp: true
theme: default
paginate: true
---

# AEGIS-MEKO
### Cross-Channel Web3 Account Takeover Defense Mesh
**ContextCon: Remember Everything (Challenge 3: Remember the Attacker)**
Rust (`Axum`) · PostgreSQL 16 In-Context SQL · Next.js 15 SOC · Meko Cloud · Multi-LLM

---

## 1. The Problem: Account Takeover Leaves a Scattered Trail
- Web3 drains (`ERC-20 MAX_UINT256 Approve`, gasless `Permit2` / `Seaport` / `EIP-3009` signatures, bridge exits) are **instant and irreversible**.
- Attackers probe across isolated silos:
  1. **Login**: Credential stuffing / Tor exit login / withdraw-scoped API key
  2. **Device**: Trojanized CRX SHA-256 manifest (`MetaMask` / `Rabby`), dangerous permission hooks, or spoofed `ext_*` clones
  3. **Support**: 2FA/Passkey reset & withdrawal whitelist cooldown bypass
  4. **On-Chain**: `$1.50` / `0.001 ETH` dust probe -> **Full Balance Drain**
- Each signal looks ambiguous alone (`score 20–58`). Isolated agents react **too late (`0 / 12` caught early)**.

---

## 2. Architecture: 5 Agents, 2 Governed Datapacks, 3-Tier Neuro-Symbolic Gate
- **3-Tier Neuro-Symbolic Pipeline**:
  - **Tier 1 (Deterministic Fast Gate)**: Benign baseline traffic (`99.15%`) exits on the local Rust fast path with zero memory pollution.
  - **Tier 2 (Meko Dual-Datapacks + Postgres In-Context SQL)**: Correlates `web3-risk-signals`, `web3-confirmed-patterns`, and live SQL (`/24` subnet, CRX digest & extension velocity, `account_status` locks).
  - **Tier 3 (Grey-Zone LLM Adjudication)**: Borderline signals (`24..75` band) invoke structured JSON LLM reasoning bounded by hard anti-poisoning floors.
- **4 Specialized Detection Agents + Native EVM/EIP-712 Decoder + 1 AI Copilot**: `login_agent`, `device_agent` (CRX SHA-256 & permission hooks), `support_agent`, `transaction_agent` (7 ABI selectors + EIP-712 `Permit2`/`Seaport`/`EIP-3009`), and `analyst_copilot_agent`.

---

## 3. Runtime Self-Learning & Fraud Ring Herd Immunity
1. **Novel Attack (`ATO-RING-01`)**: Unseeded fraud ring (`194.26.135.0/24` + tampered `Rabby/0.92.98` CRX digest / `ext_walletconnect_drainer_v3`).
   - Step 1 (`device_agent`): `STEP_UP` -> writes signal to `web3-risk-signals`.
   - Step 2 (`login_agent`): Correlates Meko signal -> **`BLOCK` at Step 2/4** (`$23,998` saved).
2. **Auto-Promotion**: `threat_intel_agent` promotes the confirmed CRX + subnet IOC signature to `web3-confirmed-patterns` via `memory_promote` with zero-sleep write-through consistency.
3. **Zero-Day Immunity (`ATO-RING-02..04`)**: Victims #2–#4 match the newly learned pattern + Postgres velocity SQL and are **blocked on Step 1/4**.

---

## 4. Meko Integration Across Six Context Pillars
- **Memory**: Collective risk signals + anti-poisoning `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails (`memory_add`, paginated `memory_get_all`, `context_search`)
- **Knowledge**: Hybrid semantic + exact IOC playbook search (`knowledgebase_upload_document`, `knowledgebase_search`)
- **Learning**: Auto-promotion (`memory_promote`) + `selflearning_status` + live `selflearning_verify`
- **Conversations**: Per-agent dialog turns (`conversation_create`, `conversation_add_message`)
- **Decision Tracing & Countermeasures**: Live `/decision-trace`, `track_token_usage`, **ERC-20 `approve(spender, 0)`**, **NFT `setApprovalForAll(false)`**, **`Permit2.lockdown` (`0xcc53287f...`)**, **`Permit2.invalidateUnorderedNonces` (`0x3ff9dcb1...`) calldata**, and **SIEM freeze webhook JSON**
- **Artifacts & Multi-Format Export**: One-click **PDF, TXT, CSV, JSON, XML** downloads (`GET /api/export`) and Meko upload (`artifact_put`)

---

## 5. 2,000-Event A/B Benchmark Results
| Metric (120 Users, 2,000 Events) | Without Meko | With Meko + Postgres |
| :--- | :---: | :---: |
| **Caught Before Takeover** | `0 / 12 (0%)` | **`12 / 12 (100%)`** |
| **Avg Steps Early Caught** | `0.00` | **`2.92 steps earlier`** |
| **False Positives (incl. 20 edge cases)** | `0 / 1,948` | **`0 / 1,948 (0.0%)`** |
| **Signals Written to Meko** | `0` | **`17` (99.15% noise filtered)** |
| **LLM Token Footprint / Meko Saved** | `138,880` | **`53,421` (`2.60x` lower · `6.38M+` Meko saved)** |
| **Assets Protected** | `$0` | **`$194,421` (`$194,420.72`)** |

---

## 6. EIP-1193 Pre-Sign RPC Firewall, Live Sandbox & Anti-Poisoning Governance
- **EIP-1193 Pre-Sign RPC Firewall (`POST /api/web3/intercept`)**: Intercepts `eth_sendTransaction` (7 ABI selectors incl. `approve`, `increaseAllowance`, DAI/EIP-2612 `permit`, `setApprovalForAll`) and `eth_signTypedData*` (`Permit2` Allowance & 256-bit SignatureTransfer, `Seaport` 0-consideration/redirect/Dutch-zero, `EIP-3009` USDC) pre-signature, returning ready-to-broadcast revocation/lockdown/nonce-invalidation payloads.
- **Live Defense Sandbox Tab**: 1-click 4-step herd immunity demo + 6 EIP-1193 RPC Firewall presets against isolated PostgreSQL `live_sandbox_*` tables and live Meko Cloud datapacks.
- **Adaptive Passkey Step-Up**: Challenge ambiguous logins via WebAuthn passkey verification (`POST /api/live/stepup-resolve`), unlocking benign users or escalating failures to `BLOCKED`.
- **Memory Poisoning Prevention**: Verified `[FP-CLEARED]` guardrails dampen benign travel false positives (`ALLOW`), while hard-malicious IOC floors (`ext_*`, tampered CRX digests, headless automation, `MAX_UINT256`/`Permit2`/`Seaport` drainers) **cannot be bypassed**.

---

## 7. Multi-Provider AI Copilot (HITL) & Engineering Verification
- **5th Agent (`analyst_copilot_agent`)**: Live natural-language triage across **Claude Haiku 5.5**, **OpenCode Zen**, **OpenAI**, **Gemini 2.5**, or **Heuristic** engines, with one-click **HITL Rule Promotion** (`POST /api/assistant/memorize`).
- **Verification Rigor**:
  - `cargo clippy --all-targets -- -D warnings`: **0 warnings / 0 errors**, **0 unsafe blocks**
  - Rust Unit + 20,000 Web3/SQL Fuzz QC: **31 / 31 Suites PASS (`0.10s`)**
  - Frontend TypeScript 10,000 QC + Failover E2E: **10,000 / 10,000 PASS (`< 0.5s`)**
  - Live Concurrent HTTP/DB/UI + EIP-1193 RPC QA: **1,000 / 1,000 PASS (`~0.4–0.5s`)**
  - Live Sandbox E2E & Edge CDP Browser E2E (Desktop `1440px` + Mobile `390px`): **PASSED (0 errors)**
