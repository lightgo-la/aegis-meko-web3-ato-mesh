---
marp: true
theme: default
paginate: true
---

# AEGIS-MEKO
### Cross-Channel Web3 Account Takeover Defense Mesh
**ContextCon: Remember Everything — Challenge 3 (Remember the Attacker)**
Rust (`Axum`) · PostgreSQL 16 In-Context SQL · Next.js 15 SOC · Meko Cloud · Multi-LLM

---

## 1. The Problem: Account Takeover Leaves a Scattered Trail
- Web3 drains (`ERC-20 MAX_UINT256 Approve`, drainer/bridge exits) are **instant and irreversible**.
- Attackers probe across isolated silos:
  1. **Login**: Credential stuffing / Tor exit login / withdraw-scoped API key
  2. **Device**: Spoofed wallet extension (`ext_metamask_clone`, `ext_walletconnect_drainer`)
  3. **Support**: 2FA reset & withdrawal whitelist cooldown bypass
  4. **On-Chain**: `$1.50` / `0.001 ETH` dust probe ➔ **Full Balance Drain**
- Each signal looks ambiguous alone (`score 25–58`). Isolated agents react **too late (`0 / 12` caught early)**.

---

## 2. Architecture: 5 Agents, 2 Governed Datapacks, 2-Tier Gate
- **2-Tier Cognitive Gate**: Benign baseline traffic (`99.15%`) stays on the local Rust + Postgres fast path; only anomalous events (`score >= 18`) enter Meko & LLM reasoning.
- **4 Specialized Detection Agents + 1 AI Security Copilot**: `login_agent`, `device_agent`, `support_agent`, `transaction_agent`, plus `analyst_copilot_agent`.
- **Datapack A (`web3-risk-signals`)**: Cross-channel risk signals (`memory_add`, `context_search`, `memory_get_all`) and epoch-scoped `[FP-CLEARED]` guardrails.
- **Datapack B (`web3-confirmed-patterns`)**: Web3 ATO Playbook KB + promoted IOC signatures (`knowledgebase_search`, `memory_promote`).
- **PostgreSQL In-Context SQL**: Cross-account `/24` IP subnet velocity, spoofed extension spread, and live `account_status` locks.

---

## 3. Runtime Self-Learning & Fraud Ring Herd Immunity
1. **Novel Attack (`ATO-RING-01`)**: Unseeded fraud ring (`194.26.135.0/24` + `ext_walletconnect_drainer_v3`).
   - Step 1 (`device_agent`): `STEP_UP` -> writes signal to `web3-risk-signals`.
   - Step 2 (`login_agent`): Correlates Meko signal -> **`BLOCK` at Step 2/4** (`$23,998` saved)!
2. **Auto-Promotion**: `threat_intel_agent` promotes the confirmed IOC signature to `web3-confirmed-patterns` via `memory_promote`.
3. **Zero-Day Immunity (`ATO-RING-02..04`)**: Victims #2–#4 match the newly learned pattern + Postgres velocity SQL and are **blocked on Step 1/4**!

---

## 4. Full-Stack Meko Integration (All 6 Context Pillars · 30% Weight)
- **Memory**: Collective risk signals + anti-poisoning `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails
- **Knowledge**: Hybrid semantic + exact IOC playbook search (`knowledgebase_search`)
- **Learning**: Auto-promotion (`memory_promote`) + `selflearning_status` + live `selflearning_verify`
- **Conversations**: Per-agent dialog turns (`conversation_create`, `conversation_add_message`)
- **Decision Tracing & Countermeasures**: Live `/decision-trace`, `track_token_usage`, **138-char ERC-20 `approve(spender, 0)` revoke calldata**, and **SIEM freeze webhook JSON**
- **Artifacts & Multi-Format Export**: One-click **PDF, TXT, CSV, JSON, XML** downloads (`GET /api/export`) and Meko upload (`artifact_put`)

---

## 5. 2,000-Event A/B Benchmark Results
| Metric (120 Users, 2,000 Events) | Without Meko | With Meko + Postgres |
| :--- | :---: | :---: |
| **Caught Before Takeover** | `0 / 12 (0%)` | **`12 / 12 (100%)`** |
| **Avg Steps Early Caught** | `0.00` | **`2.92 steps earlier`** |
| **False Positives (incl. 20 edge cases)** | `0 / 1,948` | **`0 / 1,948 (0.0%)`** |
| **Signals Written to Meko** | `0` | **`17` (99.15% noise filtered)** |
| **LLM Token Footprint / Meko Saved** | `138,880` | **`53,421` (`2.60x` lower · `6.30M+` Meko saved)** |
| **Assets Protected** | `$0` | **`$194,421` (`$194,420.72`)** |

---

## 6. Interactive Live Sandbox & Anti-Poisoning Governance
- **Live Defense Sandbox Tab**: Inject real-time events into isolated PostgreSQL `live_sandbox_*` tables and live Meko Cloud datapacks.
- **Adaptive Passkey Step-Up**: Challenge ambiguous logins via WebAuthn passkey verification (`POST /api/live/stepup-resolve`), unlocking benign users or escalating failures to `BLOCKED`.
- **Memory Poisoning Prevention**: Verified `[FP-CLEARED]` guardrails dampen benign travel false positives (`ALLOW`), but hard-malicious IOC checks (`ext_*`, headless automation, `MAX_UINT256` drainers) **cannot be bypassed**.

---

## 7. Multi-Provider AI Copilot (HITL) & Engineering Verification
- **5th Agent (`analyst_copilot_agent`)**: Live natural-language triage across **Claude Haiku 5.5**, **OpenCode Zen**, **OpenAI**, **Gemini**, or **Heuristic** engines, with one-click **HITL Rule Promotion** (`POST /api/assistant/memorize`).
- **Verification Rigor**:
  - `cargo clippy --all-targets -- -D warnings`: **0 warnings / 0 errors**, **0 unsafe blocks**, **0 prod `.unwrap()`**
  - Rust Unit + 10,000 Web3/SQL Fuzz QC: **19 / 19 PASS (`0.08s`)**
  - Frontend TypeScript 10,000 QC: **10,000 / 10,000 PASS**
  - Live Concurrent HTTP/DB/UI QA: **1,000 / 1,000 PASS (`2.06s`)**
  - Live Sandbox E2E & Edge CDP Browser E2E (Desktop `1440px` + Mobile `390px`): **PASSED (0 errors)**
