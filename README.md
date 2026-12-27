# AEGIS-MEKO: Cross-Channel Web3 Account Takeover Defense Mesh

![Google Antigravity IDE](https://custom-icon-badges.demolab.com/badge/Google%20Antigravity%20IDE-4285F4?style=for-the-badge&logo=google-antigravity&logoColor=white)
![Antigravity CLI](https://custom-icon-badges.demolab.com/badge/Antigravity%20CLI-1A73E8?style=for-the-badge&logo=google-antigravity&logoColor=white)
![Meko](https://img.shields.io/badge/Meko-111827?style=for-the-badge&logo=cloudflare&logoColor=white)
![Google Carbon](https://img.shields.io/badge/Google%20Carbon-202124?style=for-the-badge&logo=googlegemini&logoColor=white)
![Google Neon](https://img.shields.io/badge/Google%20Neon-0891B2?style=for-the-badge&logo=googlegemini&logoColor=white)

Built for **ContextCon: Remember Everything (Challenge 3: Remember the Attacker)**.

**AEGIS-MEKO** is a multi-agent Web3 fraud and account takeover (ATO) detection platform powered by a **Rust (`Axum`)** stream engine, **PostgreSQL** event/baseline ledger, **Next.js** Security Operations Center (SOC) dashboard, and **Meko Cloud** as the collective memory, hybrid pattern retrieval, and decision-trace layer.

---
▶️ Watch the Demo Video: [https://youtu.be/3NrUvvkXRWs](https://youtu.be/3NrUvvkXRWs)
---

## Architecture

1. **PostgreSQL Ledger (`db/schema.sql`)**
   - Stores **120 synthetic Web3 user profiles** (baseline city/IP prefix, device fingerprint, average tx USD, whitelisted cold wallets, account balance) and **2,000 chronological events** across `login`, `device`, `support`, and `transaction` channels.
   - Records every `without_meko` vs `with_meko` benchmark run and per-event decision telemetry.
2. **4 Specialized Channel Agents & Native EVM / EIP-712 Decoder (`backend/src/agents.rs`, `backend/src/web3.rs`)**
   - `login_agent`: Credential stuffing bursts, Tor/VPN exit ASNs, geo velocity anomalies, withdraw-scoped API key creation.
   - `device_agent`: Chrome CRX manifest SHA-256 integrity checks against verified extension digests (`MetaMask`, `Rabby`, `Phantom`), high-risk Web3 permission hooks (`eth_sign_raw`, `permit2_auto_approve`, `seed_clipboard_hook`), unrecognized fingerprints, and headless browsers.
   - `support_agent`: 2FA disable & withdrawal whitelist cooldown bypass tickets, including social-engineering transcript inspection.
   - `transaction_agent`: Byte-accurate ABI calldata decoding (`0x095ea7b3` `approve`, `0xa22cb465` `setApprovalForAll`, `0xd505accf` EIP-2612 `permit`, `0xa9059cbb` `transfer`, `0x23b872dd` `transferFrom`), EIP-712 `Permit2` (`PermitSingle`/`PermitBatch`) gasless signature decoding, micro dust probes, and bridge exits.
3. **3-Tier Neuro-Symbolic Pipeline & Meko Dual-Datapack Separation (`backend/src/meko.rs`, `backend/src/agents.rs`)**
   - **Tier 1 Fast Gate**: Benign baseline traffic (~99% of events) exits on the deterministic Rust fast path with dynamic BPE token metering and zero memory pollution.
   - **Tier 2 Meko Dual-Datapack + Postgres SQL Correlation**:
     - **Datapack A (`web3-risk-signals`)**: Collective memory shared across all 4 agents (`memory_add`, `context_search`, and strongly-consistent `memory_get_all`).
     - **Datapack B (`web3-confirmed-patterns`)**: Houses `playbooks/web3_ato_playbook.md` and promoted attacker IOCs (`knowledgebase_search`, `memory_promote`, plus zero-sleep session write-through caching).
   - **Tier 3 Structured Grey-Zone LLM Adjudication**: Borderline signals (`24..85` risk band) invoke structured JSON adjudication (`score_delta` + analyst brief) bounded by anti-poisoning floors so hard malicious IOCs or confirmed Meko patterns can never be downgraded.
   - **Decision Traces, Countermeasures & SSE Streaming**: Flagged evaluations log `conversation_add_message` and `track_token_usage`, synthesize active countermeasures (ERC-20 `approve(spender, 0)` `0x095ea7b3...`, NFT `setApprovalForAll(operator, false)` `0xa22cb465...`, and Permit2 `lockdown` `0xcc53287f...` calldata + SIEM freeze JSON), stream real-time benchmark progress over SSE (`POST /api/runs/benchmark/stream`), and archive reports via `artifact_put`.
4. **EIP-1193 Pre-Sign RPC Firewall & Live Web3 Defense Sandbox (`backend/src/routes.rs`, `frontend/src/components/LiveSandboxPanel.tsx`)**
   - Pre-sign wallet middleware endpoint (`POST /api/web3/intercept`) intercepts `eth_sendTransaction` and `eth_signTypedData_v4` payloads before user signature, decodes raw ABI/EIP-712 intent, correlates live Meko + PostgreSQL account context, and returns `ALLOW` / `STEP_UP` / `BLOCK` verdicts with ready-to-broadcast revocation or `Permit2.lockdown` transactions.
   - Interactive **Live Sandbox** tab backed by isolated PostgreSQL `live_sandbox_accounts` / `live_sandbox_events` tables and persistent Meko session conversations, featuring live **CRX SHA-256 Tampering**, **Adaptive WebAuthn Passkey Step-Up**, **Cross-Subnet Fraud Ring Herd Immunity**, **`[FP-CLEARED]` Anti-Poisoning Governance**, and **Hybrid Live-First + Snapshot Failover** (`demoApi.ts`).
5. **Multi-Provider AI Security Copilot & HITL Memory Feedback (`backend/src/copilot.rs`, `backend/src/llm.rs`, `frontend/src/components/AiAssistantDrawer.tsx`)**
   - A 5th Meko-connected agent (`analyst_copilot_agent`) providing interactive alert investigation (`POST /api/assistant/chat`) grounded in live Meko Dual-Datapack retrieval (`context_search`), PostgreSQL SQL telemetry, and selectable AI engines (**Anthropic Claude Haiku 5.5**, **OpenCode Zen API**, **OpenAI API**, **Gemini**, or deterministic **Heuristic** mode).
   - **Human-in-the-Loop (HITL) Collaborative Memory**: Analysts can promote verified Copilot insights or manual fraud rules directly into Meko shared memory (`POST /api/assistant/memorize` via `memory_add` + `memory_promote`) so all 4 detection agents inherit human expertise immediately.
6. **UI/UX Appearance Studio & Multi-Format Audit Exports (`frontend/src/components/SettingsDrawer.tsx`, `backend/src/export.rs`)**
   - **20 Curated Background Gradients & Custom Wallpapers**: Choose across 20 frost/pastel/cyber/studio gradients, 6 tactical CSS wallpaper textures, custom image upload/URL wallpapers with contrast hardening, and `Solid`/`Glass`/`Sheer` card finishes.
   - **PDF, TXT, CSV, JSON & XML Exports**: Download multi-page ISO PDF 1.4 reports, formatted plain-text audit reports, RFC-4180 CSVs, JSON bundles, or XML documents (`GET /api/export?format=pdf|txt|csv|json|xml&scope=full|cases|decisions`), or archive any format directly to Meko Cloud Artifacts (`POST /api/artifacts/export`).

---

## Live Interactive Showcase (GitHub Pages) & Submission Deliverables

- **GitHub Pages Static Showcase**: [`https://lightgo-la.github.io/aegis-meko-web3-ato-mesh/`](https://lightgo-la.github.io/aegis-meko-web3-ato-mesh/) *(deployed on `gh-pages` branch via Next.js static export + PostgreSQL/Meko snapshot + browser-side Live Sandbox & AI Copilot showcase engine)*
- **Presentation**: [`submission/AEGIS_MEKO_Presentation.pdf`](submission/AEGIS_MEKO_Presentation.pdf) and [`submission/AEGIS_MEKO_Presentation.pptx`](submission/AEGIS_MEKO_Presentation.pptx)
- **Demo Video (< 5 min)**: `submission/AEGIS_MEKO_Demo_Video.mp4` (3m 50s recorded UI walkthrough, excluded from Git via `.gitignore` to keep clones lightweight; attached to GitHub Releases)
- **Architecture & Metrics**: [`docs/ARCHITECTURE_AND_METRICS.md`](docs/ARCHITECTURE_AND_METRICS.md) & [`docs/QC_QA_REPORT.md`](docs/QC_QA_REPORT.md)

---

## Quick Start

### 1. Environment Configuration
Copy `.env.example` to `.env` and fill in your `MEKO_API_KEY`, Datapack IDs, and `DATABASE_URL`:
```bash
cp .env.example .env
```

### 2. Start PostgreSQL & Seed 2,000 Web3 Events
```bash
docker compose up -d
python scripts/generate_events.py
python scripts/seed_postgres.py
```

### 3. Initialize Meko Knowledge Base & Confirmed Attack Patterns
```bash
python scripts/setup_meko.py
```

### 4. Run Tests & Rust (`Axum`) Backend
```bash
cd backend
cargo test
cargo run --release
# Listening on http://127.0.0.1:8080
```

> Default AI Analyst reasoning uses `anthropic` (`claude-haiku-5-5`) when `ANTHROPIC_API_KEY` is configured (or switch live inside the dashboard Settings drawer between `anthropic`, `opencode`, `openai`, `gemini`, or `heuristic` via `POST /api/llm/config`). When no API key is present or in `heuristic` mode, the Rust engine falls back automatically to deterministic cross-channel evaluation with Meko Cloud retrieval.

### 5. Run Next.js Security Control Tower Dashboard
```bash
cd frontend
npm install
npm run dev
# Open http://localhost:3000
```

Click **Run A/B Benchmark** in the top right of the dashboard to run both `without_meko` and `with_meko` across all 2,000 events, compare early takeover blocks, inspect 4-agent signal replays, test live self-learning immunity in **Live Sandbox**, and walk through Decision Traces.

---

## Verification Suite

```bash
# Rust backend (0 Clippy warnings + unit & 10,000 Web3/SQL fuzz tests)
cd backend && cargo clippy --all-targets -- -D warnings && cargo test

# Frontend TypeScript 10,000 QC + production build
cd ../frontend && npx tsc --noEmit && node scripts/qc_frontend.mjs && npm run build
```

See [`docs/QC_QA_REPORT.md`](docs/QC_QA_REPORT.md) for full Live 1,000 QA and Headless Edge CDP E2E reproduction steps.

---

## License

Released under the [Apache License 2.0](LICENSE).
