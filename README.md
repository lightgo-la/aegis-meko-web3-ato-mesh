# AEGIS-MEKO: Cross-Channel Web3 Account Takeover Defense Mesh

![Google Antigravity](https://custom-icon-badges.demolab.com/badge/Google%20Antigravity-4285F4?style=for-the-badge&logo=google-antigravity&logoColor=white)
![Antigravity IDE](https://custom-icon-badges.demolab.com/badge/Antigravity%20IDE-1A73E8?style=for-the-badge&logo=google-antigravity&logoColor=white)
![Meko](https://img.shields.io/badge/Meko-111827?style=for-the-badge&logo=cloudflare&logoColor=white)

Built for **ContextCon: Remember Everything — Challenge 3 (Remember the Attacker)**.

**AEGIS-MEKO** is a multi-agent Web3 fraud and account takeover (ATO) detection platform powered by a **Rust (`Axum`)** stream engine, **PostgreSQL** event/baseline ledger, **Next.js** Security Operations Center (SOC) dashboard, and **Meko Cloud** as the collective memory, hybrid pattern retrieval, and decision-trace layer.

---
▶️ Watch the Demo Video: [https://youtu.be/NA3lnPFsWT4](https://youtu.be/3NrUvvkXRWs)
---

## Architecture

1. **PostgreSQL Ledger (`db/schema.sql`)**
   - Stores **120 synthetic Web3 user profiles** (baseline city/IP prefix, device fingerprint, average tx USD, whitelisted cold wallets, account balance) and **2,000 chronological events** across `login`, `device`, `support`, and `transaction` channels.
   - Records every `without_meko` vs `with_meko` benchmark run and per-event decision telemetry.
2. **4 Specialized Channel Agents (`backend/src/agents.rs`)**
   - `login_agent`: Credential stuffing bursts, Tor/VPN exit ASNs, geo velocity anomalies, withdraw-scoped API key creation.
   - `device_agent`: Spoofed wallet extensions (`ext_metamask_clone_v1`, `ext_spoof_rabby_v2`), unrecognized fingerprints, headless browsers.
   - `support_agent`: 2FA disable & withdrawal whitelist cooldown bypass tickets.
   - `transaction_agent`: Micro dust probes (`0.001 ETH` / `$1.50 USDC`), `ERC-20 MAX_UINT256 Approve`, and drainer/bridge exits.
3. **Meko Dual-Datapack Separation (`backend/src/meko.rs`)**
   - **Datapack A (`web3-risk-signals`)**: Collective memory shared across all 4 agents. Benign noise (~99% of events) is gated out by the **2-Tier Cognitive Gate**; **only risk signals** (`score >= 18`) and verified `[FP-CLEARED]` / `[PASSKEY-VERIFIED]` guardrails are saved via `memory_add` and retrieved via `context_search` + strongly-consistent `memory_get_all`.
   - **Datapack B (`web3-confirmed-patterns`)**: Houses `playbooks/web3_ato_playbook.md` in its Knowledge Base and promoted attacker signatures (`PAT-DRAINER-01`, `PAT-RING-02`, plus newly learned fraud-ring patterns via `memory_promote`) queried with hybrid search (`knowledgebase_search`).
   - **Decision Traces, Herd Immunity & Artifacts**: Every flagged evaluation logs `conversation_add_message`, `track_token_usage`, generates Web3 active countermeasures (ABI-encoded **138-char ERC-20 `approve(spender, 0)` revoke calldata** & **SIEM freeze webhook JSON**), and archives audit bundles via `artifact_put`.
4. **Live Web3 Defense Sandbox & Anti-Poisoning Governance (`frontend/src/components/LiveSandboxPanel.tsx`, `backend/src/agents.rs`)**
   - Dedicated interactive **Live Sandbox** tab backed by isolated PostgreSQL `live_sandbox_accounts` and `live_sandbox_events` tables.
   - Inject live zero-day extension/drainer events, resolve **Adaptive WebAuthn Passkey Step-Up** challenges, observe instant cross-account **Fraud Ring Herd Immunity** (`Victim #1` auto-promotes IOC -> `Victim #2` blocked on Step 1), and test **`[FP-CLEARED]` Memory Governance** (which cannot attenuate hard malicious IOCs).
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
- **Demo Video (< 5 min)**: `submission/AEGIS_MEKO_Demo_Video.mp4` (3m 50s live captured UI + ElevenLabs narration — excluded from Git via `.gitignore` for lightweight cloning; upload directly or publish in Release `v1.0.0`)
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

> Default AI Analyst reasoning uses `anthropic` (`claude-haiku-5-5`) when `ANTHROPIC_API_KEY` is configured (or switch live inside the dashboard Settings drawer between `anthropic`, `opencode`, `openai`, `gemini`, or `heuristic` via `POST /api/llm/config`). When no API key is present or in `heuristic` mode, the Rust engine falls back seamlessly to deterministic cross-channel evaluation with Meko Cloud retrieval.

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
# Rust backend (0 Clippy warnings + 19 unit & 10,000 Web3/SQL fuzz tests)
cd backend && cargo clippy --all-targets -- -D warnings && cargo test

# Frontend TypeScript 10,000 QC + production build
cd ../frontend && npx tsc --noEmit && node scripts/qc_frontend.mjs && npm run build
```

See [`docs/QC_QA_REPORT.md`](docs/QC_QA_REPORT.md) for full Live 1,000 QA and Headless Edge CDP E2E reproduction steps.

---

## License

Released under the [Apache License 2.0](LICENSE).
