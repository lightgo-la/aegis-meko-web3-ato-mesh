# 5-Minute Recorded Demo Video Script (`3m 50s`, Strictly `< 5:00`)

Recorded at 1920x1080 against the live dashboard and backend (`submission/AEGIS_MEKO_Demo_Video.mp4`).

## Scene 1: The Web3 ATO Problem & Dashboard Hero (`0:00 - 0:30`)
- **Visual**: AEGIS-MEKO title card transitioning to the Control Tower dashboard (`12/12 Caught Before Takeover` vs `0/12 Without Meko`, `2.92 Steps Earlier`, `0 False Positives`, `$194,421 Protected`).
- **Narration**: Introduces irreversible Web3 `ERC-20 MAX_UINT256 Approve` drains and why isolated single-channel agents fail to intercept low-and-slow cross-channel probes early.

## Scene 2: 2,000-Event A/B Benchmark & Case Comparison (`0:30 - 1:05`)
- **Visual**: `ATO Case Comparison` tab with inline Before-vs-After channel drawers expanded (`ATO-RING-01` & `ATO-RING-02`), comparing `Without Meko` vs `With Meko Collective Memory`.
- **Narration**: Contrasts `0/12` pre-drain interceptions without Meko against `12/12` (`100%`) early blocks with Meko Dual-Datapacks + PostgreSQL In-Context SQL across `2,000` events and `120` accounts.

## Scene 3: 4-Agent Signal Replay & Fraud Ring Self-Learning (`1:05 - 1:45`)
- **Visual**: `4-Agent Signal Replay` tab (`Writer -> Meko Datapack -> Reader` live mesh), stepping through `ATO-RING-01` auto-promotion and `ATO-RING-02` Step-1 immunity.
- **Narration**: Shows how `device_agent` and `login_agent` block unseeded victim #1 (`ATO-RING-01`) at Step 2 while `threat_intel_agent` auto-promotes the drainer IOC to `web3-confirmed-patterns` so victims #2–#4 are stopped immediately on Step 1.

## Scene 4: 2-Minute Decision Trace Audit & Web3 Countermeasures (`1:45 - 2:30`)
- **Visual**: `Decision Trace Audit` tab cycling through `ALLOW` (`usr_081` Passkey Travel), `STEP_UP` (Initial Probe), and `BLOCK` (`Risk Score Composition`, PostgreSQL `/24` Velocity, Meko Memory IDs, 138-char ERC-20 `approve(spender, 0)` revoke calldata, and SIEM freeze JSON).
- **Narration**: Demonstrates 2-minute non-engineer auditability and actionable Web3 incident containment payloads.

## Scene 5: Live Defense Sandbox, Herd Immunity & Anti-Poisoning Governance (`2:30 - 3:15`)
- **Visual**: Live `Live Sandbox` tab execution: Victim A Step-1 `STEP_UP` -> Adaptive Passkey clearance -> Victim A drainer `BLOCK` (`Auto-Promoted`) -> Victim B instant Step-1 `BLOCK (100/100)` + `[FP-CLEARED]` memory guardrail protecting benign travel while blocking hard IOC bypasses.
- **Narration**: Proves live real-time pre-sign protection, Adaptive WebAuthn Step-Up, Fraud Ring Herd Immunity, and anti-poisoning guardrail enforcement in Meko Cloud + PostgreSQL.

## Scene 6: Meko Self-Learning Telemetry & AI Security Copilot HITL (`3:15 - 3:35`)
- **Visual**: `Meko Self-Learning` tab (`3-Tier Neuro-Symbolic Gate`, `6 Context Pillars`, `Fraud Ring Herd Immunity Graph`, `6.38M+ Meko Tokens Saved`, live `selflearning_verify`) + slide-over `AI Copilot` drawer answering with Meko + Postgres grounding and `Teach HITL Rule`.
- **Narration**: Highlights all 6 Meko Context Pillars, `2.60x` LLM token savings (`99.15%` noise filtered), and human-in-the-loop collaborative memory promotion.

## Scene 7: Multi-Format Audit Exports, Settings & Verification (`3:35 - 3:50`)
- **Visual**: `Export Results` menu (`PDF, TXT, CSV, JSON, XML`), `Appearance Settings` (Claude Haiku 5.5 / OpenCode Zen / OpenAI / Gemini 2.5 / Heuristic + 20 Gradients), and closing metrics/verification summary (`0` Clippy warnings, `31/31` Rust suites, `10,000` QC & `1,000` QA 100% PASS).
- **Narration**: Summarizes enterprise readiness, verification rigor, and closing pitch for Challenge 3.
