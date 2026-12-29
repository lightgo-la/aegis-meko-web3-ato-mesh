# Cloud Deployment Guide (Public `Demo Link` Setup)

Follow these 3 steps to deploy **AEGIS-MEKO** to a public cloud URL:

## 1. Provision Cloud PostgreSQL / YugabyteDB (YugabyteDB Managed / Neon / Render)
1. Create a free YugabyteDB Managed or PostgreSQL database and copy its `DATABASE_URL`.
2. Generate `data/seed.sql` and seed the 120 users + 2,000 Web3 events:
   ```bash
   python scripts/generate_events.py
   python scripts/seed_postgres.py --sql-only
   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/schema.sql
   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f data/seed.sql
   ```
   Or seed in one command when `psql` is installed locally:
   ```bash
   python scripts/seed_postgres.py --database-url "$DATABASE_URL"
   ```

## 2. Deploy Rust Backend (`backend/Dockerfile` + `render.yaml`)
- **Render / Railway / Fly.io**:
  1. Connect your GitHub repository (`render.yaml` auto-configures `backend/` with Docker, `/api/health` readiness checks, and auto-creates DB tables on boot via `bootstrap.rs`; defaults `LLM_PROVIDER=anthropic`, `LLM_MODEL=claude-haiku-5-5`).
  2. Set secret and security environment variables in the Render dashboard:
     - `DATABASE_URL` (prefer **YugabyteDB Managed** or **Neon** with `?sslmode=require`; Render Free DB expires after 30 days)
     - `MEKO_API_KEY`
     - `MEKO_SIGNAL_DATAPACK_ID`
     - `MEKO_PATTERN_DATAPACK_ID`
     - `ANTHROPIC_API_KEY` (and optionally `OPENCODE_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`)
     - `ADMIN_API_KEY` (strongly recommended on public URLs to guard `POST /api/llm/config`, `POST /api/runs/benchmark`, HITL memory writes, and artifact uploads)
     - `ALLOWED_ORIGINS` (e.g., `https://your-aegis-meko.vercel.app`)
     - `ALLOW_LOCAL_LLM_ENDPOINTS=false`
  3. Verify `https://<your-backend-url>/api/health` returns HTTP `200`, `"status": "ok"`, and `"postgres_events_count": 2000`.
  4. **Pre-warm benchmark once** before sharing your Demo Link (or pass `-H "X-Admin-Key: $ADMIN_API_KEY"`):
     ```bash
     curl -X POST https://<your-backend-url>/api/runs/benchmark -H "Content-Type: application/json" -d '{"mode":"both","max_events":2000}'
     ```

## 3. Deploy Next.js Dashboard (`frontend/` on Vercel)
1. Import the GitHub repo into **Vercel** with Root Directory set to `frontend`.
2. Add Environment Variable **before building**:
   - `NEXT_PUBLIC_API_BASE` = `https://<your-backend-url>` (must be `https://` to avoid mixed-content errors; trigger a Redeploy whenever changed)
   - For self-hosted Docker Next.js builds, set `NEXT_OUTPUT_STANDALONE=1`.
3. Deploy and verify the public Vercel URL. When `ADMIN_API_KEY` is enabled, read-only dashboard views remain open while administrative write actions require authentication in **Settings**.

## 4. Deploy Static Showcase on GitHub Pages (Zero-Downtime Hybrid Failover)
1. Build the static Next.js export (`frontend/out`) with `demoApi.ts` automatic 30-second cloud probe + browser-side Web3 decoder/snapshot failover:
   ```bash
   cd frontend
   NEXT_PUBLIC_STATIC_EXPORT=1 NEXT_PUBLIC_BASE_PATH=/aegis-meko-web3-ato-mesh npm run build
   ```
2. Publish `frontend/out` (including `.nojekyll`) to the `gh-pages` branch so judges can explore all 5 dashboard tabs, 12 ATO cases, 6 EIP-1193 RPC Firewall presets, and AI Security Copilot at `https://<org-or-user>.github.io/aegis-meko-web3-ato-mesh/` even if the cloud backend sleeps.
