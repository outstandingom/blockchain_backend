# GrowHaz Blockchain Backend (`Arbitrum One` + `QuickNode` + `ArDrive`)

Production relayer, Hardhat deployment toolkit, ArDrive permanent document storage, QR code + unique ID generator, and multi-organization enterprise verification API built for Render.

## Pricing Tiers Supported
- **Organization Registration (`₹999 + GST` one-time):** Anchors company identity/legal metadata on Arbitrum One and issues a production `X-API-Key` + Organization Dashboard.
- **Hash Verification + Basic Process (`₹99 + GST` / document):** Anchors SHA-256 + Merkle root on Arbitrum One with `issued_by`, `completed_by`, timestamps, unique ID, and QR code (original file stays on partner platform).
- **On-Chain Document Storage + Full Process (`₹299 + GST` / document or process):** Uploads document to ArDrive/Arweave permanently and records full lifecycle steps (`issued`, `approved`, `completed`, `bought`, `delivered`) on Arbitrum One.

## Render Environment Variables (Secrets)
Set these in Render Dashboard -> Service -> Environment:
- `QUICKNODE_RPC_URL` — QuickNode Arbitrum One HTTPS endpoint
- `RELAYER_PRIVATE_KEY` — Dedicated funded Arbitrum One relayer EOA private key
- `TRUST_REGISTRY_ADDRESS` — Deployed `GrowhazTrustRegistry` address (`npm run contracts:deploy:arbitrum`)
- `ARDRIVE_API_KEY` — ArDrive / Turbo API key for permanent storage (`₹299 + GST` tier)
- `SUPABASE_URL` — `https://hkigsjwppfbtkuqhaxsp.supabase.co`
- `SUPABASE_SERVICE_ROLE_KEY` — Supabase service role secret
- `BACKEND_SHARED_SECRET` — Random secret shared with Supabase Edge Functions (`X-Backend-Secret`)
- `FRONTEND_BASE_URL` — `https://growhaz.com`
- `ALLOWED_ORIGINS` — `https://growhaz.com,https://www.growhaz.com,http://localhost:8080`
- `CHAIN_NETWORK` — `arbitrumOne`
- `CHAIN_EXPLORER_URL` — `https://arbiscan.io`

## Keep-Alive (Prevents Render Free Tier Sleep)
- `.github/workflows/keep_alive.yml` pings `/api/health` every 5 minutes (`*/5 * * * *`). Set GitHub Repository Variable `RENDER_BACKEND_URL` to your deployed Render URL.
- Backup script: `python ping_backend.py`.
