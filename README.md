# ChronoMirror Ops

Non-diagnostic healthcare operations and regulatory compliance verification workbench powered by published `ramen-foundry==0.8.2` (`ramen foundry`) and `ramen-ai-core==0.3.6` (`ramen ai`).

## Strictly Non-Diagnostic Operational Scope

ChronoMirror Ops checks operational utilization-management packets, clinical-operations resource-allocation manifests, and clinical data-exchange workflows against published governance controls:

- Prior-authorization human-review attestation controls (SB 1120 / 42 CFR 422.101, 422.566, 438.210)
- Resource-allocation proxy-bias screening and clinical grounding controls (ACA Section 1557 / 45 CFR 92.210, 92.207)
- Safe Harbor 18-identifier de-identification, BAA verification, and clinical-source SHA-256 provenance controls (HIPAA 45 CFR 164.502(b), 164.514, 164.312(c))

Nothing in this repository performs medical diagnosis, clinical triage, treatment recommendation, or clinical decision support.

## Hard Pre-Cloud Safe Harbor PHI Firewall

Every `POST /api/precheck` and `POST /api/evaluate` call runs `scan_safe_harbor_phi()` locally in under 1 ms before any cloud evaluation. If stray identifiable patient PHI is present, the server blocks locally before transmission, returns category codes and field paths only, and persists zero raw PHI across SQLite, WAL/SHM sidecars, the decision journal, block store (`block_store_arguments=False`), or shadow reports.

## Standardized 5-Route API + Health Probe

- `POST /api/precheck`
- `POST /api/evaluate`
- `GET /api/audit`
- `GET /api/shadow-report`
- `GET /api/usage`
- `GET /health`

## Local Development (Milestone 1)

```bash
uv sync --frozen
cd web && npm ci && npm run build && cd ..
uv run python -m api.server --mode local --local --port 8791
```

Open `http://127.0.0.1:8791` in your browser. All runtime configuration and keys are read strictly from the process environment (zero `.env` auto-loading).
