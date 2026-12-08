# Load tests (k6)

| Script | What it proves | Pass criteria |
|---|---|---|
| `public-intake-burst.js` | Public intake survives USSD/SMS-campaign-shaped spikes (up to 200 req/s); reference numbers stay unique under counter contention | <1% errors, p95 < 800 ms, no duplicate references |
| `tenant-reads.js` | Row-level security holds under concurrent multi-institution reads; cross-tenant probes always 404 | `cross_tenant_leaks == 0`, list p95 < 500 ms |
| `nonce-replay.js` | The AI service rejects replayed, stale, forged and tampered signed requests, cheaply, under load | `replay_accepted == 0`, `forged_accepted == 0`, rejection p95 < 200 ms |

There is no USSD endpoint in the backend yet; the burst script drives the public
intake endpoint a USSD gateway would call.

## Running

```bash
# backend, with two institutions created by `haki-backend bootstrap`
export BASE_URL=http://127.0.0.1:8080
export LOAD_TENANTS='[{"slug":"inst-a","adminEmail":"admin@a.test","adminPassword":"..."},
                      {"slug":"inst-b","adminEmail":"admin@b.test","adminPassword":"..."}]'
k6 run -e INSTITUTION=inst-a tests/load/public-intake-burst.js
k6 run tests/load/tenant-reads.js

# AI service (haki-ai), signing secret identical to HAKIFLOW_AI_SIGNING_KEYS there
k6 run -e AI_URL=http://127.0.0.1:8090 -e AI_KEY_ID=backend -e AI_SECRET="$SECRET" tests/load/nonce-replay.js
```

Run against a staging copy, never production: the scripts create cases and users.
The `load` GitHub workflow (manual trigger) runs the two backend scripts against a
fresh PostgreSQL in CI.
