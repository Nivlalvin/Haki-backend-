# HakiFlow One — backend API (Kotlin)

Stage I/II core of HakiFlow One: institutions and users, public complaint intake,
case management with a guarded lifecycle, evidence documents and malware-scanned
files, a tamper-evident audit log, password reset and TOTP MFA, a notification
outbox (email + SMS), and human review of AI suggestions from the
[haki-ai](https://github.com/Nivlalvin/haki-ai) service.

**Stack:** Kotlin 2.4 · Ktor 3 · PostgreSQL 16 (JDBC + HikariCP) · Flyway versioned migrations · JUnit against real PostgreSQL.

## Status against the plan

| Plan item | Status |
|---|---|
| Module 1 — Institutional identity | ✅ Institutions, users, five roles, permission map, admin endpoints |
| Module 2 — Complaint intake | ✅ Public submission, anonymous and protected-disclosure flags. ⚠️ Needs edge rate limiting before going public |
| Module 3 — Case management | ✅ Reference numbers, classification, assignment, guarded lifecycle, supervisor-only closure |
| Module 4 — Evidence management | ⚠️ Partial: immutable text documents and file uploads with SHA-256, ClamAV quarantine (fail-closed), filesystem or S3-compatible storage. No custody chain, legal holds or retention yet |
| Module 5 — Investigation management | ⚠️ Partial: assignment, investigator-only access to assigned cases, findings handover. No plans, tasks or interviews yet |
| Module 6 — Resolution workflows | ⚠️ Partial: referral and authorised closure. No ADR or prosecution flows |
| Module 7 — Intelligence | ✅ Integration with haki-ai: signed calls, suggestions stored, officer accept/edit/reject |
| Module 8 — Institutional analytics | ❌ Not started |
| Tenant isolation & object-level authorization | ✅ App-level filters **and** PostgreSQL row-level security; tested |
| Session lifecycle | ✅ Hashed tokens, 30 min idle, 12 h absolute, logout, revocation on deactivation or role change, lockout after 5 failures |
| Account recovery & MFA | ✅ Single-use hashed reset tokens (30 min), sessions revoked on reset; RFC 6238 TOTP with AES-256-GCM-encrypted seeds, replay protection, 10 hashed single-use backup codes |
| Runtime secrets | ✅ Injected by Infisical/Doppler (or platform secrets); strict validation at boot exits listing every missing, weak or placeholder value |
| Notifications | ✅ Transactional outbox, retries with exponential backoff, dead-lettering; Resend/Brevo email, Africa's Talking SMS; verified delivery-report webhook written to the audit chain |
| Backups | ✅ `scripts/backup.sh` (compressed `pg_dump` + audit-head manifest → rclone to R2/B2); weekly `restore-drill` workflow restores and verifies the chain |
| Load testing | ✅ k6 scripts in `tests/load/` (intake bursts, cross-tenant reads under RLS, signed-request replay) |
| Signed AI communication | ✅ HMAC-SHA256, matches haki-ai byte for byte (test vector) |
| Auditability | ✅ Append-only audit log written in the same transaction; database rejects edits; per-institution SHA-256 hash chain, verifiable via `GET /v1/audit/verify` |
| Versioned migrations, automated tests | ✅ Flyway; 63 tests on real PostgreSQL; CI workflow |

## API

All endpoints except public intake, login, password reset, webhooks and health need `Authorization: Bearer <token>`.
Errors are `{"error": "<code>"}`. Cases outside your institution or your assignment return
`404`, so their existence is not revealed.

| Method & path | Who | What it does |
|---|---|---|
| `GET /healthz` | anyone | Liveness |
| `POST /v1/public/{institution}/complaints` | public | Submit a complaint; returns its reference (e.g. `HF-2026-000001`) |
| `POST /v1/auth/login` | staff | Institution slug + email + password (+ `otp` when MFA is on) → session token. `401 mfa_required` means "send a code" |
| `POST /v1/auth/forgot-password` | anyone | `{institution, email}`. Always `200`; emails a reset link if the account exists (max 3/hour) |
| `POST /v1/auth/reset-password` | anyone | `{institution, token, newPassword}`. Single use; ends every session; clears lockout |
| `POST /v1/auth/mfa/setup` | staff | New TOTP secret + `otpauth://` URI (for a QR code); pending until confirmed |
| `POST /v1/auth/mfa/enable` | staff | `{code}` → 10 backup codes, shown once. Ends your other sessions |
| `POST /v1/auth/mfa/disable` | staff | `{code}` (TOTP or backup code) |
| `POST /v1/auth/logout` | staff | Ends the session |
| `GET /v1/me` | staff | Current user, role and permissions |
| `GET/POST /v1/admin/users` | admin | List / create users |
| `PATCH /v1/admin/users/{id}` | admin | Change role, deactivate, or `resetMfa` for a lost device (ends their sessions) |
| `GET /v1/admin/categories` | staff | Institution's complaint categories (the AI's taxonomy) |
| `PUT /v1/admin/categories/{code}` | admin | Add or edit a category |
| `GET /v1/cases?status=` | case readers | Cases visible to you (investigators: assigned only) |
| `GET /v1/cases/{id}` | case readers | One case |
| `PATCH /v1/cases/{id}/classification` | intake, supervisor | Set category and priority |
| `POST /v1/cases/{id}/assign` | supervisor | Assign an investigator |
| `POST /v1/cases/{id}/transition` | depends on step | Change status (rules below) |
| `GET /v1/cases/{id}/documents?include=text` | case readers | Documents with hashes |
| `POST /v1/cases/{id}/documents` | intake, investigator, supervisor | Add a statement, evidence, correspondence or note |
| `POST /v1/cases/{id}/ai/{task}` | intake, investigator, supervisor | Run `classify`, `summarize`, `extract` or `detect_pii`; stores a **pending** suggestion |
| `GET /v1/cases/{id}/ai-suggestions` | case readers | Suggestions and decisions |
| `POST /v1/ai-suggestions/{id}/decision` | intake, investigator, supervisor | `accepted`, `edited` or `rejected`, with a note |
| `POST /v1/cases/{id}/attachments?filename=` | intake, investigator, supervisor | Raw file body with its `Content-Type`; scanned by ClamAV before it can be read |
| `GET /v1/cases/{id}/attachments` | case readers | Files with hash and `scanStatus` (`pending`, `clean`, `infected`, `scan_error`) |
| `GET /v1/attachments/{id}/content` | case readers | Download; **only** when `clean`, otherwise `409 attachment_not_clean` |
| `GET /v1/audit?entityId=` | admin, supervisor, auditor | Audit trail |
| `GET /v1/audit/verify` | admin, supervisor, auditor | Recomputes the hash chain: `intact`, breaks, head hash |
| `POST /webhooks/sms/dlr/{institution}` | SMS provider | Delivery reports (see below) |

### Roles

| Role | Can |
|---|---|
| `institution_admin` | Manage users and categories, read audit. **Cannot read cases.** |
| `supervisor` | Everything on cases, including assign, close, refer, reopen |
| `intake_officer` | Read cases, classify, register or reject, add documents, use AI |
| `investigator` | Only assigned cases: add documents, use AI, hand back findings |
| `auditor` | Read cases (without submitter identity) and audit. Cannot change anything |

### Case lifecycle

```
received ──register──▶ registered ──open investigation──▶ under_investigation ──findings──▶ resolution_pending ──close──▶ closed
   │                        │                                       ▲                            │
   └──reject──▶ rejected    └──refer──▶ referred                    └───────reopen───────────────┘
```

| Step | Needs | Conditions |
|---|---|---|
| register | intake or supervisor | category and priority set |
| reject | intake or supervisor | written reason |
| open investigation | supervisor | investigator assigned |
| refer | supervisor | written reason |
| findings | assigned investigator or supervisor | written findings |
| close / reopen | supervisor | written reason |

### AI suggestions

1. An officer asks for a task on a case. The backend sends only that case's documents (or a chosen
   subset) and the institution's categories to haki-ai, signed, and checks that the answer is for the
   same request and institution.
2. The result is stored as `pending`. **Nothing on the case changes.**
3. An officer accepts, edits or rejects it. Rejecting, and accepting something haki-ai flagged
   `needs_review`, require a written note. Accepting a classification applies it to the case only if
   the officer may classify, and only to one of the institution's categories.
4. The AI output is kept untouched beside the officer's final version, and both steps are audited.

### Files and malware scanning

Uploads go to `incoming/<id>` and are recorded as `pending`, then streamed to clamd
(`INSTREAM` over TCP 3310). Clean files move to `clean/`, infected ones to `quarantine/`.
If clamd does not answer the file stays `scan_error` and a background job retries it.
Downloads read only from `clean/`, as `attachment` with `nosniff` and a sandboxing CSP.
Allowed types: PDF, common images, audio/video, plain text/CSV, Word and Excel. Default limit 25 MB.

### Notifications

Messages are rows in `outbox_messages`, written in the same transaction as the event
(reset token, status change), and delivered by a background worker with `FOR UPDATE SKIP LOCKED`
(safe with several instances), exponential backoff (30 s doubling to 1 h, with jitter), and
`dead` after 8 attempts or a permanent provider rejection. Bodies are deleted once sent.
Citizens who left a phone number or email get the reference and the new status only, never
case content; protected disclosures get no automatic messages.

Africa's Talking cannot sign callbacks, so the delivery-report URL carries a per-institution token:

```bash
echo -n "dlr:<institution-slug>" | openssl dgst -sha256 -hmac "$HAKIFLOW_SMS_WEBHOOK_SECRET" | cut -d' ' -f2
# register https://api.example.org/webhooks/sms/dlr/<institution-slug>?token=<that value>
```

Gateways that can sign (a self-hosted Android SMS gateway, a relay) send
`X-HakiFlow-Signature: sha256=<hex HMAC-SHA256(secret, raw body)>` instead. Each report updates
`delivery_status` and is written to the audit chain.

### Audit hash chain

Each institution's audit rows form a chain: `row_hash = sha256(prev_hash | fields)`, with the
sequence number assigned under a per-institution lock. Editing, deleting or reordering a row
breaks the chain from that point; `audit_chain_breaks()` lists the breaks. Deleting the newest
rows is caught by comparing the head hash with the one recorded in the last backup manifest.

## Secrets

The app never reads `.env` files. Inject variables at runtime:

```bash
infisical run --env=prod -- build/install/haki-backend/bin/haki-backend serve
doppler run -- build/install/haki-backend/bin/haki-backend serve
```

`.env.example` lists every setting. At startup the configuration is validated as a whole:
required values present, JDBC URL shape, secrets at least 16–32 characters, not placeholders
(`change-me`, `example`, …) and with enough entropy, `HAKIFLOW_MFA_KEY` exactly 32 bytes,
`https://` public URL, the API not connecting as `postgres`. On failure the process exits with
code 78 and lists every problem (never the values). `HAKIFLOW_ENV=development` relaxes the
strength and https checks for local work.

## Backups and restore drills

```bash
# nightly on the database host (cron), with an rclone remote for R2 or B2 configured
PGHOST=... PGUSER=hakiflow_owner PGDATABASE=hakiflow BACKUP_REMOTE=r2:hakiflow-backups scripts/backup.sh
# restore any dump into a scratch database and verify it
scripts/restore-verify.sh backups/hakiflow-<stamp>.dump backups/hakiflow-<stamp>.manifest.json
```

`backup.sh` writes a compressed custom-format dump and a manifest (checksum, audit-chain
head per institution). `.github/workflows/restore-drill.yml` runs weekly: it downloads the
newest dump, fails if it is more than 2 days old, restores it into a throwaway PostgreSQL,
and fails on any chain break or head mismatch. Set the `BACKUP_S3_*` repository secrets
(a read-only key); without them it runs a synthetic drill and warns.

## Run with Docker Compose

```bash
infisical run --env=dev -- docker compose up --build   # or export the variables yourself
```

Starts PostgreSQL (creates the `haki_app` role on first start), ClamAV (`clamav/clamav`, with
freshclam), migrations, the API and haki-ai (expects a checkout at `../haki-ai`). ClamAV needs a
couple of minutes and ~1.5 GB of RAM to load signatures the first time.

## Run locally

```bash
# 1. Database roles: an owner for migrations and a separate app role for the API
psql -U postgres -c "create role hakiflow_owner login password '<choose a password>'"
psql -U postgres -c "create role haki_app login password '<choose a password>' nosuperuser nobypassrls"
psql -U postgres -c "create database hakiflow owner hakiflow_owner"

# 2. Settings: export the variables from .env.example (HAKIFLOW_ENV=development locally),
#    or run the commands below under `infisical run --` / `doppler run --`

# 3. Build, migrate, create the first institution
./gradlew installDist
build/install/haki-backend/bin/haki-backend migrate
build/install/haki-backend/bin/haki-backend bootstrap eacc "Ethics and Anti-Corruption Commission" admin@example.org
#    prints a one-time admin password

# 4. Run (start haki-ai first if you want AI features)
build/install/haki-backend/bin/haki-backend serve
```

The app role **must not** own the tables or be a superuser, or row-level security is bypassed.

## Tests

Load tests: see [`tests/load/README.md`](tests/load/README.md).

```bash
./gradlew test
```

Needs a PostgreSQL superuser connection (default `jdbc:postgresql://127.0.0.1:5432/postgres?user=postgres`,
override with `HAKIFLOW_TEST_DB_URL`). Each run creates a fresh database and uses a restricted role,
so row-level security is exercised. CI runs the same on every push.

## Not done yet

- Custody chain, legal holds, retention (Module 4).
- Investigation plans, tasks and interviews (Module 5); ADR and prosecution flows (Module 6); analytics (Module 8).
- Complaint status lookup for the public submitter (they get SMS/email updates, but there is no lookup endpoint).
- USSD channel (the k6 burst test drives the public intake endpoint instead).
- Rate limiting on public intake, login and forgot-password (put it at the edge); requiring MFA per role.
- AI calls run inside the request; move them to a background job queue for long documents.
- Encryption at rest and monitoring (deployment work). The Dockerfile and compose file have not been run in this environment.
- Swahili interface text and error messages.
