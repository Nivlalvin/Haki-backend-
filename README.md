# HakiFlow One — backend API (Kotlin)

Stage I/II core of HakiFlow One: institutions and users, public complaint intake,
case management with a guarded lifecycle, evidence documents, an append-only
audit log, and human review of AI suggestions from the
[haki-ai](https://github.com/Nivlalvin/haki-ai) service.

**Stack:** Kotlin 2.4 · Ktor 3 · PostgreSQL 16 (JDBC + HikariCP) · Flyway versioned migrations · JUnit against real PostgreSQL.

## Status against the plan

| Plan item | Status |
|---|---|
| Module 1 — Institutional identity | ✅ Institutions, users, five roles, permission map, admin endpoints |
| Module 2 — Complaint intake | ✅ Public submission, anonymous and protected-disclosure flags. ⚠️ Needs edge rate limiting before going public |
| Module 3 — Case management | ✅ Reference numbers, classification, assignment, guarded lifecycle, supervisor-only closure |
| Module 4 — Evidence management | ⚠️ Partial: immutable text documents with SHA-256. No file uploads, malware scanning, custody chain, legal holds or retention yet |
| Module 5 — Investigation management | ⚠️ Partial: assignment, investigator-only access to assigned cases, findings handover. No plans, tasks or interviews yet |
| Module 6 — Resolution workflows | ⚠️ Partial: referral and authorised closure. No ADR or prosecution flows |
| Module 7 — Intelligence | ✅ Integration with haki-ai: signed calls, suggestions stored, officer accept/edit/reject |
| Module 8 — Institutional analytics | ❌ Not started |
| Tenant isolation & object-level authorization | ✅ App-level filters **and** PostgreSQL row-level security; tested |
| Session lifecycle | ✅ Hashed tokens, 30 min idle, 12 h absolute, logout, revocation on deactivation or role change, lockout after 5 failures |
| Signed AI communication | ✅ HMAC-SHA256, matches haki-ai byte for byte (test vector) |
| Auditability | ✅ Append-only audit log written in the same transaction; database rejects edits |
| Versioned migrations, automated tests | ✅ Flyway; 32 tests on real PostgreSQL; CI workflow |

## API

All endpoints except public intake, login and health need `Authorization: Bearer <token>`.
Errors are `{"error": "<code>"}`. Cases outside your institution or your assignment return
`404`, so their existence is not revealed.

| Method & path | Who | What it does |
|---|---|---|
| `GET /healthz` | anyone | Liveness |
| `POST /v1/public/{institution}/complaints` | public | Submit a complaint; returns its reference (e.g. `HF-2026-000001`) |
| `POST /v1/auth/login` | staff | Institution slug + email + password → session token |
| `POST /v1/auth/logout` | staff | Ends the session |
| `GET /v1/me` | staff | Current user, role and permissions |
| `GET/POST /v1/admin/users` | admin | List / create users |
| `PATCH /v1/admin/users/{id}` | admin | Change role or deactivate (ends their sessions) |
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
| `GET /v1/audit?entityId=` | admin, supervisor, auditor | Audit trail |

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

## Run locally

```bash
# 1. Database roles: an owner for migrations and a separate app role for the API
psql -U postgres -c "create role hakiflow_owner login password '<choose a password>'"
psql -U postgres -c "create role haki_app login password '<choose a password>' nosuperuser nobypassrls"
psql -U postgres -c "create database hakiflow owner hakiflow_owner"

# 2. Settings
cp .env.example .env    # edit, then:
set -a; . ./.env; set +a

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

```bash
./gradlew test
```

Needs a PostgreSQL superuser connection (default `jdbc:postgresql://127.0.0.1:5432/postgres?user=postgres`,
override with `HAKIFLOW_TEST_DB_URL`). Each run creates a fresh database and uses a restricted role,
so row-level security is exercised. CI runs the same on every push.

## Not done yet

- File uploads, malware scanning, object storage, custody chain, legal holds, retention (Module 4).
- Investigation plans, tasks and interviews (Module 5); ADR and prosecution flows (Module 6); analytics (Module 8).
- Complaint status tracking for the public submitter.
- Rate limiting on public intake and login; MFA for staff.
- AI calls run inside the request; move them to a background job queue for long documents.
- Encryption at rest, backups and restore drills, monitoring (deployment work).
- Swahili interface text and error messages.
