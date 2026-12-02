-- HakiFlow One core schema: Module 1 (institutional identity), Module 2 (intake),
-- Module 3 (cases), the start of Module 4 (evidence documents), the audit log,
-- and human review of AI suggestions (Module 7).
--
-- Tenant isolation is enforced twice: every query in the application filters by
-- institution_id, AND PostgreSQL row-level security hides other institutions'
-- rows from the application role. ${appRole} must be a separate login role that
-- does not own these tables and is not a superuser, or RLS does not apply.

create table institutions (
    id          uuid primary key default gen_random_uuid(),
    slug        text not null unique check (slug ~ '^[a-z0-9-]{2,64}$'),
    name        text not null,
    created_at  timestamptz not null default now()
);

create table institution_categories (
    institution_id uuid not null references institutions(id),
    code           text not null check (code ~ '^[a-z0-9_]{2,64}$'),
    label          text not null,
    active         boolean not null default true,
    primary key (institution_id, code)
);

create table users (
    id             uuid primary key default gen_random_uuid(),
    institution_id uuid not null references institutions(id),
    email          text not null,
    display_name   text not null,
    password_hash  text not null,
    role           text not null check (role in ('institution_admin','supervisor','intake_officer','investigator','auditor')),
    active         boolean not null default true,
    failed_logins  int not null default 0,
    locked_until   timestamptz,
    created_at     timestamptz not null default now(),
    unique (institution_id, email),
    unique (institution_id, id)
);

-- Looked up by token hash before the tenant is known, so not under RLS.
-- Only the hash of the token is stored.
create table sessions (
    id             uuid primary key default gen_random_uuid(),
    token_hash     bytea not null unique,
    user_id        uuid not null references users(id),
    institution_id uuid not null references institutions(id),
    created_at     timestamptz not null,
    last_seen_at   timestamptz not null,
    expires_at     timestamptz not null,
    revoked_at     timestamptz
);

create table institution_counters (
    institution_id uuid not null references institutions(id),
    year           int  not null,
    last_value     int  not null,
    primary key (institution_id, year)
);

create table cases (
    id                      uuid primary key default gen_random_uuid(),
    institution_id          uuid not null references institutions(id),
    reference               text not null,
    status                  text not null check (status in ('received','registered','rejected','under_investigation','resolution_pending','referred','closed')),
    subject                 text not null,
    channel                 text not null check (channel in ('public_web','walk_in','phone','letter','referral')),
    category                text,
    priority                text check (priority in ('low','normal','high','urgent')),
    is_anonymous            boolean not null,
    is_protected_disclosure boolean not null,
    submitter_name          text,
    submitter_contact       text,
    assigned_to             uuid,
    status_note             text,
    created_at              timestamptz not null default now(),
    updated_at              timestamptz not null default now(),
    unique (institution_id, reference),
    unique (institution_id, id),
    foreign key (institution_id, category) references institution_categories(institution_id, code),
    -- composite key: a case can only be assigned to a user of the same institution
    foreign key (institution_id, assigned_to) references users(institution_id, id),
    check (not is_anonymous or (submitter_name is null and submitter_contact is null))
);

-- Evidence and submissions as text. Immutable once written; sha256 lets anyone
-- verify later that the text is what was submitted.
create table case_documents (
    id             uuid primary key default gen_random_uuid(),
    institution_id uuid not null,
    case_id        uuid not null,
    title          text not null,
    kind           text not null check (kind in ('submission','statement','evidence','correspondence','note')),
    text_content   text not null,
    sha256         text not null check (sha256 ~ '^[0-9a-f]{64}$'),
    created_by     uuid,
    created_at     timestamptz not null default now(),
    foreign key (institution_id, case_id) references cases(institution_id, id)
);

-- One row per AI call. The AI output is stored untouched; the officer's decision
-- and any edited version are stored beside it, never over it.
create table ai_suggestions (
    id             uuid primary key,
    institution_id uuid not null,
    case_id        uuid not null,
    task           text not null check (task in ('classify','summarize','extract','detect_pii')),
    ai_status      text not null check (ai_status in ('completed','needs_review','declined','failed')),
    review_reasons jsonb not null,
    output         jsonb,
    provenance     jsonb not null,
    document_ids   uuid[] not null,
    requested_by   uuid not null,
    requested_at   timestamptz not null default now(),
    decision       text not null default 'pending' check (decision in ('pending','accepted','edited','rejected')),
    decided_by     uuid,
    decided_at     timestamptz,
    decision_note  text,
    final_output   jsonb,
    foreign key (institution_id, case_id) references cases(institution_id, id),
    check ((decision = 'pending') = (decided_by is null))
);

create table audit_log (
    id             bigserial primary key,
    institution_id uuid not null,
    actor_user_id  uuid,
    action         text not null,
    entity_type    text not null,
    entity_id      uuid,
    detail         jsonb not null default '{}',
    created_at     timestamptz not null default now()
);

create index cases_inst_status on cases (institution_id, status);
create index cases_assigned on cases (institution_id, assigned_to);
create index docs_case on case_documents (institution_id, case_id);
create index ai_case on ai_suggestions (institution_id, case_id);
create index audit_entity on audit_log (institution_id, entity_id);
create index sessions_user on sessions (user_id);

-- Append-only tables: the database itself refuses edits and deletes.
create function forbid_change() returns trigger language plpgsql as $$
begin
    raise exception '% is append-only', tg_table_name using errcode = 'insufficient_privilege';
end $$;

create trigger audit_log_append_only before update or delete on audit_log
    for each row execute function forbid_change();
create trigger case_documents_immutable before update or delete on case_documents
    for each row execute function forbid_change();

-- Row-level security: rows are visible only when the transaction has set
-- app.institution_id to their institution. No setting -> no rows.
do $$
declare t text;
begin
    foreach t in array array['institution_categories','users','institution_counters','cases','case_documents','ai_suggestions','audit_log'] loop
        execute format('alter table %I enable row level security', t);
        execute format(
            'create policy tenant_isolation on %I using (institution_id = nullif(current_setting(''app.institution_id'', true), '''')::uuid) '
            'with check (institution_id = nullif(current_setting(''app.institution_id'', true), '''')::uuid)', t);
    end loop;
end $$;

-- Least privilege for the application role: no DELETE anywhere, no UPDATE on
-- append-only tables.
grant select on institutions to ${appRole};
grant select, insert, update on institution_categories, users, sessions, institution_counters, cases, ai_suggestions to ${appRole};
grant select, insert on case_documents, audit_log to ${appRole};
grant usage on sequence audit_log_id_seq to ${appRole};
