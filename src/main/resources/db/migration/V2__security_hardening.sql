-- V2: tamper-evident audit chain, password reset, TOTP MFA, attachments with
-- malware-scan quarantine, and a notification outbox. Every new table is
-- tenant-scoped, under row-level security, with tenant-prefixed keys.

-- ===================================================================== audit hash chain
-- Each institution's audit rows form a chain: row_hash = sha256(prev_hash | fields).
-- Editing, deleting or reordering any row breaks every hash after it.
-- chain_seq is assigned under a per-institution lock, so the chain order is the
-- commit order even when transactions interleave.

alter table audit_log add column chain_seq bigint, add column prev_hash bytea, add column row_hash bytea;

create function audit_row_hash(prev bytea, id bigint, chain_seq bigint, institution_id uuid, actor uuid, action text,
                               entity_type text, entity_id uuid, detail jsonb, created_at timestamptz)
returns bytea language sql immutable as $$
    select sha256(convert_to(concat_ws('|',
        coalesce(encode(prev, 'hex'), 'genesis'), id::text, chain_seq::text, institution_id::text,
        coalesce(actor::text, ''), action, entity_type, coalesce(entity_id::text, ''), detail::text,
        ((extract(epoch from created_at) * 1000000)::bigint)::text), 'UTF8'))
$$;

create function audit_chain() returns trigger language plpgsql as $$
declare
    last_hash bytea;
    last_seq  bigint;
begin
    perform pg_advisory_xact_lock(hashtextextended('hakiflow.audit.' || new.institution_id::text, 0));
    select a.row_hash, a.chain_seq into last_hash, last_seq
      from audit_log a where a.institution_id = new.institution_id
      order by a.chain_seq desc limit 1;
    new.chain_seq := coalesce(last_seq, 0) + 1;
    new.prev_hash := last_hash;
    new.row_hash  := audit_row_hash(last_hash, new.id, new.chain_seq, new.institution_id, new.actor_user_id,
                                    new.action, new.entity_type, new.entity_id, new.detail, new.created_at);
    return new;
end $$;

-- Backfill rows written before V2, in id order.
alter table audit_log disable trigger audit_log_append_only;
do $$
declare r record; last_hash bytea; seq bigint; inst uuid;
begin
    for inst in select distinct institution_id from audit_log loop
        last_hash := null; seq := 0;
        for r in select * from audit_log where institution_id = inst order by id loop
            seq := seq + 1;
            update audit_log set chain_seq = seq, prev_hash = last_hash,
                row_hash = audit_row_hash(last_hash, r.id, seq, r.institution_id, r.actor_user_id, r.action, r.entity_type, r.entity_id, r.detail, r.created_at)
             where id = r.id
             returning row_hash into last_hash;
        end loop;
    end loop;
end $$;
alter table audit_log enable trigger audit_log_append_only;

alter table audit_log alter column chain_seq set not null, alter column row_hash set not null;
alter table audit_log add constraint audit_chain_unique unique (institution_id, chain_seq);

create trigger audit_log_chain before insert on audit_log for each row execute function audit_chain();

-- Returns one row per broken link. Empty = intact. Runs with the caller's rights,
-- so under RLS the application sees its own institution; a superuser sees all.
-- Note: deleting the newest rows of a chain is only detectable against an
-- externally kept head (see audit_chain_heads and the backup script).
create function audit_chain_breaks() returns table (institution_id uuid, chain_seq bigint, audit_id bigint, problem text)
language sql stable as $$
    with ordered as (
        select a.*,
               lag(a.row_hash)  over w as expected_prev,
               lag(a.chain_seq) over w as previous_seq
          from audit_log a
        window w as (partition by a.institution_id order by a.chain_seq)
    )
    select o.institution_id, o.chain_seq, o.id,
           case
               when o.chain_seq <> coalesce(o.previous_seq, 0) + 1 then 'missing row before this one'
               when o.prev_hash is distinct from o.expected_prev then 'prev_hash does not match previous row'
               else 'row contents changed'
           end
      from ordered o
     where o.chain_seq <> coalesce(o.previous_seq, 0) + 1
        or o.prev_hash is distinct from o.expected_prev
        or o.row_hash <> audit_row_hash(o.prev_hash, o.id, o.chain_seq, o.institution_id, o.actor_user_id,
                                        o.action, o.entity_type, o.entity_id, o.detail, o.created_at)
$$;

-- Latest link per institution; record it outside the database (the backup script does).
create function audit_chain_heads() returns table (institution_id uuid, chain_seq bigint, row_hash text)
language sql stable as $$
    select distinct on (a.institution_id) a.institution_id, a.chain_seq, encode(a.row_hash, 'hex')
      from audit_log a order by a.institution_id, a.chain_seq desc
$$;

-- ===================================================================== password reset

create table password_reset_tokens (
    id             uuid primary key,
    institution_id uuid not null,
    user_id        uuid not null,
    token_hash     bytea not null unique,      -- sha256 of a 256-bit random token; the token itself is never stored
    created_at     timestamptz not null,
    expires_at     timestamptz not null,
    used_at        timestamptz,
    foreign key (institution_id, user_id) references users(institution_id, id)
);
create index reset_user on password_reset_tokens (institution_id, user_id);

-- ===================================================================== TOTP MFA

alter table users
    add column totp_secret_enc  text,          -- AES-256-GCM, base64(iv || ciphertext+tag), AAD = user id
    add column totp_pending_enc text,          -- set during enrolment until the first code is confirmed
    add column totp_enabled     boolean not null default false,
    add column totp_last_step   bigint;        -- last accepted 30 s step: a code cannot be replayed

create table mfa_backup_codes (
    id             uuid primary key,
    institution_id uuid not null,
    user_id        uuid not null,
    code_hash      bytea not null,             -- sha256; codes are shown once
    used_at        timestamptz,
    created_at     timestamptz not null default now(),
    foreign key (institution_id, user_id) references users(institution_id, id),
    unique (institution_id, user_id, code_hash)
);

-- ===================================================================== attachments + malware scan

create type scan_status as enum ('pending', 'clean', 'infected', 'scan_error');

create table attachments (
    id             uuid primary key,
    institution_id uuid not null,
    case_id        uuid not null,
    filename       text not null,
    content_type   text not null,
    size_bytes     bigint not null check (size_bytes >= 0),
    sha256         text not null check (sha256 ~ '^[0-9a-f]{64}$'),
    storage_key    text not null,              -- incoming/..., clean/... or quarantine/...
    scan_status    scan_status not null default 'pending',
    scan_detail    text,                       -- e.g. signature name when infected
    scan_attempts  int not null default 0,
    uploaded_by    uuid,
    created_at     timestamptz not null default now(),
    scanned_at     timestamptz,
    foreign key (institution_id, case_id) references cases(institution_id, id),
    unique (institution_id, id)
);
create index attachments_case on attachments (institution_id, case_id);
create index attachments_rescan on attachments (scan_status) where scan_status in ('pending', 'scan_error');

-- ===================================================================== notification outbox

create table outbox_messages (
    id                  uuid primary key,
    institution_id      uuid not null references institutions(id),
    channel             text not null check (channel in ('email', 'sms')),
    recipient           text not null,
    subject             text,
    body                text,                  -- cleared once sent (may contain a reset link)
    template            text not null,
    status              text not null default 'pending' check (status in ('pending', 'sent', 'failed', 'dead')),
    attempts            int not null default 0,
    next_attempt_at     timestamptz not null default now(),
    last_error          text,
    provider            text,
    provider_message_id text,
    delivery_status     text,                  -- from delivery reports (e.g. Success, Failed)
    created_at          timestamptz not null default now(),
    sent_at             timestamptz,
    updated_at          timestamptz not null default now()
);
create index outbox_due on outbox_messages (institution_id, status, next_attempt_at);
create unique index outbox_provider_id on outbox_messages (institution_id, provider, provider_message_id) where provider_message_id is not null;

-- ===================================================================== RLS + grants

do $$
declare t text;
begin
    foreach t in array array['password_reset_tokens', 'mfa_backup_codes', 'attachments', 'outbox_messages'] loop
        execute format('alter table %I enable row level security', t);
        execute format(
            'create policy tenant_isolation on %I using (institution_id = nullif(current_setting(''app.institution_id'', true), '''')::uuid) '
            'with check (institution_id = nullif(current_setting(''app.institution_id'', true), '''')::uuid)', t);
    end loop;
end $$;

grant select, insert, update on password_reset_tokens, mfa_backup_codes, attachments, outbox_messages to ${appRole};
grant execute on function audit_chain_breaks(), audit_chain_heads() to ${appRole};
