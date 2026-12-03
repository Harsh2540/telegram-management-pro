-- TeleManager Pro mobile-password authentication and tenant isolation.
-- Run once in Supabase SQL Editor before deploying this branch.
create extension if not exists pgcrypto;
create table if not exists public.app_users (
 id uuid primary key default gen_random_uuid(),
 phone text not null unique check (phone ~ '^[6-9][0-9]{9}$'),
 password_salt text not null,
 password_hash text not null,
 created_at timestamptz not null default now()
);
create table if not exists public.app_sessions (
 id uuid primary key default gen_random_uuid(),
 user_id uuid not null references public.app_users(id) on delete cascade,
 token_hash text not null unique,
 expires_at timestamptz not null,
 created_at timestamptz not null default now()
);

-- Ensure the optional media/link feature tables exist before adding tenant ownership.
create table if not exists public.media_assets (
 id uuid primary key default gen_random_uuid(),
 name text not null,
 mime text not null,
 size_bytes bigint not null default 0,
 storage_key text not null,
 url text not null,
 created_at timestamptz not null default now()
);
create table if not exists public.link_campaigns (
 id uuid primary key default gen_random_uuid(),
 title text not null,
 destination_url text not null,
 code text not null unique,
 active boolean not null default true,
 created_at timestamptz not null default now()
);
create table if not exists public.link_clicks (
 id uuid primary key default gen_random_uuid(),
 campaign_id uuid not null references public.link_campaigns(id) on delete cascade,
 visitor_hash text not null,
 user_agent text,
 created_at timestamptz not null default now()
);

create index if not exists app_sessions_lookup_idx on public.app_sessions(token_hash,expires_at);
alter table public.channels add column if not exists owner_id uuid references public.app_users(id) on delete cascade;
alter table public.posts add column if not exists owner_id uuid references public.app_users(id) on delete cascade;
alter table public.templates add column if not exists owner_id uuid references public.app_users(id) on delete cascade;
alter table public.media_assets add column if not exists owner_id uuid references public.app_users(id) on delete cascade;
alter table public.link_campaigns add column if not exists owner_id uuid references public.app_users(id) on delete cascade;
create index if not exists channels_owner_id_idx on public.channels(owner_id);
create index if not exists posts_owner_id_idx on public.posts(owner_id,scheduled_at);
create index if not exists templates_owner_id_idx on public.templates(owner_id);
create index if not exists media_assets_owner_id_idx on public.media_assets(owner_id);
create index if not exists link_campaigns_owner_id_idx on public.link_campaigns(owner_id);
alter table public.app_users enable row level security;
alter table public.app_sessions enable row level security;
-- Keep SUPABASE_SERVICE_ROLE_KEY private in Render. First registered account claims
-- existing unassigned records to preserve the original workspace.

-- Atomically assign pre-existing workspace records to the first account that registers.
create table if not exists public.legacy_workspace_claim (
 id smallint primary key check (id = 1),
 owner_id uuid not null references public.app_users(id) on delete cascade,
 claimed_at timestamptz not null default now()
);
create or replace function public.claim_legacy_workspace(p_user_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_owner uuid;
begin
  insert into public.legacy_workspace_claim(id, owner_id)
  values (1, p_user_id)
  on conflict (id) do nothing;

  select owner_id into v_owner
  from public.legacy_workspace_claim
  where id = 1;

  if v_owner <> p_user_id then
    return false;
  end if;

  update public.channels set owner_id = p_user_id where owner_id is null;
  update public.posts set owner_id = p_user_id where owner_id is null;
  update public.templates set owner_id = p_user_id where owner_id is null;
  update public.media_assets set owner_id = p_user_id where owner_id is null;
  update public.link_campaigns set owner_id = p_user_id where owner_id is null;
  return true;
end;
$$;

-- Scheduler compatibility: add the processing lease column and allow the
-- scheduler's transient "processing" state on databases created from schema.sql.
alter table public.posts add column if not exists processing_started_at timestamptz;
alter table public.posts drop constraint if exists posts_status_check;
alter table public.posts add constraint posts_status_check
 check (status in ('draft','scheduled','processing','sent','failed'));

create or replace function public.claim_due_posts(p_now timestamptz, p_limit integer default 10)
returns setof public.posts
language plpgsql
security definer
set search_path = public
as $$
begin
 return query
 with due as (
   select id
   from public.posts
   where status = 'scheduled'
     and scheduled_at <= p_now
   order by scheduled_at asc
   limit greatest(1, least(coalesce(p_limit,10),100))
   for update skip locked
 )
 update public.posts p
 set status = 'processing',
     processing_started_at = p_now,
     updated_at = p_now
 from due
 where p.id = due.id
 returning p.*;
end;
$$;


-- These SECURITY DEFINER RPCs must only be callable by the trusted server
-- using the Supabase service-role key, never by browser/anon clients.
revoke all on function public.claim_legacy_workspace(uuid) from public;
revoke all on function public.claim_legacy_workspace(uuid) from anon;
revoke all on function public.claim_legacy_workspace(uuid) from authenticated;
grant execute on function public.claim_legacy_workspace(uuid) to service_role;

revoke all on function public.claim_due_posts(timestamptz, integer) from public;
revoke all on function public.claim_due_posts(timestamptz, integer) from anon;
revoke all on function public.claim_due_posts(timestamptz, integer) from authenticated;
grant execute on function public.claim_due_posts(timestamptz, integer) to service_role;


-- Telegram private-chat controls for individual scheduled posts.
alter table public.posts add column if not exists delivery_paused boolean not null default false;
alter table public.posts add column if not exists control_alerted_at timestamptz;
create index if not exists posts_upcoming_control_alert_idx
  on public.posts(status, scheduled_at)
  where status = 'scheduled' and control_alerted_at is null;

create table if not exists public.telegram_control_links (
  owner_id uuid primary key references public.app_users(id) on delete cascade,
  telegram_user_id text not null unique,
  chat_id text not null,
  linked_at timestamptz not null default now()
);
create table if not exists public.telegram_control_codes (
  code text primary key,
  owner_id uuid not null references public.app_users(id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists telegram_control_codes_expiry_idx
  on public.telegram_control_codes(expires_at);

-- A stopped post stays scheduled but cannot be claimed by the delivery worker.
create or replace function public.claim_due_posts(p_now timestamptz, p_limit integer default 10)
returns setof public.posts
language plpgsql
security definer
set search_path = public
as $$
begin
 return query
 with due as (
   select id
   from public.posts
   where status = 'scheduled'
     and coalesce(delivery_paused,false) = false
     and scheduled_at <= p_now
   order by scheduled_at asc
   limit greatest(1, least(coalesce(p_limit,10),100))
   for update skip locked
 )
 update public.posts p
 set status = 'processing',
     processing_started_at = p_now,
     updated_at = p_now
 from due
 where p.id = due.id
 returning p.*;
end;
$$;
revoke all on function public.claim_due_posts(timestamptz, integer) from public;
revoke all on function public.claim_due_posts(timestamptz, integer) from anon;
revoke all on function public.claim_due_posts(timestamptz, integer) from authenticated;
grant execute on function public.claim_due_posts(timestamptz, integer) to service_role;
