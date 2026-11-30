-- Run this entire script in Supabase SQL Editor.
create extension if not exists pgcrypto;
create table if not exists public.channels (
 id uuid primary key default gen_random_uuid(),
 name text not null,
 chat_id text not null,
 bot_token text not null,
 created_at timestamptz not null default now()
);
create table if not exists public.posts (
 id uuid primary key default gen_random_uuid(),
 channel_id uuid not null references public.channels(id) on delete cascade,
 message text not null default '',
 media_url text,
 media_key text,
 media_type text not null default 'none',
 scheduled_at timestamptz not null,
 status text not null default 'scheduled' check(status in ('draft','scheduled','sent','failed')),
 repeat_rule text not null default 'none' check(repeat_rule in ('none','daily','weekly')),
 repeat_days text[] not null default '{}',
 template_id uuid,
 error text,
 sent_at timestamptz,
 last_sent_at timestamptz,
 last_message_id bigint,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);
create table if not exists public.templates (
 id uuid primary key default gen_random_uuid(),
 name text not null,
 message text not null default '',
 media_url text,
 media_key text,
 media_type text not null default 'none',
 created_at timestamptz not null default now()
);
create table if not exists public.settings (
 key text primary key,
 value text not null
);
create index if not exists posts_due_idx on public.posts(status,scheduled_at);
create index if not exists posts_channel_idx on public.posts(channel_id,scheduled_at);
alter table public.channels enable row level security;
alter table public.posts enable row level security;
alter table public.templates enable row level security;
alter table public.settings enable row level security;
-- Server uses service_role key; do not expose it in browser code.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('telegram-media','telegram-media',true,52428800,array['image/jpeg','image/png','image/webp','image/gif','video/mp4','video/quicktime','video/x-m4v'])
on conflict(id) do nothing;
