-- Smart automatic retry and crash recovery for scheduled Telegram posts.
-- Run this once in Supabase SQL Editor before deploying the matching app release.

alter table public.posts
  add column if not exists retry_count integer not null default 0,
  add column if not exists next_retry_at timestamptz;

create index if not exists posts_retry_due_idx
  on public.posts(status, next_retry_at, scheduled_at)
  where status = 'scheduled';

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
     and coalesce(next_retry_at, scheduled_at) <= p_now
   order by coalesce(next_retry_at, scheduled_at) asc
   limit greatest(1, least(coalesce(p_limit,10),100))
   for update skip locked
 )
 update public.posts p
 set status = 'processing',
     processing_started_at = p_now,
     next_retry_at = null,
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
