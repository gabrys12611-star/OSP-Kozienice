create table public.memberships(user_id uuid primary key references auth.users(id) on delete cascade, role text not null check(role in ('admin','member')));
create table public.records(id uuid primary key default gen_random_uuid(), module text not null check(module in ('alarms','members','availability','vehicles','equipment','calendar','incidents','training','news')), title text not null, details text, event_date date, owner uuid references auth.users(id) on delete set null, created_at timestamptz default now());
alter table public.memberships enable row level security;
alter table public.records enable row level security;
create function public.is_member() returns boolean language sql stable security definer set search_path='' as $$select exists(select 1 from public.memberships where user_id=auth.uid())$$;
create function public.is_admin() returns boolean language sql stable security definer set search_path='' as $$select exists(select 1 from public.memberships where user_id=auth.uid() and role='admin')$$;
revoke all on function public.is_member() from public;
revoke all on function public.is_admin() from public;
grant execute on function public.is_member(),public.is_admin() to authenticated;
create policy membership_read on public.memberships for select to authenticated using(user_id=auth.uid() or public.is_admin());
create policy membership_admin on public.memberships for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy records_read on public.records for select to authenticated using(public.is_member());
create policy records_admin on public.records for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy availability_insert on public.records for insert to authenticated with check(public.is_member() and module='availability' and owner=auth.uid());
create policy availability_update on public.records for update to authenticated using(public.is_member() and module='availability' and owner=auth.uid()) with check(public.is_member() and module='availability' and owner=auth.uid());
create policy availability_delete on public.records for delete to authenticated using(public.is_member() and module='availability' and owner=auth.uid());
-- Po utworzeniu konta w Authentication uruchom osobno:
-- insert into public.memberships(user_id,role) values ('UUID-KONTA','admin');
