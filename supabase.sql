-- ZILZAL PLATFORM v6.2 — Secure APK Admin

create table if not exists public.apk_apps (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 80),
  version text default '',
  size_text text default '',
  category text default 'أخرى',
  description text default '',
  icon_url text default '',
  download_url text not null,
  visible boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.apk_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.apk_apps enable row level security;
alter table public.apk_admins enable row level security;

create or replace function public.is_apk_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists(
    select 1 from public.apk_admins a
    where a.user_id = auth.uid()
  );
$$;

revoke all on function public.is_apk_admin() from public;
grant execute on function public.is_apk_admin() to anon, authenticated;

-- الجمهور يرى التطبيقات المنشورة فقط
drop policy if exists "apk_public_visible" on public.apk_apps;
create policy "apk_public_visible"
on public.apk_apps
for select
to anon, authenticated
using (visible = true or public.is_apk_admin());

-- الإدارة للمدير فقط
drop policy if exists "apk_admin_insert" on public.apk_apps;
create policy "apk_admin_insert"
on public.apk_apps
for insert
to authenticated
with check (public.is_apk_admin());

drop policy if exists "apk_admin_update" on public.apk_apps;
create policy "apk_admin_update"
on public.apk_apps
for update
to authenticated
using (public.is_apk_admin())
with check (public.is_apk_admin());

drop policy if exists "apk_admin_delete" on public.apk_apps;
create policy "apk_admin_delete"
on public.apk_apps
for delete
to authenticated
using (public.is_apk_admin());

-- المدير يستطيع قراءة سجل المديرين لنفسه فقط
drop policy if exists "apk_admins_self_select" on public.apk_admins;
create policy "apk_admins_self_select"
on public.apk_admins
for select
to authenticated
using (user_id = auth.uid());

-- Realtime
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname='supabase_realtime'
      and schemaname='public'
      and tablename='apk_apps'
  ) then
    alter publication supabase_realtime add table public.apk_apps;
  end if;
end $$;

-- بعد إنشاء حساب المدير من Supabase Auth،
-- نفّذ الأمر التالي مرة واحدة مع بريد حساب المدير:
--
-- insert into public.apk_admins(user_id)
-- select id from auth.users where email='YOUR_ADMIN_EMAIL@example.com'
-- on conflict (user_id) do nothing;
