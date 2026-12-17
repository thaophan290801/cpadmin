-- Initial migration for a fresh Supabase project. No customer data.
begin;
create schema cp_private;
revoke all on schema cp_private from public;
create table cp_private.members (
  user_id uuid primary key references auth.users on delete cascade,
  position text not null check(position in ('admin','reception','technical'))
);
create function cp_private.position_of_user() returns text
language sql stable security definer set search_path='' as $$
 select position from cp_private.members where user_id=auth.uid()
$$;
revoke all on function cp_private.position_of_user() from public;
grant usage on schema cp_private to authenticated;
grant execute on function cp_private.position_of_user() to authenticated;
-- Directory contains only contact information shared among staff.
create table public.cp_directory (
 id uuid primary key default gen_random_uuid(),
 display_name text not null, floor_name text, unit_name text,
 contacts jsonb not null default '[]', active boolean not null default true,
 archived_at timestamptz
);
create table public.cp_documents (
 id uuid primary key default gen_random_uuid(),
 customer uuid references public.cp_directory,
 parent_id uuid references public.cp_documents,
 kind text not null, reference text unique, template_version text,
 snapshot jsonb not null, starts_on date, ends_on date,
 archived_at timestamptz, created_at timestamptz default now(),
 check(ends_on >= starts_on)
);
create table public.cp_deposits (
 id uuid primary key default gen_random_uuid(),
 document_id uuid not null references public.cp_documents,
 direction text not null check(direction in ('collect','refund')),
 amount_vnd numeric(18,0) not null check(amount_vnd>0),
 due_on date, paid_on date
);
create table public.cp_notices (
 id uuid primary key default gen_random_uuid(),
 owner_id uuid not null default auth.uid() references auth.users,
 subject text not null, body text not null, scheduled_on date,
 archived_at timestamptz
);
do $$
declare t text;
begin
 foreach t in array array['cp_directory','cp_documents','cp_deposits','cp_notices'] loop
 execute format('alter table public.%I enable row level security',t);
 execute format('revoke all on public.%I from public,anon,authenticated',t);
 execute format('grant select,insert,update on public.%I to authenticated',t);
 execute format('create policy admin_access on public.%I for all to authenticated using (cp_private.position_of_user() = ''admin'') with check (cp_private.position_of_user() = ''admin'')',t);
 end loop;
end $$;
create policy contacts_read on public.cp_directory for select to authenticated
 using(cp_private.position_of_user() is not null);
create policy reception_write on public.cp_directory for all to authenticated
 using(cp_private.position_of_user()='reception') with check(cp_private.position_of_user()='reception');
create policy notices_read on public.cp_notices for select to authenticated
 using(cp_private.position_of_user() is not null);
create policy notices_own on public.cp_notices for all to authenticated
 using(cp_private.position_of_user() is not null and owner_id=auth.uid())
 with check(cp_private.position_of_user() is not null and owner_id=auth.uid());
insert into storage.buckets(id,name,public) values ('cp-documents','cp-documents',false);
create policy cp_private_documents on storage.objects for all to authenticated
 using(bucket_id='cp-documents' and cp_private.position_of_user()='admin')
 with check(bucket_id='cp-documents' and cp_private.position_of_user()='admin');
commit;
