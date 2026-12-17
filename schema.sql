begin;
create schema if not exists cp_private;
revoke all on schema cp_private from public;
create table if not exists cp_private.members(user_id uuid primary key references auth.users on delete cascade, position text not null check(position in ('admin','reception','technical')));
create table if not exists cp_private.app_records(
 id uuid primary key, kind text not null check(kind in ('c','d','e','m')), payload jsonb not null,
 rev integer not null default 1, updated_at timestamptz not null default now());
create unique index if not exists cp_customer_code on cp_private.app_records(lower(trim(payload->>'code'))) where kind='c' and nullif(trim(payload->>'code'),'') is not null;
revoke all on cp_private.members, cp_private.app_records from public,anon,authenticated;
alter table cp_private.members enable row level security;
alter table cp_private.app_records enable row level security;
create or replace function public.cp_app(op text, arg jsonb default '{}'::jsonb)
returns jsonb language plpgsql security definer set search_path='' as $fn$
declare
 r text; item jsonb; oldrow cp_private.app_records%rowtype; target uuid; typ text; result jsonb; cnt int:=0;
 shared text[]:=array['name','room','floor','email','status','phone','contact'];
 fields text[]:=array['code','name','en','tax','address','addressEn','license','licenseEn','rep','repEn','sign','job','jobEn','phone','notes'];
begin
 select m.position into r from cp_private.members m join auth.users u on m.user_id=u.id
 where m.user_id=auth.uid() and u.email_confirmed_at is not null and u.deleted_at is null and (u.banned_until is null or u.banned_until<now());
 if r is null then raise exception 'not_authorized' using errcode='42501'; end if;
 if op='read' then
 select coalesce(jsonb_agg(
 (case when kind='c' and r<>'admin' then (select coalesce(jsonb_object_agg(key,value),'{}'::jsonb) from jsonb_each(payload) where key=any(shared)) else payload end)
 || jsonb_build_object('id',id,'k',kind,'rev',rev) order by updated_at desc,id),'[]'::jsonb)
 into result from cp_private.app_records where r='admin' or (kind in ('c','m','e') and coalesce(payload->>'deleted','false')='false');
 return jsonb_build_object('role',r,'records',result);
 elsif op='save' then
 target:=(arg->>'id')::uuid;typ:=arg->>'k';
 select * into oldrow from cp_private.app_records where id=target for update;
 if found then
 if oldrow.kind<>typ or oldrow.rev is distinct from (arg->>'rev')::int then raise exception 'conflict'; end if;
 elsif arg ? 'rev' then raise exception 'conflict'; end if;
 item:=arg - array['id','rev','k'];
 if r<>'admin' then
 if typ='d' or (typ='c' and r<>'reception') or coalesce(oldrow.payload->>'deleted','false')<>'false' or item ? 'deleted' then raise exception 'denied'; end if;
 if typ='c' then
 select coalesce(oldrow.payload,'{}'::jsonb)||coalesce(jsonb_object_agg(key,value),'{}'::jsonb) into item from jsonb_each(item) where key=any(shared) and jsonb_typeof(value)='string';
 end if;
 end if;
 if typ='c' and nullif(trim(item->>'name'),'') is null then raise exception 'missing name'; end if;
 if oldrow.id is null then insert into cp_private.app_records(id,kind,payload) values(target,typ,item);
 else update cp_private.app_records set payload=item,rev=rev+1,updated_at=now() where id=target; end if;
 return 'true'::jsonb;
 elsif op='import' and r='admin' then
 if jsonb_array_length(arg)>5000 then raise exception 'too many';end if;
 for item in select value from jsonb_array_elements(arg) loop
 select jsonb_object_agg(key, to_jsonb(trim(value#>>'{}'))) into item from jsonb_each(item) where key=any(fields) and jsonb_typeof(value)='string' and trim(value#>>'{}')<>'';
 if item->>'code' is null or item->>'name' is null then raise exception 'missing code/name'; end if;
 update cp_private.app_records set payload=payload||item,rev=rev+1,updated_at=now() where kind='c' and lower(trim(payload->>'code'))=lower(item->>'code');
 if not found then insert into cp_private.app_records(id,kind,payload) values(gen_random_uuid(),'c',item||jsonb_build_object('status','Chưa xác nhận'));end if;
 cnt:=cnt+1;
 end loop;return to_jsonb(cnt);
 elsif op='members' and r='admin' then
 select coalesce(jsonb_agg(jsonb_build_object('email',u.email,'role',m.position)),'[]'::jsonb) into result from cp_private.members m join auth.users u on u.id=m.user_id;return result;
 elsif op='assign' and r='admin' then
 select id into target from auth.users where lower(email)=lower(trim(arg->>'email')) and email_confirmed_at is not null and deleted_at is null;
 if target is null or target=auth.uid() or exists(select 1 from cp_private.members where user_id=target and position='admin') then raise exception 'invalid account';end if;
 if arg->>'role'='remove' then delete from cp_private.members where user_id=target;
 elsif arg->>'role' in ('reception','technical') then insert into cp_private.members values(target,arg->>'role') on conflict(user_id) do update set position=excluded.position;
 else raise exception 'invalid role';end if; return 'true'::jsonb;
 end if;
 raise exception 'denied';
end;
$fn$;
revoke all on function public.cp_app(text,jsonb) from public,anon;
grant execute on function public.cp_app(text,jsonb) to authenticated;
commit;
