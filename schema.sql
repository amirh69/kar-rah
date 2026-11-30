-- کارراه: ساختار دیتابیس برای Supabase
-- یک بار در SQL Editor اجرا کنید. اجرای دوباره هم مشکلی ایجاد نمی‌کند.

-- ───────── جدول‌ها ─────────
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 80),
  role text not null default 'member' check (role in ('manager', 'member')),
  username text not null unique check (username ~ '^[a-z0-9._-]{3,30}$'),
  created_at timestamptz not null default now()
);

alter table public.profiles add column if not exists is_owner boolean not null default false;
create unique index if not exists profiles_one_owner on public.profiles ((true)) where is_owner;

create table if not exists public.tasks (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 1 and 300),
  note text not null default '' check (char_length(note) <= 1000),
  member_id uuid not null references public.profiles(id) on delete cascade,
  position bigint not null default ((extract(epoch from now()) * 1000)::bigint),
  status text not null default 'todo' check (status in ('todo', 'review', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  submitted_at timestamptz,
  approved_at timestamptz,
  rejected_at timestamptz,
  reject_note text not null default '' check (char_length(reject_note) <= 500)
);
alter table public.tasks add column if not exists due_date date;
alter table public.tasks add column if not exists reject_count int not null default 0;
-- چه کسی وظیفه را ساخته (برای قانون «تأیید با سازنده»)
alter table public.tasks add column if not exists created_by uuid default auth.uid();
create index if not exists tasks_member_idx on public.tasks (member_id);

-- ───────── تشخیص مسئول ─────────
create or replace function public.is_manager()
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'manager');
$$;
revoke all on function public.is_manager() from public, anon;
grant execute on function public.is_manager() to authenticated;

create or replace function public.is_owner()
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select exists (select 1 from public.profiles where id = auth.uid() and is_owner);
$$;
revoke all on function public.is_owner() from public, anon;
grant execute on function public.is_owner() to authenticated;

-- ───────── قفل‌های دسترسی (RLS) ─────────
alter table public.profiles enable row level security;
alter table public.tasks enable row level security;
revoke all on public.profiles, public.tasks from anon;

drop policy if exists profiles_select on public.profiles;
drop policy if exists profiles_insert on public.profiles;
drop policy if exists profiles_update on public.profiles;
drop policy if exists profiles_delete on public.profiles;
-- مسئول همه را می‌بیند. عضو فقط خودش را.
create policy profiles_select on public.profiles for select to authenticated
  using (public.is_manager() or id = auth.uid());
create policy profiles_insert on public.profiles for insert to authenticated
  with check (public.is_manager());
create policy profiles_update on public.profiles for update to authenticated
  using (public.is_manager()) with check (public.is_manager());
create policy profiles_delete on public.profiles for delete to authenticated
  using (public.is_manager());

drop policy if exists tasks_select on public.tasks;
drop policy if exists tasks_insert on public.tasks;
drop policy if exists tasks_update on public.tasks;
drop policy if exists tasks_delete on public.tasks;
-- مسئول همهٔ وظایف را می‌بیند. عضو فقط وظایف خودش را.
create policy tasks_select on public.tasks for select to authenticated
  using (public.is_manager() or member_id = auth.uid());
create policy tasks_insert on public.tasks for insert to authenticated
  with check (public.is_manager() and created_by = auth.uid());
create policy tasks_update on public.tasks for update to authenticated
  using (public.is_manager() or member_id = auth.uid())
  with check (public.is_manager() or member_id = auth.uid());
-- مالک همه را پاک می‌کند. مسئول: وظیفهٔ اعضا، یا وظیفه‌ای که خودش ساخته.
create policy tasks_delete on public.tasks for delete to authenticated
  using (public.is_owner() or (public.is_manager() and (
    created_by is null or created_by = auth.uid()
    or not exists (select 1 from public.profiles p where p.id = member_id and p.role = 'manager'))));

-- عضو فقط می‌تواند کار خودش را برای بررسی بفرستد یا از بررسی پس بگیرد.
-- تأیید و رد کردن، تغییر عنوان، اولویت و غیره فقط با مسئول است.
create or replace function public.tasks_guard()
returns trigger
language plpgsql
as $$
begin
  if public.is_manager() then
    -- مالک بدون محدودیت. برای وظیفهٔ یک مسئول:
    --  • اگر خودش برای خودش ساخته: خودش تأیید می‌کند
    --  • اگر مسئول دیگری ساخته: فقط همان سازنده (یا مالک) تأیید/رد/بازگردانی می‌کند
    if not public.is_owner()
       and exists (select 1 from public.profiles p where p.id = old.member_id and p.role = 'manager')
       and (
         (new.status in ('approved', 'rejected') and new.status is distinct from old.status)
         or (old.status = 'approved' and new.status is distinct from old.status)
       ) then
      if old.created_by is null then
        if old.member_id = auth.uid() and (select count(*) from public.profiles where role = 'manager') > 1 then
          raise exception 'not allowed';
        end if;
      elsif old.created_by <> auth.uid() then
        raise exception 'not allowed';
      end if;
    end if;
    -- شمارندهٔ ردشدن‌ها را فقط خود سیستم بالا می‌برد
    new.reject_count := old.reject_count
      + (case when new.status = 'rejected' and old.status is distinct from 'rejected' then 1 else 0 end);
    return new;
  end if;
  if auth.uid() is distinct from old.member_id then
    raise exception 'not allowed';
  end if;
  if new.title is distinct from old.title
     or new.note is distinct from old.note
     or new.member_id is distinct from old.member_id
     or new.position is distinct from old.position
     or new.created_at is distinct from old.created_at
     or new.approved_at is distinct from old.approved_at
     or new.rejected_at is distinct from old.rejected_at
     or new.due_date is distinct from old.due_date
     or new.reject_count is distinct from old.reject_count then
    raise exception 'members cannot change this';
  end if;
  if new.reject_note is distinct from old.reject_note and new.reject_note <> '' then
    raise exception 'members cannot change this';
  end if;
  if not (
    (old.status in ('todo', 'rejected') and new.status = 'review')
    or (old.status = 'review' and new.status = 'todo')
  ) then
    raise exception 'invalid status change';
  end if;
  return new;
end;
$$;
drop trigger if exists tasks_guard on public.tasks;
create trigger tasks_guard before update on public.tasks
  for each row execute function public.tasks_guard();

-- ───────── کارهای مدیریتی فقط برای مسئول ─────────
-- حذف کامل یک نفر (حساب ورود، پروفایل و وظایفش)
create or replace function public.delete_user(target uuid)
returns void
language plpgsql
security definer
set search_path = public, auth
as $$
begin
  if not public.is_manager() then
    raise exception 'not allowed';
  end if;
  if target = auth.uid() then
    raise exception 'not allowed';
  end if;
  if exists (select 1 from public.profiles where id = target and is_owner) then
    raise exception 'not allowed';
  end if;
  delete from auth.users where id = target;
end;
$$;
revoke all on function public.delete_user(uuid) from public, anon;
grant execute on function public.delete_user(uuid) to authenticated;

-- تعیین رمز جدید برای یک نفر
create or replace function public.set_user_pin(target uuid, new_pin text)
returns void
language plpgsql
security definer
set search_path = public, auth, extensions
as $$
begin
  if not public.is_manager() then
    raise exception 'not allowed';
  end if;
  if new_pin !~ '^[0-9]{6,10}$' then
    raise exception 'bad pin';
  end if;
  if target <> auth.uid() and exists (select 1 from public.profiles where id = target and is_owner) then
    raise exception 'not allowed';
  end if;
  update auth.users
     set encrypted_password = crypt(new_pin, gen_salt('bf')),
         updated_at = now()
   where id = target;
end;
$$;
revoke all on function public.set_user_pin(uuid, text) from public, anon;
grant execute on function public.set_user_pin(uuid, text) to authenticated;

-- ───────── مالک (مسئول اصلی) ─────────
-- مالک را هیچ مسئول دیگری نمی‌تواند به عضو تبدیل، حذف یا ویرایش کند و رمزش را عوض کند.
-- (فقط از SQL Editor خودِ Supabase می‌شود تغییرش داد.)
create or replace function public.profiles_guard()
returns trigger language plpgsql as $$
begin
  if auth.uid() is null then
    return coalesce(new, old);   -- SQL Editor و کارهای سرور
  end if;
  if tg_op = 'INSERT' then
    if new.is_owner then raise exception 'not allowed'; end if;
    return new;
  end if;
  if tg_op = 'DELETE' then
    if old.is_owner then raise exception 'not allowed'; end if;
    return old;
  end if;
  if new.is_owner is distinct from old.is_owner then raise exception 'not allowed'; end if;
  if old.is_owner and (auth.uid() <> old.id or new.role <> 'manager') then raise exception 'not allowed'; end if;
  return new;
end;
$$;
drop trigger if exists profiles_guard on public.profiles;
create trigger profiles_guard before insert or update or delete on public.profiles
  for each row execute function public.profiles_guard();

-- اگر هنوز مالکی نیست، قدیمی‌ترین مسئول مالک می‌شود
update public.profiles set is_owner = true
 where id = (select id from public.profiles where role = 'manager' order by created_at, id limit 1)
   and not exists (select 1 from public.profiles where is_owner);

-- ═════════ نسخهٔ ۲: گفتگوی زیر وظیفه، پیوست عکس، گفتگوی اعضا ═════════

-- آیا این وظیفه مال خود من است؟ / هنوز باز است (تأیید نشده)؟
create or replace function public.owns_task(tid uuid)
returns boolean language sql security definer stable set search_path = public as $$
  select exists (select 1 from public.tasks where id = tid and member_id = auth.uid());
$$;
create or replace function public.task_unlocked(tid uuid)
returns boolean language sql security definer stable set search_path = public as $$
  select exists (select 1 from public.tasks where id = tid and member_id = auth.uid() and status <> 'approved');
$$;
revoke all on function public.owns_task(uuid), public.task_unlocked(uuid) from public, anon;
grant execute on function public.owns_task(uuid), public.task_unlocked(uuid) to authenticated;

-- گفتگوی زیر هر وظیفه: فقط صاحب وظیفه و مسئول‌ها
create table if not exists public.task_comments (
  id uuid primary key default gen_random_uuid(),
  task_id uuid not null references public.tasks(id) on delete cascade,
  author_id uuid references public.profiles(id) on delete set null,
  body text not null check (char_length(body) between 1 and 1000),
  created_at timestamptz not null default now()
);
create index if not exists task_comments_task_idx on public.task_comments (task_id);

-- پیوست عکس (کوچک‌شده در خود برنامه)
create table if not exists public.task_files (
  id uuid primary key default gen_random_uuid(),
  task_id uuid not null references public.tasks(id) on delete cascade,
  uploader_id uuid references public.profiles(id) on delete set null,
  name text not null default '' check (char_length(name) <= 120),
  thumb text not null check (char_length(thumb) <= 40000),
  data text not null check (char_length(data) <= 600000),
  created_at timestamptz not null default now()
);
create index if not exists task_files_task_idx on public.task_files (task_id);
-- هر نوع فایل (تا حدود ۳ مگابایت): نوع و اندازه
alter table public.task_files add column if not exists mime text not null default 'image/jpeg';
alter table public.task_files add column if not exists size int not null default 0;
alter table public.task_files drop constraint if exists task_files_mime_check;
alter table public.task_files add constraint task_files_mime_check check (char_length(mime) <= 100);
alter table public.task_files drop constraint if exists task_files_data_check;
alter table public.task_files add constraint task_files_data_check check (char_length(data) <= 4300000);

-- گفتگوی اعضا: مسئول‌ها همه را می‌بینند، عضو فقط گفتگوهایی که در آن‌ها هست
create table if not exists public.conversations (
  id uuid primary key default gen_random_uuid(),
  title text check (title is null or char_length(title) <= 80),
  direct_key text unique,
  created_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);
create table if not exists public.conv_members (
  conv_id uuid not null references public.conversations(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  added_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  primary key (conv_id, user_id)
);
create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  conv_id uuid not null references public.conversations(id) on delete cascade,
  author_id uuid references public.profiles(id) on delete set null,
  body text not null,
  created_at timestamptz not null default now()
);
create index if not exists messages_conv_idx on public.messages (conv_id, created_at);
-- پیام می‌تواند یک فایل هم داشته باشد (تا حدود ۳ مگابایت)
alter table public.messages add column if not exists file_name text;
alter table public.messages add column if not exists file_mime text;
alter table public.messages add column if not exists file_size int;
alter table public.messages add column if not exists file_data text;
alter table public.messages drop constraint if exists messages_body_check;
alter table public.messages drop constraint if exists messages_body_or_file;
alter table public.messages add constraint messages_body_or_file check (
  char_length(body) <= 1000 and (char_length(body) >= 1 or file_name is not null));
alter table public.messages drop constraint if exists messages_file_check;
alter table public.messages add constraint messages_file_check check (
  (file_name is null) = (file_data is null)
  and (file_name is null or (char_length(file_name) <= 120 and char_length(file_data) <= 4300000 and char_length(coalesce(file_mime, '')) <= 100)));

create or replace function public.in_conv(cid uuid)
returns boolean language sql security definer stable set search_path = public as $$
  select exists (select 1 from public.conv_members where conv_id = cid and user_id = auth.uid());
$$;
revoke all on function public.in_conv(uuid) from public, anon;
grant execute on function public.in_conv(uuid) to authenticated;

alter table public.task_comments enable row level security;
alter table public.task_files enable row level security;
alter table public.conversations enable row level security;
alter table public.conv_members enable row level security;
alter table public.messages enable row level security;
revoke all on public.task_comments, public.task_files, public.conversations, public.conv_members, public.messages from anon;

drop policy if exists tc_select on public.task_comments;
drop policy if exists tc_insert on public.task_comments;
drop policy if exists tc_delete on public.task_comments;
create policy tc_select on public.task_comments for select to authenticated
  using (public.is_manager() or public.owns_task(task_id));
create policy tc_insert on public.task_comments for insert to authenticated
  with check (author_id = auth.uid() and (public.is_manager() or public.owns_task(task_id)));
create policy tc_delete on public.task_comments for delete to authenticated
  using (public.is_manager());

drop policy if exists tf_select on public.task_files;
drop policy if exists tf_insert on public.task_files;
drop policy if exists tf_delete on public.task_files;
create policy tf_select on public.task_files for select to authenticated
  using (public.is_manager() or public.owns_task(task_id));
create policy tf_insert on public.task_files for insert to authenticated
  with check (uploader_id = auth.uid() and (public.is_manager() or public.task_unlocked(task_id)));
create policy tf_delete on public.task_files for delete to authenticated
  using (public.is_manager() or (uploader_id = auth.uid() and public.task_unlocked(task_id)));

drop policy if exists cv_select on public.conversations;
drop policy if exists cv_insert on public.conversations;
drop policy if exists cv_update on public.conversations;
drop policy if exists cv_delete on public.conversations;
create policy cv_select on public.conversations for select to authenticated
  using (public.is_manager() or public.in_conv(id));
create policy cv_insert on public.conversations for insert to authenticated with check (public.is_manager());
create policy cv_update on public.conversations for update to authenticated
  using (public.is_manager()) with check (public.is_manager());
create policy cv_delete on public.conversations for delete to authenticated using (public.is_manager());

drop policy if exists cm_select on public.conv_members;
drop policy if exists cm_insert on public.conv_members;
drop policy if exists cm_delete on public.conv_members;
create policy cm_select on public.conv_members for select to authenticated
  using (public.is_manager() or public.in_conv(conv_id));
create policy cm_insert on public.conv_members for insert to authenticated with check (public.is_manager());
create policy cm_delete on public.conv_members for delete to authenticated using (public.is_manager());

drop policy if exists ms_select on public.messages;
drop policy if exists ms_insert on public.messages;
drop policy if exists ms_delete on public.messages;
create policy ms_select on public.messages for select to authenticated
  using (public.is_manager() or public.in_conv(conv_id));
create policy ms_insert on public.messages for insert to authenticated
  with check (author_id = auth.uid() and (public.is_manager() or public.in_conv(conv_id)));
create policy ms_delete on public.messages for delete to authenticated using (public.is_manager());

-- فهرست نام‌ها (فقط نام و نقش، بدون نام کاربری) برای نمایش نام در گفتگوها
create or replace function public.team_directory()
returns table (id uuid, name text, role text)
language sql security definer stable set search_path = public as $$
  select p.id, p.name, p.role from public.profiles p where auth.uid() is not null;
$$;
revoke all on function public.team_directory() from public, anon;
grant execute on function public.team_directory() to authenticated;

-- شروع گفتگوی دونفره: عضو فقط با عضو دیگر. اگر مسئول کسی را از آن گفتگو بیرون کرده باشد، دوباره باز نمی‌شود.
create or replace function public.start_chat(other uuid)
returns uuid language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); k text; cid uuid;
begin
  if me is null or other is null or other = me then raise exception 'not allowed'; end if;
  if not exists (select 1 from public.profiles where id = me) then raise exception 'not allowed'; end if;
  if not public.is_manager() and not exists (select 1 from public.profiles where id = other and role = 'member') then
    raise exception 'not allowed';
  end if;
  if not exists (select 1 from public.profiles where id = other) then raise exception 'not allowed'; end if;
  k := least(me::text, other::text) || '_' || greatest(me::text, other::text);
  select id into cid from public.conversations where direct_key = k;
  if cid is null then
    insert into public.conversations (direct_key, created_by) values (k, me) returning id into cid;
    insert into public.conv_members (conv_id, user_id, added_by) values (cid, me, me), (cid, other, me);
  elsif not exists (select 1 from public.conv_members where conv_id = cid and user_id = me) then
    raise exception 'not allowed';
  end if;
  return cid;
end;
$$;
revoke all on function public.start_chat(uuid) from public, anon;
grant execute on function public.start_chat(uuid) to authenticated;

-- گفتگوی گروهی (فقط مسئول)
create or replace function public.create_group(title text, ids uuid[])
returns uuid language plpgsql security definer set search_path = public as $$
declare cid uuid;
begin
  if not public.is_manager() then raise exception 'not allowed'; end if;
  insert into public.conversations (title, created_by) values (nullif(btrim(title), ''), auth.uid()) returning id into cid;
  insert into public.conv_members (conv_id, user_id, added_by)
    select cid, p.id, auth.uid() from public.profiles p where p.id = any(ids);
  return cid;
end;
$$;
revoke all on function public.create_group(text, uuid[]) from public, anon;
grant execute on function public.create_group(text, uuid[]) to authenticated;

-- ───────── دسترسی نقش‌ها به جدول‌ها ─────────
-- در پروژه‌های تازهٔ Supabase جدولی که با SQL ساخته می‌شود خودکار برای برنامه باز نمی‌شود. اینجا صریحاً باز می‌کنیم.
-- (دسترسی به ردیف‌ها همچنان با قفل‌های بالا کنترل می‌شود.)
grant usage on schema public to authenticated;
grant select, insert, update, delete on
  public.profiles, public.tasks, public.task_comments, public.task_files,
  public.conversations, public.conv_members, public.messages
  to authenticated;

-- ───────── همگام‌سازی زنده ─────────
do $$ begin
  alter publication supabase_realtime add table public.tasks;
exception when duplicate_object then null;
end $$;
do $$ begin
  alter publication supabase_realtime add table public.profiles;
exception when duplicate_object then null;
end $$;
do $$ declare t text; begin
  foreach t in array array['task_comments', 'task_files', 'conversations', 'conv_members', 'messages'] loop
    begin
      execute format('alter publication supabase_realtime add table public.%I', t);
    exception when duplicate_object then null;
    end;
  end loop;
end $$;
