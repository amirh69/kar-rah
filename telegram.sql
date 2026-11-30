-- کارراه: اعلان تلگرام (اختیاری). بعد از schema.sql اجرا کنید. اجرای دوباره بی‌خطر است.
create extension if not exists pg_net with schema extensions;

-- تنظیمات ربات. این جدول برای برنامه و کاربران کاملاً بسته است.
create table if not exists public.tg_config (
  id int primary key default 1 check (id = 1),
  token text not null default '',
  bot_username text not null default '',
  secret text not null default encode(extensions.gen_random_bytes(16), 'hex')
);
insert into public.tg_config (id) values (1) on conflict do nothing;

create table if not exists public.tg_links (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  chat_id bigint,
  code text unique
);
alter table public.tg_config enable row level security;
alter table public.tg_links enable row level security;
revoke all on public.tg_config, public.tg_links from anon, authenticated;
do $$ begin grant all on public.tg_config, public.tg_links to service_role; exception when undefined_object then null; end $$;

-- ارسال یک پیام به یک نفر (فقط داخل دیتابیس). هر خطایی نادیده گرفته می‌شود تا کار اصلی خراب نشود.
create or replace function public.tg_send(uid uuid, msg text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare tok text; cid bigint;
begin
  select token into tok from public.tg_config where id = 1;
  select chat_id into cid from public.tg_links where user_id = uid;
  if coalesce(tok, '') = '' or cid is null then return; end if;
  perform net.http_post(
    url := 'https://api.telegram.org/bot' || tok || '/sendMessage',
    body := jsonb_build_object('chat_id', cid, 'text', left(msg, 900)),
    headers := '{"Content-Type":"application/json"}'::jsonb);
exception when others then null;
end $$;
revoke all on function public.tg_send(uuid, text) from public, anon, authenticated;

-- برنامه: وضعیت و لینک اتصال
create or replace function public.tg_status()
returns jsonb language sql security definer stable set search_path = public as $$
  select jsonb_build_object(
    'enabled', (select token <> '' and bot_username <> '' from public.tg_config where id = 1),
    'bot', (select bot_username from public.tg_config where id = 1),
    'linked', exists (select 1 from public.tg_links where user_id = auth.uid() and chat_id is not null));
$$;
create or replace function public.tg_link_code()
returns text language plpgsql security definer set search_path = public, extensions as $$
declare c text := encode(extensions.gen_random_bytes(9), 'hex');
begin
  if auth.uid() is null then raise exception 'not allowed'; end if;
  insert into public.tg_links (user_id, code) values (auth.uid(), c)
    on conflict (user_id) do update set code = excluded.code;
  return c;
end $$;
create or replace function public.tg_unlink()
returns void language sql security definer set search_path = public as $$
  delete from public.tg_links where user_id = auth.uid();
$$;
revoke all on function public.tg_status(), public.tg_link_code(), public.tg_unlink() from public, anon;
grant execute on function public.tg_status(), public.tg_link_code(), public.tg_unlink() to authenticated;

-- ───────── رویدادها ─────────
create or replace function public.tg_name(uid uuid) returns text language sql stable security definer set search_path = public as $$
  select coalesce((select name from public.profiles where id = uid), 'کسی');
$$;
revoke all on function public.tg_name(uuid) from public, anon, authenticated;

create or replace function public.tg_task_events() returns trigger language plpgsql security definer set search_path = public as $$
declare actor uuid := auth.uid(); mgr record; tgt_mgr boolean;
begin
  select (role = 'manager') into tgt_mgr from public.profiles where id = new.member_id;
  if tg_op = 'INSERT' then
    if new.member_id is distinct from actor then
      perform public.tg_send(new.member_id, 'وظیفهٔ تازه از ' || public.tg_name(coalesce(new.created_by, actor)) || E':\n' || new.title);
    end if;
    return new;
  end if;
  if new.status is distinct from old.status then
    if new.status = 'review' then
      if coalesce(tgt_mgr, false) and new.created_by is not null and new.created_by <> new.member_id then
        perform public.tg_send(new.created_by, public.tg_name(new.member_id) || E' کار را انجام‌شده زد:\n' || new.title);
      else
        for mgr in select id from public.profiles where role = 'manager' and id <> new.member_id loop
          perform public.tg_send(mgr.id, public.tg_name(new.member_id) || E' کار را انجام‌شده زد و منتظر تأیید است:\n' || new.title);
        end loop;
      end if;
    elsif new.status in ('approved', 'rejected') and actor is distinct from new.member_id then
      perform public.tg_send(new.member_id, (case when new.status = 'approved' then 'تأیید شد: ' else 'رد شد: ' end) || new.title
        || (case when new.status = 'rejected' and new.reject_note <> '' then E'\nدلیل: ' || new.reject_note else '' end));
    end if;
  end if;
  return new;
end $$;
revoke all on function public.tg_task_events() from public, anon, authenticated;
drop trigger if exists tg_task_events on public.tasks;
create trigger tg_task_events after insert or update on public.tasks for each row execute function public.tg_task_events();

create or replace function public.tg_msg_events() returns trigger language plpgsql security definer set search_path = public as $$
declare r record; t text;
begin
  t := coalesce(nullif(new.body, ''), 'فایل: ' || coalesce(new.file_name, ''));
  for r in select user_id from public.conv_members where conv_id = new.conv_id and user_id <> new.author_id loop
    perform public.tg_send(r.user_id, 'پیام تازه از ' || public.tg_name(new.author_id) || E':\n' || t);
  end loop;
  return new;
end $$;
revoke all on function public.tg_msg_events() from public, anon, authenticated;
drop trigger if exists tg_msg_events on public.messages;
create trigger tg_msg_events after insert on public.messages for each row execute function public.tg_msg_events();

create or replace function public.tg_comment_events() returns trigger language plpgsql security definer set search_path = public as $$
declare tk record; mgr record;
begin
  select id, title, member_id, created_by into tk from public.tasks where id = new.task_id;
  if tk.id is null then return new; end if;
  if new.author_id is distinct from tk.member_id then
    perform public.tg_send(tk.member_id, public.tg_name(new.author_id) || ' زیر «' || tk.title || E'» نوشت:\n' || new.body);
  else
    for mgr in select id from public.profiles where role = 'manager' and id <> new.author_id loop
      perform public.tg_send(mgr.id, public.tg_name(new.author_id) || ' زیر «' || tk.title || E'» نوشت:\n' || new.body);
    end loop;
  end if;
  return new;
end $$;
revoke all on function public.tg_comment_events() from public, anon, authenticated;
drop trigger if exists tg_comment_events on public.task_comments;
create trigger tg_comment_events after insert on public.task_comments for each row execute function public.tg_comment_events();
