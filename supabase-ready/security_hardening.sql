-- start.here: idempotent security hardening migration for EXISTING Supabase databases.
-- Run this in Supabase Dashboard > SQL Editor > New query > paste > Run.
-- Safe to run multiple times without dropping existing data.

-- 1. Add email column to profiles if missing (from older schema versions)
alter table public.profiles add column if not exists email text;

-- 2. Add dedicated is_completed column on sessions & migrate legacy text markers
alter table public.sessions add column if not exists is_completed boolean not null default false;

update public.sessions
set
  is_completed = true,
  description = btrim(
    regexp_replace(
      regexp_replace(coalesce(description, ''), '\[COMPLETED\]', '', 'g'),
      '<!--status:completed-->', '', 'g'
    )
  )
where description like '%[COMPLETED]%' or description like '%<!--status:completed-->%';

-- 3. Harden handle_new_user() length & phone checks
create or replace function public.handle_new_user()
returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name, phone, year, why)
  values (
    new.id,
    new.email,
    left(coalesce(new.raw_user_meta_data ->> 'full_name', ''), 120),
    case
      when coalesce(new.raw_user_meta_data ->> 'phone', '') ~ '^[0-9+() -]{6,20}$'
        then new.raw_user_meta_data ->> 'phone'
      else null
    end,
    left(new.raw_user_meta_data ->> 'year', 40),
    left(new.raw_user_meta_data ->> 'why', 1000)
  )
  on conflict (id) do update set
    email = excluded.email,
    full_name = case when public.profiles.full_name = '' then excluded.full_name else public.profiles.full_name end;
  return new;
end;
$$;

-- 4. Harden set_user_role() with admin row lock and FOUND check
create or replace function public.set_user_role(target_user uuid, new_role text)
returns json
language plpgsql security definer set search_path = public as $$
declare
  admin_count int;
begin
  if not public.is_admin() then
    raise exception 'Unauthorized: Only admins can manage roles';
  end if;

  if new_role not in ('student', 'admin') then
    raise exception 'Invalid role: must be student or admin';
  end if;

  if new_role = 'student' then
    perform 1 from public.profiles where role = 'admin' for update;
    select count(*) into admin_count from public.profiles where role = 'admin';
    if target_user = (select auth.uid()) and admin_count <= 1 then
      raise exception 'Action prevented: Cannot remove the last administrator';
    end if;
    if admin_count <= 1 and exists (
      select 1 from public.profiles where id = target_user and role = 'admin'
    ) then
      raise exception 'Action prevented: Cannot remove the last administrator';
    end if;
  end if;

  update public.profiles set role = new_role where id = target_user;
  if not found then
    raise exception 'User not found';
  end if;

  return json_build_object('success', true, 'user_id', target_user, 'role', new_role);
end;
$$;

-- 5. Column grants on profiles (ensure role cannot be updated directly)
revoke insert, update, delete on public.profiles from public, anon, authenticated;
grant update (full_name, phone, year, why) on public.profiles to authenticated;

-- 6. Server-side sequential level unlock helper
create or replace function public.can_enroll(w uuid)
returns boolean
language sql stable security definer set search_path = public as $$
  with target as (
    select id, level_no from public.workshops where id = w and published = true
  ),
  prev as (
    select p.id
    from public.workshops p, target t
    where p.published = true and p.level_no < t.level_no
    order by p.level_no desc
    limit 1
  )
  select exists (select 1 from target) and (
    public.is_admin()
    or not exists (select 1 from prev)
    or (
      exists (select 1 from public.sessions s join prev on s.workshop_id = prev.id)
      and not exists (
        select 1 from public.sessions s join prev on s.workshop_id = prev.id
        where not s.is_completed
          and not exists (
            select 1 from public.session_progress sp
            where sp.session_id = s.id and sp.user_id = (select auth.uid())
          )
      )
    )
  );
$$;

-- 7. Revoke default PUBLIC/anon execute on all SECURITY DEFINER functions
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
revoke execute on function public.handle_new_user() from public, anon, authenticated;
revoke execute on function public.set_user_role(uuid, text) from public, anon;
grant execute on function public.set_user_role(uuid, text) to authenticated;
revoke execute on function public.is_enrolled(uuid) from public, anon;
grant execute on function public.is_enrolled(uuid) to authenticated;
revoke execute on function public.can_enroll(uuid) from public, anon;
grant execute on function public.can_enroll(uuid) to authenticated;
revoke execute on function public.competition_open(uuid) from public, anon;
grant execute on function public.competition_open(uuid) to authenticated;
revoke execute on function public.admin_stats() from public, anon;
grant execute on function public.admin_stats() to authenticated;

-- 8. Tighten enrollments & session_progress RLS policies
drop policy if exists "enroll yourself" on public.enrollments;
create policy "enroll yourself" on public.enrollments
  for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and public.can_enroll(workshop_id)
  );

drop policy if exists "mark own progress" on public.session_progress;
drop policy if exists "unmark own progress" on public.session_progress;
drop policy if exists "admins manage progress" on public.session_progress;
create policy "admins manage progress" on public.session_progress
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- 9. Tighten doubts insert policy (if doubts table exists)
do $$
begin
  if to_regclass('public.doubts') is not null then
    drop policy if exists "submit own doubt" on public.doubts;
    create policy "submit own doubt" on public.doubts
      for insert to authenticated with check (
        (select auth.uid()) = user_id
        and public.is_enrolled(workshop_id)
        and exists (
          select 1 from public.sessions s
          where s.id = session_id and s.workshop_id = workshop_id
        )
      );
  end if;
end $$;

-- 10. Server-side integrity triggers (created_at, updated_at, student_name, field allowlist)
create or replace function public.enforce_created_at_now()
returns trigger
language plpgsql set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    new.created_at := now();
  else
    new.created_at := old.created_at;
  end if;
  return new;
end;
$$;
revoke execute on function public.enforce_created_at_now() from public, anon, authenticated;

drop trigger if exists trg_enrollments_created_at on public.enrollments;
create trigger trg_enrollments_created_at
  before insert or update on public.enrollments
  for each row execute function public.enforce_created_at_now();

drop trigger if exists trg_events_created_at on public.events;
create trigger trg_events_created_at
  before insert or update on public.events
  for each row execute function public.enforce_created_at_now();

create or replace function public.enforce_submission_integrity()
returns trigger
language plpgsql security definer set search_path = public as $$
declare
  allowed_keys text[];
  k text;
  comp_fields jsonb;
begin
  if tg_op = 'INSERT' then
    new.created_at := now();
  else
    new.created_at := old.created_at;
  end if;
  new.updated_at := now();

  if not public.is_admin() then
    select fields into comp_fields from public.competitions where id = new.competition_id;
    if comp_fields is not null and jsonb_typeof(comp_fields) = 'array' and jsonb_array_length(comp_fields) > 0 then
      select array_agg(elem ->> 'key') into allowed_keys
      from jsonb_array_elements(comp_fields) as elem
      where elem ? 'key';

      if allowed_keys is not null then
        for k in select jsonb_object_keys(new.answers) loop
          if not (k = any(allowed_keys)) then
            raise exception 'Unexpected submission field: %', k;
          end if;
        end loop;
      end if;
    end if;
  end if;

  return new;
end;
$$;
revoke execute on function public.enforce_submission_integrity() from public, anon, authenticated;

drop trigger if exists trg_submissions_integrity on public.submissions;
create trigger trg_submissions_integrity
  before insert or update on public.submissions
  for each row execute function public.enforce_submission_integrity();

create or replace function public.enforce_doubt_integrity()
returns trigger
language plpgsql security definer set search_path = public as $$
declare
  profile_name text;
begin
  if tg_op = 'INSERT' then
    new.created_at := now();
    if not public.is_admin() then
      select full_name into profile_name from public.profiles where id = new.user_id;
      new.student_name := coalesce(nullif(profile_name, ''), 'Student');
      new.status := 'open';
      new.answer := null;
    end if;
  else
    new.created_at := old.created_at;
  end if;
  return new;
end;
$$;
revoke execute on function public.enforce_doubt_integrity() from public, anon, authenticated;

do $$
begin
  if to_regclass('public.doubts') is not null then
    drop trigger if exists trg_doubts_integrity on public.doubts;
    create trigger trg_doubts_integrity
      before insert or update on public.doubts
      for each row execute function public.enforce_doubt_integrity();
  end if;
end $$;

-- 11. Idempotent CHECK constraints (URL schemes, lengths, sizes, allowlists)
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'profiles_full_name_len' and conrelid = 'public.profiles'::regclass) then
    alter table public.profiles add constraint profiles_full_name_len check (char_length(full_name) <= 120) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'profiles_phone_fmt' and conrelid = 'public.profiles'::regclass) then
    alter table public.profiles add constraint profiles_phone_fmt check (phone is null or phone = '' or phone ~ '^[0-9+() -]{6,20}$') not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'profiles_year_len' and conrelid = 'public.profiles'::regclass) then
    alter table public.profiles add constraint profiles_year_len check (year is null or char_length(year) <= 40) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'profiles_why_len' and conrelid = 'public.profiles'::regclass) then
    alter table public.profiles add constraint profiles_why_len check (why is null or char_length(why) <= 1000) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'workshop_links_live_url_safe' and conrelid = 'public.workshop_links'::regclass) then
    alter table public.workshop_links add constraint workshop_links_live_url_safe check (live_url is null or live_url = '' or (char_length(live_url) <= 2048 and live_url ~* '^https?://')) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'sessions_recording_url_safe' and conrelid = 'public.sessions'::regclass) then
    alter table public.sessions add constraint sessions_recording_url_safe check (recording_url is null or recording_url = '' or (char_length(recording_url) <= 2048 and recording_url ~* '^https?://')) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'submissions_answers_safe' and conrelid = 'public.submissions'::regclass) then
    alter table public.submissions add constraint submissions_answers_safe check (jsonb_typeof(answers) = 'object' and pg_column_size(answers) <= 16384) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'events_type_allowlist' and conrelid = 'public.events'::regclass) then
    alter table public.events add constraint events_type_allowlist check (type in ('login', 'visit', 'open_workshop', 'watch_recording', 'join_live', 'submit')) not valid;
  end if;
  if to_regclass('public.doubts') is not null then
    if not exists (select 1 from pg_constraint where conname = 'doubts_question_len' and conrelid = 'public.doubts'::regclass) then
      alter table public.doubts add constraint doubts_question_len check (char_length(question) between 1 and 500) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'doubts_details_len' and conrelid = 'public.doubts'::regclass) then
      alter table public.doubts add constraint doubts_details_len check (details is null or char_length(details) <= 4000) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'doubts_screenshot_url_safe' and conrelid = 'public.doubts'::regclass) then
      alter table public.doubts add constraint doubts_screenshot_url_safe check (screenshot_url is null or screenshot_url = '' or (char_length(screenshot_url) <= 2048 and screenshot_url ~* '^https?://')) not valid;
    end if;
  end if;
end $$;

-- 12. Reload PostgREST schema cache so new columns & RPCs take effect immediately
notify pgrst, 'reload schema';
