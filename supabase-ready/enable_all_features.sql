-- start.here: enable ALL platform features safely on an EXISTING Supabase database.
-- Creates public.doubts (if missing) + adds study_notes & notes_url to public.sessions.
-- Safe to run multiple times without dropping existing data.
-- Run in: Supabase Dashboard > SQL Editor > New query > paste > Run.

-- 1. Official Study Notes & Slides URL on sessions
alter table public.sessions add column if not exists study_notes text;
alter table public.sessions add column if not exists notes_url text;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'sessions_study_notes_len' and conrelid = 'public.sessions'::regclass
  ) then
    alter table public.sessions
      add constraint sessions_study_notes_len
      check (study_notes is null or char_length(study_notes) <= 20000) not valid;
  end if;

  if not exists (
    select 1 from pg_constraint
    where conname = 'sessions_notes_url_safe' and conrelid = 'public.sessions'::regclass
  ) then
    alter table public.sessions
      add constraint sessions_notes_url_safe
      check (notes_url is null or notes_url = '' or (char_length(notes_url) <= 2048 and notes_url ~* '^https?://')) not valid;
  end if;
end $$;

-- 2. Doubts & Mentor Q&A table (with full RLS & constraints)
create table if not exists public.doubts (
  id uuid primary key default gen_random_uuid(),
  workshop_id uuid not null references public.workshops (id) on delete cascade,
  session_id uuid not null references public.sessions (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  student_name text not null default '' check (char_length(student_name) <= 120),
  question text not null check (char_length(question) between 1 and 500),
  details text check (details is null or char_length(details) <= 4000),
  screenshot_url text check (
    screenshot_url is null or screenshot_url = ''
    or (char_length(screenshot_url) <= 2048 and screenshot_url ~* '^https?://')
  ),
  status text not null default 'open' check (status in ('open', 'answered', 'closed')),
  answer text check (answer is null or char_length(answer) <= 4000),
  created_at timestamptz not null default now()
);

alter table public.doubts enable row level security;

-- Enforce server-side student_name, status, answer, and created_at on student insert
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

drop trigger if exists trg_doubts_integrity on public.doubts;
create trigger trg_doubts_integrity
  before insert or update on public.doubts
  for each row execute function public.enforce_doubt_integrity();

drop policy if exists "enrolled see doubts" on public.doubts;
create policy "enrolled see doubts" on public.doubts
  for select to authenticated using (public.is_admin() or public.is_enrolled(workshop_id));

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

drop policy if exists "admins manage doubts" on public.doubts;
create policy "admins manage doubts" on public.doubts
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- 3. Reload PostgREST schema cache so new table & columns are immediately available
notify pgrst, 'reload schema';
