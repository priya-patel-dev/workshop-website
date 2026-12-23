-- start.here: database schema for Supabase (Postgres)
-- Run once in the Supabase dashboard: SQL Editor > New query > paste > Run.
-- For EXISTING databases, run supabase-ready/security_hardening.sql instead.
-- Goal: strict least-privilege RLS, server-side validation, and admin-only controls.

-- =====================================================================
-- 1. Profiles: one row per user. Role is 'student' unless promoted by admin.
-- =====================================================================
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text,
  full_name text not null default '' check (char_length(full_name) <= 120),
  phone text check (phone is null or phone = '' or phone ~ '^[0-9+() -]{6,20}$'),
  year text check (year is null or char_length(year) <= 40),
  why text check (why is null or char_length(why) <= 1000),
  role text not null default 'student' check (role in ('student', 'admin')),
  created_at timestamptz not null default now()
);

-- Is the person making this request an admin?
create or replace function public.is_admin()
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'admin'
  );
$$;

-- Create the profile automatically at sign-up.
-- The role is NEVER taken from sign-up data, because users can edit metadata.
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

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

alter table public.profiles enable row level security;

create policy "read own profile, admins read all"
  on public.profiles for select to authenticated
  using ((select auth.uid()) = id or public.is_admin());

create policy "update own profile"
  on public.profiles for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

-- Secure RPC function for admins to promote/demote roles without direct column grant on role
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

  -- Lock admin rows to prevent concurrent self-demotion from removing the last admin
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

-- Students may edit only these columns. They can never change their own role directly.
revoke insert, update, delete on public.profiles from public, anon, authenticated;
grant update (full_name, phone, year, why) on public.profiles to authenticated;

-- Restrict execute privileges on SECURITY DEFINER functions
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
revoke execute on function public.handle_new_user() from public, anon, authenticated;
revoke execute on function public.set_user_role(uuid, text) from public, anon;
grant execute on function public.set_user_role(uuid, text) to authenticated;

-- =====================================================================
-- 2. Workshops, private links, sessions, enrollments
-- =====================================================================
create table public.workshops (
  id uuid primary key default gen_random_uuid(),
  level_no int not null unique,
  title text not null check (char_length(title) between 1 and 200),
  description text check (description is null or char_length(description) <= 4000),
  dates_text text check (dates_text is null or char_length(dates_text) <= 200),
  published boolean not null default false,
  created_at timestamptz not null default now()
);

-- Live link lives in its own table so it can be shown only to enrolled students.
create table public.workshop_links (
  workshop_id uuid primary key references public.workshops (id) on delete cascade,
  live_url text check (
    live_url is null or live_url = ''
    or (char_length(live_url) <= 2048 and live_url ~* '^https?://')
  )
);

create table public.sessions (
  id uuid primary key default gen_random_uuid(),
  workshop_id uuid not null references public.workshops (id) on delete cascade,
  position int not null,
  title text not null check (char_length(title) between 1 and 200),
  description text check (description is null or char_length(description) <= 4000),
  starts_at timestamptz,
  recording_url text check (
    recording_url is null or recording_url = ''
    or (char_length(recording_url) <= 2048 and recording_url ~* '^https?://')
  ),  -- YouTube (unlisted) link for now
  study_notes text check (study_notes is null or char_length(study_notes) <= 20000),
  notes_url text check (
    notes_url is null or notes_url = ''
    or (char_length(notes_url) <= 2048 and notes_url ~* '^https?://')
  ),
  is_completed boolean not null default false,
  unique (workshop_id, position)
);

create table public.enrollments (
  user_id uuid not null references auth.users (id) on delete cascade,
  workshop_id uuid not null references public.workshops (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, workshop_id)
);

create table public.session_progress (
  user_id uuid not null references auth.users (id) on delete cascade,
  session_id uuid not null references public.sessions (id) on delete cascade,
  done_at timestamptz not null default now(),
  primary key (user_id, session_id)
);

-- Enforce server-side created_at on enrollments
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

create trigger trg_enrollments_created_at
  before insert or update on public.enrollments
  for each row execute function public.enforce_created_at_now();

create or replace function public.is_enrolled(w uuid)
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.enrollments
    where workshop_id = w and user_id = (select auth.uid())
  );
$$;

-- Server-side sequential level unlock check (admins bypass)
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

revoke execute on function public.is_enrolled(uuid) from public, anon;
grant execute on function public.is_enrolled(uuid) to authenticated;
revoke execute on function public.can_enroll(uuid) from public, anon;
grant execute on function public.can_enroll(uuid) to authenticated;

alter table public.workshops enable row level security;
alter table public.workshop_links enable row level security;
alter table public.sessions enable row level security;
alter table public.enrollments enable row level security;
alter table public.session_progress enable row level security;

-- Workshops: anyone signed in sees published ones. Only admins change them.
create policy "see published workshops" on public.workshops
  for select to authenticated using (published or public.is_admin());
create policy "admins manage workshops" on public.workshops
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- Live link and sessions (with recordings): enrolled students and admins only.
create policy "enrolled see live link" on public.workshop_links
  for select to authenticated using (public.is_admin() or public.is_enrolled(workshop_id));
create policy "admins manage live link" on public.workshop_links
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

create policy "enrolled see sessions" on public.sessions
  for select to authenticated using (public.is_admin() or public.is_enrolled(workshop_id));
create policy "admins manage sessions" on public.sessions
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- Enrollments: you see only your own, and enroll only when sequential prerequisites are met.
create policy "see own enrollments" on public.enrollments
  for select to authenticated using ((select auth.uid()) = user_id or public.is_admin());
create policy "enroll yourself" on public.enrollments
  for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and public.can_enroll(workshop_id)
  );

-- Progress: students read only their own; completion writes are strictly admin-controlled.
create policy "see own progress" on public.session_progress
  for select to authenticated using ((select auth.uid()) = user_id or public.is_admin());
create policy "admins manage progress" on public.session_progress
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- =====================================================================
-- 3. Competitions and submissions
-- =====================================================================
create table public.competitions (
  id uuid primary key default gen_random_uuid(),
  workshop_id uuid not null references public.workshops (id) on delete cascade,
  title text not null check (char_length(title) between 1 and 200),
  description text check (description is null or char_length(description) <= 4000),
  status text not null default 'locked' check (status in ('locked', 'open', 'closed')),
  closes_at timestamptz,
  -- The submission form is described as data, so admins can change the questions.
  fields jsonb not null default '[
    {"key":"project_link","label":"Project link","type":"url","required":true},
    {"key":"about","label":"Tell us about your project","type":"text","required":false}
  ]' check (jsonb_typeof(fields) = 'array' and pg_column_size(fields) <= 16384),
  created_at timestamptz not null default now()
);

create table public.submissions (
  id uuid primary key default gen_random_uuid(),
  competition_id uuid not null references public.competitions (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  answers jsonb not null default '{}' check (
    jsonb_typeof(answers) = 'object' and pg_column_size(answers) <= 16384
  ),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (competition_id, user_id)
);

-- Enforce server-side timestamps and field allowlist on submissions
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

create trigger trg_submissions_integrity
  before insert or update on public.submissions
  for each row execute function public.enforce_submission_integrity();

-- Can this person submit right now? (enrolled, competition open, not past the deadline)
create or replace function public.competition_open(c uuid)
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.competitions x
    where x.id = c
      and x.status = 'open'
      and (x.closes_at is null or x.closes_at > now())
      and public.is_enrolled(x.workshop_id)
  );
$$;

revoke execute on function public.competition_open(uuid) from public, anon;
grant execute on function public.competition_open(uuid) to authenticated;

alter table public.competitions enable row level security;
alter table public.submissions enable row level security;

create policy "enrolled see competitions" on public.competitions
  for select to authenticated using (public.is_admin() or public.is_enrolled(workshop_id));
create policy "admins manage competitions" on public.competitions
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

create policy "see own submissions" on public.submissions
  for select to authenticated using ((select auth.uid()) = user_id or public.is_admin());
create policy "submit while open" on public.submissions
  for insert to authenticated
  with check ((select auth.uid()) = user_id and public.competition_open(competition_id));
create policy "edit own submission while open" on public.submissions
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id and public.competition_open(competition_id));
create policy "admins manage submissions" on public.submissions
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- =====================================================================
-- 3b. Session Doubts & Q&A
-- =====================================================================
create table public.doubts (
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

-- Prevent student_name impersonation and enforce server-side timestamps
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

create trigger trg_doubts_integrity
  before insert or update on public.doubts
  for each row execute function public.enforce_doubt_integrity();

alter table public.doubts enable row level security;

create policy "enrolled see doubts" on public.doubts
  for select to authenticated using (public.is_admin() or public.is_enrolled(workshop_id));

create policy "submit own doubt" on public.doubts
  for insert to authenticated with check (
    (select auth.uid()) = user_id
    and public.is_enrolled(workshop_id)
    and exists (
      select 1 from public.sessions s
      where s.id = session_id and s.workshop_id = workshop_id
    )
  );

create policy "admins manage doubts" on public.doubts
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- =====================================================================
-- 4. Usage tracking and admin statistics
-- =====================================================================
create table public.events (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  type text not null check (
    type in ('login', 'visit', 'open_workshop', 'watch_recording', 'join_live', 'submit')
  ),
  workshop_id uuid references public.workshops (id) on delete set null,
  created_at timestamptz not null default now()
);

create trigger trg_events_created_at
  before insert or update on public.events
  for each row execute function public.enforce_created_at_now();

alter table public.events enable row level security;

create policy "log own events" on public.events
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "admins read events" on public.events
  for select to authenticated using (public.is_admin());

-- One call returns the numbers for the admin dashboard. Refuses non-admins.
create or replace function public.admin_stats()
returns json
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then
    raise exception 'admins only';
  end if;
  return json_build_object(
    'students',      (select count(*) from public.profiles where role = 'student'),
    'enrollments',   (select count(*) from public.enrollments),
    'active_24h',    (select count(distinct user_id) from public.events where created_at > now() - interval '24 hours'),
    'active_7d',     (select count(distinct user_id) from public.events where created_at > now() - interval '7 days'),
    'sessions_done', (select count(*) from public.session_progress),
    'submissions',   (select count(*) from public.submissions)
  );
end;
$$;

revoke execute on function public.admin_stats() from public, anon;
grant execute on function public.admin_stats() to authenticated;

-- =====================================================================
-- 5. Starting data: Level 1 and its 5-day plan (hidden until you publish)
-- =====================================================================
with w as (
  insert into public.workshops (level_no, title, description, dates_text, published)
  values (1, 'Start Here', 'The free 5-day beginner workshop: from basics and AI tools to building and launching your project.', '5-day workshop (Days 1–5)', false)
  returning id
), l as (
  insert into public.workshop_links (workshop_id) select id from w
)
insert into public.sessions (workshop_id, position, title, description)
select w.id, s.position, s.title, s.description
from w, (values
  (1, 'Day 1: Basics', E'LinkedIn\nResearch paper\nAbout Website\nPre-installation\nProject intro and groups division'),
  (2, 'Day 2: Basic projects', E'Shortcuts and hacks\nFramer, Gamma and UI templates\nClaude council and extension\nMCP server\nChrome extension\nMessaging automation'),
  (3, 'Day 3: Project creation (start)', 'Kick off your group project: finalize the idea, plan features, and start the build.'),
  (4, 'Day 4: Project creation (build)', 'Hands-on building day: implement core features, integrate tools, and iterate with mentor support.'),
  (5, 'Day 5: Project creation (launch)', 'Polish, test, deploy, and present your finished project.')
) as s (position, title, description);

-- =====================================================================
-- 6. Make yourself the admin (do this AFTER creating your admin user)
-- 1) Dashboard > Authentication > Users > Add user (email + a STRONG password).
-- 2) Copy that user's UUID, then run:
--      update public.profiles set role = 'admin' where id = 'PASTE-UUID-HERE';
-- =====================================================================
