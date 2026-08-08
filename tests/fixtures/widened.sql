-- The bug, reproduced from scratch: a column-level grant, then a table-level one
-- added later "just to permit the verb". Postgres keeps both; the table-level one
-- wins, and the column list stays visible in pg_attribute.attacl looking like a
-- restriction that is no longer in force.
--
-- This is the shape of a real drift found in production: a migration granted
-- UPDATE on the whole table to unblock an agent claiming its own work, and the
-- narrow grant beneath it silently became decoration for three days.

drop table if exists public.tasks;
drop role if exists agent;

-- NOINHERIT so the role cannot pick up rights from a role it is a member of.
create role agent nologin noinherit;

create table public.tasks (
  id           bigserial primary key,
  title        text not null,
  status       text not null default 'open',
  assigned_to  text,
  due_date     date,
  updated_at   timestamptz not null default now()
);

grant usage on schema public to agent;
grant select on public.tasks to agent;

-- Step 1 — the intent: it may move a status and nothing else.
grant update (status) on public.tasks to agent;

-- Step 2 — the drift. Reads as "permit the verb"; actually widens the column
-- surface to every column in the table.
grant update on public.tasks to agent;

alter table public.tasks enable row level security;
create policy agent_own_rows on public.tasks
  for all to agent using (true) with check (true);
