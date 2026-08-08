# Your prompt says it can't set a due date. Your grant says it can.

There is a rule most teams putting an agent near real data agree on within about
five minutes: **the agent may read, and it may report, but it must never
autonomously write a commitment** — not an owner, not a due date, not a status —
into a system other people work from. Reading is recoverable. A wrong status on
somebody else's task is a lie in a shared record, and it is a lie with your
company's name on it.

The interesting question is not whether you agree. It is **where you put the
rule.** There are three places, and they are not close to equivalent.

| Where the rule lives | What defeats it |
|---|---|
| The prompt | a long context, an ambiguous instruction, prompt injection, or the model just being wrong |
| The application code | a new code path, a refactor, a second caller, a bug |
| The credential | nothing. The write is not expressible |

Almost everybody starts at the top. This is the story of what I found when I
checked whether my own rule had actually made it to the bottom.

## Two migrations, three days apart

I run a small multi-tenant platform with an autonomous dev agent on it. It wakes on
a schedule, picks up a scoped task, writes code, opens a pull request, and moves
the task to `for_review`. Nobody is watching while it runs, so I gave it its own
Postgres role instead of the service key, with a deliberately tiny surface.

The important line:

```sql
-- migration 1
grant update (status, updated_at) on tm_tasks to agent;
```

It can move a task's status. It cannot rename the task, reassign it, move a due
date, or mark it done. Marking work done stays a human decision. That was the whole
design, and I wrote it down in three places: the migration's own comment, the
project's standing instructions, and a tool registry.

Three days later the agent hit a flat `403` when claiming a task. Correct policy,
missing grant. The fix looked obvious:

```sql
-- migration 2
grant update on tm_tasks to agent;   -- "this only permits the verb"
```

That comment — *this only permits the verb* — is the bug, and I wrote it.

**In Postgres a table-level `GRANT UPDATE` applies to every column.** It does not
merely permit the verb. It widens the column surface to all of them, and it makes
any column-level grant on the same table redundant.

The part that makes this genuinely hard to see: **the narrow grant does not
disappear.** It stays in `pg_attribute.attacl`, exactly where you left it. So
reading the migrations in order — or reading the catalog carelessly — shows a
column list that looks like a live restriction and is not one.

Measured against the live database:

| | before | after the fix |
|---|---|---|
| columns the agent could `UPDATE` | **31** | **2** |
| `due_date`, `title`, `completed_at`, `assigned_to` | writable | denied |

Three documents said `status`. The database said everything. It had been that way
for three days, and nothing had gone wrong yet — which is the only reason I got to
write this instead of an apology to a customer.

## The one query that would have caught it

Postgres will tell you, if you ask the right question. The trap is that the obvious
question is the wrong one.

```sql
-- WRONG: true for a column grant AND a table-wide grant. Cannot tell them apart.
select has_any_column_privilege('agent', 'tm_tasks', 'UPDATE');

-- RIGHT: true ONLY for a table-wide grant.
select has_table_privilege('agent', 'tm_tasks', 'UPDATE');
```

Read them together:

- `has_table_privilege` true → **table-wide.** Every column. Any column list is
  decoration.
- table false, `has_any_column_privilege` true → a real column subset.
- both false → the role cannot perform the verb at all.

And the query worth pasting into your own database right now — what can this role
actually write, column by column:

```sql
select c.relname as table_name, a.attname as column_name
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  join pg_attribute a on a.attrelid = c.oid
                     and a.attnum > 0 and not a.attisdropped
 where n.nspname = 'public'
   and has_column_privilege('agent', c.oid, a.attname, 'UPDATE')
 order by 1, 2;
```

If that returns more rows than you can justify out loud, you have the same problem
I had. It took me under a minute to run and it invalidated three documents.

## Four other ways a "cannot" leaks

The table-wide grant is the one that bit me. It is not the only one, and every one
of these has the same signature: **the configuration looks correct and is not in
force.**

**1. `BYPASSRLS`.** A role with `BYPASSRLS` — or `SUPERUSER` — skips every
row-level policy on every table. Postgres's `service_role` has it. Every sentence
of the form "the policy restricts it to its own rows" is simply void for such a
role, and the policy still sits there reading like protection.

```sql
select rolname, rolsuper, rolbypassrls from pg_roles where rolbypassrls or rolsuper;
```

I hit this one too, in a different place: I had added a per-command `INSERT` policy
to stop the agent creating tasks. It stopped meaning anything the moment that code
path got handed the service key. The policy was the thing standing in the way, and
it had not been for a day.

**2. RLS not enabled.** Policies on a table with `relrowsecurity = false` are
inert. They parse, they sit in `pg_policy`, they show up in your schema dump, and
they do nothing.

**3. The owner is exempt.** A table's owner is not subject to its own policies
unless you `alter table ... force row level security`. If the role you handed out
happens to own the table, its policies do not apply to it.

**4. `INHERIT` plus membership.** A role with `INHERIT` silently holds everything
held by every role it is a member of. Audit the role's own grants and you have
audited a fraction of its reach.

```sql
select r.rolname, r.rolinherit, g.rolname as inherits_from
  from pg_roles r
  join pg_auth_members m on m.member = r.oid
  join pg_roles g on g.oid = m.roleid
 order by 1;
```

**5. And the honourable mention: enforcement that rests on a trigger.** After
narrowing the grant, I still had a case where the agent held `INSERT`, a policy
permitted it, and the only thing actually refusing the write was a trigger I had
added. It works. It is also one `drop trigger` away from silently returning, and
nothing about the grant would look any different. A trigger is a fine belt. It is a
bad pair of trousers.

## Write down the forbidden thing, not the allowed thing

Here is the move that changed how I do this.

Every access-control file I had ever written described **what should be allowed**.
That is the natural way to write it, and it has one bad property: allowances drift
*open*. Every widening is somebody fixing a real bug at 6pm, with a plausible
comment, exactly like mine. Nothing in a list of permissions notices when it grows.

So state the negative too, and make it checkable:

```yaml
never_writable:
  - public.tm_tasks.assigned_to     # who owns the work
  - public.tm_tasks.due_date        # when it is promised
  - public.tm_tasks.completed_at    # whether it is done
```

Three properties matter here.

**It is a claim about impossibility, not intent.** No prompt, no code path and no
model error can produce a write the credential cannot express.

**It fails loudly when someone widens a grant.** Not when the agent finally does
the wrong thing in front of a customer — at the moment the grant changes, in CI, on
the pull request that widened it.

**It covers `INSERT`, not just `UPDATE`.** Writing a due date while *creating* a
row is still writing a due date. I nearly missed this: after fixing the `UPDATE`
grant I was clean on update and still had `due_date`, `title` and `assigned_to`
insertable.

This is just inversion applied to permissions. Do not start from "what should it be
able to do." Start from **"what must never happen"**, then go and make that thing
unrepresentable. If you can only get as far as *discouraged*, you have written a
guideline, not a control.

## What this does not fix

Being straight about the boundary, because a governance tool that oversells itself
is worse than none.

**Column privileges are decidable. Predicates are not.** I can prove a role cannot
write `due_date`. I cannot prove that `using (assigned_to = current_setting(...))`
is the right rule, or that the function it calls is `SECURITY DEFINER` when it
should be. Proving a column is unreachable is a finite question about a catalog.
Proving a predicate is sound is not.

**None of this is a runtime control.** The grant is the control. An audit tells you
the control is what you thought it was. Those are different jobs and it is worth not
confusing them.

**And a credential that can run SQL can run SQL.** Least privilege bounds the
damage of a confused agent, a bad prompt and an injected instruction. It is not a
sandbox.

## The short version

If something unattended holds one of your credentials, go and ask the database what
it can write. Not your migrations — the catalogs. Migrations record what you meant;
`pg_catalog` records what is true, and the whole failure mode is that those two
drift apart quietly, with a reasonable comment attached.

Then take the two or three writes that would genuinely embarrass you, write them
down as things that must be impossible, and put the check where a pull request has
to pass it.

My rule was right. My documentation was confident. My grant disagreed with both for
three days.

---

*I packaged the checks from this post as
[grantguard](https://github.com/anunanuuu-wq/grantguard) — a CLI, a CI gate and an
MCP server that reads `pg_catalog`, compares it to a policy file you commit, and
exits non-zero when they disagree. The SQL above works fine without it.*
