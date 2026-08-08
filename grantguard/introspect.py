"""Read the truth out of Postgres system catalogs.

Every fact grantguard reports comes from here, and every query is a plain
read-only SELECT. Nothing in this module parses SQL files or migrations, on
purpose: a migration says what somebody intended, and the catalogs say what is
in force. Those drift apart quietly, which is the entire problem.
"""

from __future__ import annotations

from .backends import Backend
from .model import PG_CMD, Grant, Policy, RoleAttrs, Snapshot, Table

# Schemas nobody means when they say "my tables".
DEFAULT_SCHEMAS = ("public",)


def _lit(value: str) -> str:
    """Single-quoted SQL literal. Doubling the quote is the whole escape."""
    return "'" + str(value).replace("'", "''") + "'"


def _list(values) -> str:
    return ", ".join(_lit(v) for v in values) or "''"


def pg_array(value) -> tuple[str, ...]:
    """Normalise a Postgres array that arrives as either a list or a string.

    The two backends disagree, and the disagreement is silent — which is the worst
    kind. psycopg decodes `text[]` into a Python list. The Supabase Management API
    hands back the literal *string* `{alis_dev_agent}`, so `tuple(value)` yields
    one entry per character and every downstream comparison fails while looking
    like it ran. First version of this tool reported "no policy" on a table with
    three policies for exactly that reason.

    Handles the quoting rules of a Postgres array literal: elements may be
    double-quoted, quotes and backslashes inside are backslash-escaped, and an
    unquoted NULL is the null element.
    """
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value if v is not None)
    text = str(value).strip()
    if not text.startswith("{") or not text.endswith("}"):
        return (text,) if text else ()
    body = text[1:-1]
    if not body:
        return ()

    out: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    for ch in body:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            out.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    out.append("".join(buf))
    return tuple(v for v in (s.strip() for s in out) if v and v != "NULL")


def read_role(be: Backend, role: str) -> RoleAttrs:
    rows = be.run(
        f"""
        select r.rolname            as name,
               r.rolsuper           as superuser,
               r.rolbypassrls       as bypassrls,
               r.rolinherit         as inherit,
               r.rolcanlogin        as can_login,
               coalesce((select array_agg(g.rolname order by g.rolname)
                           from pg_auth_members m
                           join pg_roles g on g.oid = m.roleid
                          where m.member = r.oid), '{{}}') as member_of
          from pg_roles r
         where r.rolname = {_lit(role)}
        """
    )
    if not rows:
        raise LookupError(f"no such role: {role}")
    r = rows[0]
    return RoleAttrs(
        name=r["name"],
        superuser=bool(r["superuser"]),
        bypassrls=bool(r["bypassrls"]),
        inherit=bool(r["inherit"]),
        can_login=bool(r["can_login"]),
        member_of=pg_array(r["member_of"]),
    )


def read_grants(be: Backend, role: str, schemas=DEFAULT_SCHEMAS) -> list[Grant]:
    """Every verb the role may perform on every ordinary table in `schemas`.

    `table_level` is the point. has_table_privilege is true only for a
    table-wide grant; has_any_column_privilege is true when at least one column
    carries it. A table-wide grant makes any column list on the same table
    redundant, so the two questions have to be asked separately — asking only
    the second one is how a widened grant hides.
    """
    # DELETE is deliberately not asked about per-column. Postgres only grants
    # SELECT, INSERT, UPDATE and REFERENCES at column granularity, and calling
    # has_any_column_privilege with 'DELETE' is a hard error
    # (22023 unrecognized privilege type), not a false. The CASE keeps the whole
    # query from failing on the one verb that has no column form.
    rows = be.run(
        f"""
        select n.nspname as schema, c.relname as tbl, v.verb,
               has_table_privilege({_lit(role)}, c.oid, v.verb) as table_level,
               case when v.col_grantable
                    then has_any_column_privilege({_lit(role)}, c.oid, v.verb)
                    else false end                              as any_column
          from pg_class c
          join pg_namespace n on n.oid = c.relnamespace
         cross join (values ('SELECT', true), ('INSERT', true),
                            ('UPDATE', true), ('DELETE', false)
                    ) v(verb, col_grantable)
         where c.relkind = 'r'
           and n.nspname in ({_list(schemas)})
           and (has_table_privilege({_lit(role)}, c.oid, v.verb)
             or (v.col_grantable
                 and has_any_column_privilege({_lit(role)}, c.oid, v.verb)))
         order by 1, 2, 3
        """
    )
    if not rows:
        return []

    # Column detail only where it can matter: a column-subset INSERT/UPDATE.
    needs_cols = {
        (r["schema"], r["tbl"])
        for r in rows
        if r["verb"] in ("INSERT", "UPDATE") and not r["table_level"]
    }
    per_column: dict[tuple[str, str, str], list[str]] = {}
    if needs_cols:
        pairs = " or ".join(
            f"(n.nspname = {_lit(s)} and c.relname = {_lit(t)})" for s, t in needs_cols
        )
        colrows = be.run(
            f"""
            select n.nspname as schema, c.relname as tbl, a.attname as col, v.verb
              from pg_class c
              join pg_namespace n on n.oid = c.relnamespace
              join pg_attribute a on a.attrelid = c.oid
                                 and a.attnum > 0 and not a.attisdropped
             cross join (values ('INSERT'),('UPDATE')) v(verb)
             where ({pairs})
               and has_column_privilege({_lit(role)}, c.oid, a.attname, v.verb)
             order by 1, 2, 4, 3
            """
        )
        for r in colrows:
            per_column.setdefault((r["schema"], r["tbl"], r["verb"]), []).append(r["col"])

    grants: list[Grant] = []
    for r in rows:
        key = (r["schema"], r["tbl"], r["verb"])
        grants.append(
            Grant(
                schema=r["schema"],
                table=r["tbl"],
                verb=r["verb"],
                table_level=bool(r["table_level"]),
                columns=tuple(per_column.get(key, ())),
            )
        )
    return grants


def read_tables(be: Backend, qnames) -> dict[str, Table]:
    """Owner, RLS flags, full column list and triggers, for named tables."""
    qnames = list(qnames)
    if not qnames:
        return {}
    pairs = " or ".join(
        f"(n.nspname = {_lit(q.split('.', 1)[0])} and c.relname = {_lit(q.split('.', 1)[1])})"
        for q in qnames
    )
    rows = be.run(
        f"""
        select n.nspname as schema, c.relname as tbl,
               pg_get_userbyid(c.relowner)  as owner,
               c.relrowsecurity             as rls_enabled,
               c.relforcerowsecurity        as rls_forced,
               coalesce((select array_agg(a.attname order by a.attnum)
                           from pg_attribute a
                          where a.attrelid = c.oid
                            and a.attnum > 0 and not a.attisdropped), '{{}}') as cols,
               coalesce((select array_agg(t.tgname order by t.tgname)
                           from pg_trigger t
                          where t.tgrelid = c.oid and not t.tgisinternal), '{{}}') as trgs
          from pg_class c
          join pg_namespace n on n.oid = c.relnamespace
         where c.relkind = 'r' and ({pairs})
        """
    )
    out: dict[str, Table] = {}
    for r in rows:
        t = Table(
            schema=r["schema"],
            table=r["tbl"],
            owner=r["owner"],
            rls_enabled=bool(r["rls_enabled"]),
            rls_forced=bool(r["rls_forced"]),
            columns=pg_array(r["cols"]),
            triggers=pg_array(r["trgs"]),
        )
        out[t.qname] = t
    return out


def read_policies(be: Backend, qnames) -> list[Policy]:
    qnames = list(qnames)
    if not qnames:
        return []
    pairs = " or ".join(
        f"(n.nspname = {_lit(q.split('.', 1)[0])} and c.relname = {_lit(q.split('.', 1)[1])})"
        for q in qnames
    )
    rows = be.run(
        f"""
        select n.nspname as schema, c.relname as tbl, p.polname as name,
               p.polcmd::text as cmd,
               coalesce((select array_agg(ro.rolname order by ro.rolname)
                           from pg_roles ro where ro.oid = any(p.polroles)), '{{}}') as roles,
               pg_get_expr(p.polqual, p.polrelid)      as using_expr,
               pg_get_expr(p.polwithcheck, p.polrelid) as check_expr
          from pg_policy p
          join pg_class c on c.oid = p.polrelid
          join pg_namespace n on n.oid = c.relnamespace
         where ({pairs})
         order by 1, 2, 3
        """
    )
    out = []
    for r in rows:
        roles = pg_array(r["roles"])
        # An empty polroles array means TO PUBLIC — every role, including ours.
        out.append(
            Policy(
                name=r["name"],
                schema=r["schema"],
                table=r["tbl"],
                cmd=PG_CMD.get(r["cmd"], r["cmd"]),
                roles=roles or ("public",),
                using=r["using_expr"],
                check=r["check_expr"],
            )
        )
    return out


def snapshot(
    be: Backend, role: str, schemas=DEFAULT_SCHEMAS, extra_tables=()
) -> Snapshot:
    """One read of everything that decides what `role` can write.

    `extra_tables` pulls in tables the role currently has NO privilege on. That
    matters for a policy file that forbids a write: proving a forbidden column is
    unreachable requires looking at a table the role cannot touch today, which
    read_grants would otherwise never return.
    """
    attrs = read_role(be, role)
    grants = read_grants(be, role, schemas)
    qnames = {g.qname for g in grants} | set(extra_tables)
    tables = read_tables(be, qnames)
    policies = read_policies(be, qnames)
    return Snapshot(role=attrs, grants=grants, policies=policies, tables=tables)
