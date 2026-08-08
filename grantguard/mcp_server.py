"""An MCP server over stdio, with no dependencies.

Why hand-rolled rather than the official SDK: this is a security CLI. Making
`pip install grantguard` pull pydantic, anyio and httpx to answer four questions
about pg_catalog is a bad trade, and the SDK's server entrypoint moved between
majors (`mcp.server.fastmcp` is gone in 2.x) — churn a tool like this should not
inherit. The wire protocol is small and stable; the framework around it is not.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout, which is what stdio
MCP is. Two rules that will bite anyone writing one of these:

  1. NOTHING but JSON-RPC may go to stdout. A stray print(), a warning, a
     progress line — any of it corrupts the stream and the client reports a
     protocol error nowhere near the real cause. Diagnostics go to stderr.
  2. A notification (a request with no `id`) gets NO response. Replying to
     `notifications/initialized` is the most common way one of these servers
     fails handshake against a strict client.

Every tool here is read-only, because grantguard only ever runs SELECTs. An agent
holding this server cannot change a grant — it can only be told the truth about
one, which is the correct shape for a governance tool: it informs the human who
then makes the change.

Run:  grantguard-mcp --supabase-ref <ref>      (or --dsn / DATABASE_URL)
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback

from . import __version__, backends, introspect, policy
from .check import check_role
from .model import SEVERITIES

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "grantguard", "version": __version__}

# JSON-RPC error codes we actually use.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

TOOLS = [
    {
        "name": "describe_role",
        "description": (
            "Report what a Postgres role can ACTUALLY write, read out of system "
            "catalogs rather than from migrations. Distinguishes a table-wide "
            "grant (every column writable) from a column-subset grant, and flags "
            "BYPASSRLS, role inheritance, RLS being off, and a table owner exempt "
            "from its own policies. Use this before trusting any claim about what "
            "an agent's credentials permit."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {"type": "string", "description": "the Postgres role name"},
                "schemas": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "schemas to audit (default: public)",
                },
            },
            "required": ["role"],
        },
    },
    {
        "name": "explain_write",
        "description": (
            "Answer one precise question: can this role write this column on this "
            "table, and by what path? Names whether the privilege arrives from a "
            "table-wide grant or a column grant, whether row-level security can "
            "constrain it, and which policies apply. Use this to verify that a "
            "specific forbidden write — an owner, a due date, a status — is "
            "actually unreachable."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {"type": "string"},
                "table": {
                    "type": "string",
                    "description": "schema-qualified, e.g. public.tm_tasks",
                },
                "column": {"type": "string"},
            },
            "required": ["role", "table", "column"],
        },
    },
    {
        "name": "check_policy",
        "description": (
            "Compare a declared grantguard policy file against what the database "
            "enforces and return every difference, worst first. This is the same "
            "check the CI gate runs. Use it to prove a governance rule holds, or "
            "to find where intent and enforcement have drifted apart."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_path": {"type": "string", "description": "path to the policy file"},
                "policy_text": {
                    "type": "string",
                    "description": "policy contents inline, instead of a path",
                },
                "role": {"type": "string", "description": "check only this role"},
            },
        },
    },
    {
        "name": "list_roles",
        "description": (
            "List database roles with the attributes that decide how dangerous "
            "they are: SUPERUSER, BYPASSRLS, INHERIT, LOGIN, and role membership. "
            "Use it to find which roles cannot be constrained by row-level "
            "security at all."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_system": {
                    "type": "boolean",
                    "description": "include pg_* internal roles (default false)",
                }
            },
        },
    },
]


class Server:
    def __init__(self, make_backend):
        self._make_backend = make_backend
        self._initialized = False

    # ── tool implementations ────────────────────────────────────────────────

    def _describe_role(self, args: dict) -> dict:
        role = args["role"]
        schemas = tuple(args.get("schemas") or ("public",))
        with self._make_backend() as be:
            snap = introspect.snapshot(be, role, schemas)
        tables = {}
        for qname in sorted({g.qname for g in snap.grants}):
            t = snap.tables[qname]
            grants = {}
            for verb in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                g = snap.grant(qname, verb)
                if not g:
                    continue
                entry: dict = {"table_wide": g.table_level}
                if verb in ("INSERT", "UPDATE"):
                    cols = list(g.writable_columns(t.columns))
                    entry["writable_columns"] = cols
                    entry["writable_column_count"] = len(cols)
                grants[verb] = entry
            tables[qname] = {
                "owner": t.owner,
                "rls_enabled": t.rls_enabled,
                "rls_forced": t.rls_forced,
                "triggers": list(t.triggers),
                "grants": grants,
                "policies": [
                    {
                        "name": p.name,
                        "command": p.cmd,
                        "roles": list(p.roles),
                        "using": p.using,
                        "with_check": p.check,
                    }
                    for p in snap.policies_for(qname)
                ],
            }
        return {
            "role": snap.role.name,
            "superuser": snap.role.superuser,
            "bypassrls": snap.role.bypassrls,
            "inherit": snap.role.inherit,
            "can_login": snap.role.can_login,
            "member_of": list(snap.role.member_of),
            "ignores_row_level_security": snap.role.ignores_rls,
            "tables": tables,
        }

    def _explain_write(self, args: dict) -> dict:
        role, qname, column = args["role"], args["table"], args["column"]
        if "." not in qname:
            raise ValueError("table must be schema-qualified, e.g. public.tm_tasks")
        with self._make_backend() as be:
            snap = introspect.snapshot(
                be, role, (qname.split(".", 1)[0],), extra_tables=(qname,)
            )
        tbl = snap.tables.get(qname)
        if not tbl:
            return {
                "role": role,
                "target": f"{qname}.{column}",
                "writable": False,
                "reason": f"no table {qname} found, or the role has no access to it",
            }
        if column not in tbl.columns:
            return {
                "role": role,
                "target": f"{qname}.{column}",
                "writable": False,
                "reason": f"{qname} has no column {column}",
            }

        paths = []
        for verb in ("INSERT", "UPDATE"):
            g = snap.grant(qname, verb)
            if g and column in g.writable_columns(tbl.columns):
                paths.append(
                    {
                        "verb": verb,
                        "via": "table-wide grant" if g.table_level else "column grant",
                        "note": (
                            "a table-wide grant covers every column, so any column "
                            "grant on this table is decoration"
                            if g.table_level
                            else None
                        ),
                    }
                )
        pols = snap.policies_for(qname)
        constrained = tbl.rls_enabled and bool(pols) and not snap.role.ignores_rls
        return {
            "role": role,
            "target": f"{qname}.{column}",
            "writable": bool(paths),
            "write_paths": paths,
            "row_level_security": {
                "enabled": tbl.rls_enabled,
                "forced": tbl.rls_forced,
                "role_ignores_it": snap.role.ignores_rls,
                "owner_exempt": tbl.owner == role and not tbl.rls_forced,
                "constrains_this_role": constrained,
                "policies": [
                    {"name": p.name, "command": p.cmd, "using": p.using, "with_check": p.check}
                    for p in pols
                ],
            },
            "triggers_on_table": list(tbl.triggers),
            "reason": (
                "reachable via " + ", ".join(f"{p['verb']} ({p['via']})" for p in paths)
                if paths
                else "no INSERT or UPDATE privilege reaches this column"
            ),
        }

    def _check_policy(self, args: dict) -> dict:
        text, path = args.get("policy_text"), args.get("policy_path")
        if text:
            pf = policy.loads(text, path or "<inline>")
        elif path:
            pf = policy.load(path)
        else:
            raise ValueError("pass policy_path or policy_text")
        names = [args["role"]] if args.get("role") else list(pf.roles)
        missing = [n for n in names if n not in pf.roles]
        if missing:
            raise ValueError(f"{', '.join(missing)} not in {pf.path}")

        out, worst = {}, None
        with self._make_backend() as be:
            for name in names:
                rule = pf.roles[name]
                snap = introspect.snapshot(
                    be, name, pf.schemas, extra_tables=rule.referenced_tables
                )
                fs = check_role(snap, rule)
                out[name] = [f.as_dict() for f in fs]
                for f in fs:
                    if worst is None or SEVERITIES.index(f.severity) < SEVERITIES.index(worst):
                        worst = f.severity
        counts: dict[str, int] = {}
        for fs in out.values():
            for f in fs:
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return {
            "policy": pf.path,
            "roles_checked": names,
            "finding_count": sum(len(v) for v in out.values()),
            "counts_by_severity": counts,
            "worst_severity": worst,
            "clean": worst is None,
            "findings": out,
        }

    def _list_roles(self, args: dict) -> dict:
        include_system = bool(args.get("include_system"))
        where = "" if include_system else "where r.rolname not like 'pg\\_%'"
        with self._make_backend() as be:
            rows = be.run(
                f"""
                select r.rolname as name, r.rolsuper as superuser,
                       r.rolbypassrls as bypassrls, r.rolinherit as inherit,
                       r.rolcanlogin as can_login,
                       coalesce((select array_agg(g.rolname order by g.rolname)
                                   from pg_auth_members m
                                   join pg_roles g on g.oid = m.roleid
                                  where m.member = r.oid), '{{}}') as member_of
                  from pg_roles r {where} order by r.rolname
                """
            )
        roles = []
        for r in rows:
            roles.append(
                {
                    "name": r["name"],
                    "superuser": bool(r["superuser"]),
                    "bypassrls": bool(r["bypassrls"]),
                    "inherit": bool(r["inherit"]),
                    "can_login": bool(r["can_login"]),
                    "member_of": list(introspect.pg_array(r["member_of"])),
                    "ignores_row_level_security": bool(r["superuser"]) or bool(r["bypassrls"]),
                }
            )
        unconstrainable = [r["name"] for r in roles if r["ignores_row_level_security"]]
        return {
            "role_count": len(roles),
            "roles": roles,
            "roles_that_ignore_rls": unconstrainable,
            "note": (
                "row-level security cannot constrain "
                + ", ".join(unconstrainable)
                + " — any claim that a policy limits one of these is false"
            )
            if unconstrainable
            else "every listed role is subject to row-level security",
        }

    # ── dispatch ────────────────────────────────────────────────────────────

    def resolve(self, name: str):
        """Look the tool up WITHOUT calling it.

        Kept separate from invocation on purpose. Wrapping the call in
        `except KeyError` to catch an unknown tool name also swallows every
        KeyError raised inside a tool body and reports it as "no such tool" —
        which is exactly how the first version of this file hid a real bug in
        describe_role behind a confident, wrong error message.
        """
        return {
            "describe_role": self._describe_role,
            "explain_write": self._explain_write,
            "check_policy": self._check_policy,
            "list_roles": self._list_roles,
        }.get(name)

    def handle(self, msg: dict) -> dict | None:
        """Return a response, or None for a notification."""
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        # A notification carries no id and must never be answered.
        if mid is None:
            return None

        if method == "initialize":
            self._initialized = True
            return _ok(
                mid,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                    "instructions": (
                        "Read-only audit of Postgres privileges. Ask explain_write "
                        "to prove a specific write is unreachable; ask check_policy "
                        "to compare a declared policy against what is enforced."
                    ),
                },
            )

        if method == "ping":
            return _ok(mid, {})

        if method == "tools/list":
            return _ok(mid, {"tools": TOOLS})

        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            fn = self.resolve(name)
            if fn is None:
                return _err(mid, METHOD_NOT_FOUND, f"no such tool: {name}")
            try:
                result = fn(args)
            except (ValueError, LookupError, policy.PolicyError) as exc:
                # A tool-level failure is a RESULT with isError, not a protocol
                # error — the model needs to see it and adapt, not have the
                # transport report a fault.
                return _ok(
                    mid,
                    {
                        "content": [{"type": "text", "text": f"error: {exc}"}],
                        "isError": True,
                    },
                )
            except backends.BackendError as exc:
                return _ok(
                    mid,
                    {
                        "content": [{"type": "text", "text": f"database error: {exc}"}],
                        "isError": True,
                    },
                )
            except Exception as exc:  # pragma: no cover
                print(traceback.format_exc(), file=sys.stderr)
                return _err(mid, INTERNAL_ERROR, f"{type(exc).__name__}: {exc}")

            text = json.dumps(result, indent=2, default=str)
            return _ok(
                mid,
                {
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": result,
                    "isError": False,
                },
            )

        return _err(mid, METHOD_NOT_FOUND, f"unknown method: {method}")


def _ok(mid, result) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid, code, message) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def serve(server: Server, stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _write(stdout, _err(None, PARSE_ERROR, f"invalid JSON: {exc}"))
            continue
        if not isinstance(msg, dict):
            _write(stdout, _err(None, INVALID_REQUEST, "expected a JSON object"))
            continue
        response = server.handle(msg)
        if response is not None:
            _write(stdout, response)
    return 0


def _write(stdout, payload: dict) -> None:
    # Nothing but JSON-RPC on stdout, ever. One object, one line.
    stdout.write(json.dumps(payload, default=str) + "\n")
    stdout.flush()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="grantguard-mcp",
        description="grantguard as an MCP server over stdio (read-only).",
    )
    p.add_argument("--dsn", help="libpq connection string; or set DATABASE_URL")
    p.add_argument("--supabase-ref", help="Supabase project ref; or SUPABASE_PROJECT_REF")
    p.add_argument("--pat", help="Supabase personal access token; or SUPABASE_PAT")
    args = p.parse_args(argv)

    def make_backend():
        return backends.from_args(args.dsn, args.supabase_ref, args.pat)

    # Fail the handshake loudly rather than answering every tool call with an
    # error the model has to guess at.
    try:
        make_backend().close()
    except backends.BackendError as exc:
        print(f"grantguard-mcp: {exc}", file=sys.stderr)
        return 2

    print("grantguard-mcp ready (stdio)", file=sys.stderr)
    return serve(Server(make_backend))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
