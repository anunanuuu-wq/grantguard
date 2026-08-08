"""grantguard command line.

    grantguard describe --role alis_dev_agent          what can it actually write?
    grantguard init     --role alis_dev_agent          starter policy from live state
    grantguard check    --policy agents.yml            the CI gate

`check` exits 1 when anything at or above --fail-on is found, which is the whole
point: a governance rule nobody can merge past is worth more than a governance
rule written down.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, backends, introspect, policy
from .check import check_role
from .model import SEVERITIES

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2

_COLOR = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "advisory": "\033[2m",
}
_RESET = "\033[0m"


def _tint(text: str, severity: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{_COLOR.get(severity, '')}{text}{_RESET}"


def _backend(args):
    return backends.from_args(args.dsn, args.supabase_ref, args.pat)


# ── describe ─────────────────────────────────────────────────────────────────


def cmd_describe(args) -> int:
    with _backend(args) as be:
        snap = introspect.snapshot(be, args.role, tuple(args.schema))

    if args.format == "json":
        print(
            json.dumps(
                {
                    "role": snap.role.__dict__ | {"member_of": list(snap.role.member_of)},
                    "tables": {
                        q: {
                            "rls_enabled": t.rls_enabled,
                            "rls_forced": t.rls_forced,
                            "owner": t.owner,
                            "triggers": list(t.triggers),
                            "grants": {
                                g.verb: {
                                    "table_level": g.table_level,
                                    "columns": list(
                                        g.writable_columns(t.columns)
                                        if g.verb in ("INSERT", "UPDATE")
                                        else ()
                                    ),
                                }
                                for g in snap.grants
                                if g.qname == q
                            },
                            "policies": [
                                {"name": p.name, "cmd": p.cmd, "using": p.using,
                                 "check": p.check, "roles": list(p.roles)}
                                for p in snap.policies_for(q)
                            ],
                        }
                        for q, t in sorted(snap.tables.items())
                    },
                },
                indent=2,
                default=str,
            )
        )
        return EXIT_OK

    r = snap.role
    print(f"role {r.name}")
    print(
        f"  superuser={r.superuser}  bypassrls={r.bypassrls}  "
        f"inherit={r.inherit}  login={r.can_login}"
    )
    if r.member_of:
        print(f"  member of: {', '.join(r.member_of)}")
    if r.ignores_rls:
        print("  !! this role SKIPS every row-level policy — no policy constrains it")
    if not snap.grants:
        print("\n  no privileges on any table in: " + ", ".join(args.schema))
        return EXIT_OK

    for qname in sorted({g.qname for g in snap.grants}):
        tbl = snap.tables[qname]
        pols = snap.policies_for(qname)
        flags = []
        if not tbl.rls_enabled:
            flags.append("RLS OFF")
        elif not pols:
            flags.append("no policy -> zero rows")
        if tbl.rls_enabled and not tbl.rls_forced and tbl.owner == r.name:
            flags.append("OWNER exempt from RLS")
        suffix = ("   [" + "; ".join(flags) + "]") if flags else ""
        print(f"\n  {qname}{suffix}")
        for verb in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            g = snap.grant(qname, verb)
            if not g:
                continue
            if verb in ("INSERT", "UPDATE"):
                cols = g.writable_columns(tbl.columns)
                if g.table_level:
                    print(
                        f"    {verb:<7} TABLE-WIDE — all {len(cols)} columns "
                        "(any column grant here is decoration)"
                    )
                else:
                    print(f"    {verb:<7} {len(cols)} column(s): {', '.join(cols)}")
            else:
                print(f"    {verb:<7} yes")
        for p in pols:
            who = "PUBLIC (every role)" if p.applies_to_public else ", ".join(p.roles)
            print(f"    policy {p.name} [{p.cmd}] to {who}")
            if p.using:
                print(f"      using      {p.using}")
            if p.check:
                print(f"      with check {p.check}")
    return EXIT_OK


# ── init ─────────────────────────────────────────────────────────────────────


def cmd_init(args) -> int:
    """Write a policy that describes the CURRENT state.

    Starting from live state is the only way anybody adopts this on an existing
    database — a blank file reports a hundred findings on the first run and gets
    deleted. Commit this, read it, then tighten it. The header says so, because
    a generated file that looks hand-written is its own trap.
    """
    with _backend(args) as be:
        snap = introspect.snapshot(be, args.role, tuple(args.schema))

    lines = [
        "# grantguard policy — GENERATED from live state, not reviewed.",
        "#",
        "# This describes what the role can do TODAY, which is not the same as what",
        "# it should be able to do. Read every line, tighten anything too wide, and",
        "# add never_writable entries for the writes that must be impossible.",
        "version: 1",
        "schemas: [" + ", ".join(args.schema) + "]",
        "",
        "roles:",
        f"  {snap.role.name}:",
        "    attributes:",
        f"      superuser: {str(snap.role.superuser).lower()}",
        f"      bypassrls: {str(snap.role.bypassrls).lower()}",
        f"      inherit: {str(snap.role.inherit).lower()}",
    ]
    qnames = sorted({g.qname for g in snap.grants})
    if qnames:
        lines.append("    tables:")
    for qname in qnames:
        tbl = snap.tables[qname]
        lines.append(f"      {qname}:")
        for verb in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            g = snap.grant(qname, verb)
            key = verb.lower()
            if not g:
                lines.append(f"        {key}: false")
                continue
            if verb in ("INSERT", "UPDATE"):
                if g.table_level:
                    lines.append(
                        f"        {key}: true"
                        "   # TABLE-WIDE today. Replace with a column list to lock it down."
                    )
                else:
                    lines.append(f"        {key}: [{', '.join(g.columns)}]")
            else:
                lines.append(f"        {key}: true")
    lines += [
        "    # never_writable:",
        "    #   - public.some_table.owner",
        "    #   - public.some_table.due_date",
        "    allow_undeclared: false",
        "",
    ]
    text = "\n".join(lines)
    if args.out and args.out != "-":
        with open(args.out, "w") as fh:
            fh.write(text)
        print(f"wrote {args.out} — read it before trusting it", file=sys.stderr)
    else:
        print(text)
    return EXIT_OK


# ── check ────────────────────────────────────────────────────────────────────


def cmd_check(args) -> int:
    pf = policy.load(args.policy)
    roles = [args.role] if args.role else list(pf.roles)
    unknown = [r for r in roles if r not in pf.roles]
    if unknown:
        print(
            f"grantguard: {', '.join(unknown)} not in {pf.path}", file=sys.stderr
        )
        return EXIT_ERROR

    results: dict[str, list] = {}
    with _backend(args) as be:
        for name in roles:
            rule = pf.roles[name]
            snap = introspect.snapshot(
                be, name, pf.schemas, extra_tables=rule.referenced_tables
            )
            results[name] = check_role(snap, rule)

    threshold = SEVERITIES.index(args.fail_on)
    worst_hit = any(
        SEVERITIES.index(f.severity) <= threshold
        for fs in results.values()
        for f in fs
    )

    if args.format == "json":
        print(
            json.dumps(
                {
                    "policy": pf.path,
                    "fail_on": args.fail_on,
                    "passed": not worst_hit,
                    "roles": {
                        name: [f.as_dict() for f in fs] for name, fs in results.items()
                    },
                },
                indent=2,
            )
        )
        return EXIT_FINDINGS if worst_hit else EXIT_OK

    use_color = sys.stdout.isatty() and not args.no_color
    total = 0
    for name, fs in results.items():
        desc = pf.roles[name].description
        print(f"\n{name}" + (f" — {desc}" if desc else ""))
        if not fs:
            print("  clean: what the policy says is what Postgres enforces")
            continue
        for f in fs:
            total += 1
            tag = _tint(f"{f.severity.upper():<8}", f.severity, use_color)
            print(f"  {tag} {f.code}  {f.target}")
            print(f"           {f.detail}")
            print(f"           evidence: {f.evidence}")
            if f.fix:
                print(f"           fix: {f.fix}")

    counts: dict[str, int] = {}
    for fs in results.values():
        for f in fs:
            counts[f.severity] = counts.get(f.severity, 0) + 1
    print()
    if not total:
        print(f"grantguard: {len(roles)} role(s) clean")
        return EXIT_OK
    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if s in counts)
    print(f"grantguard: {total} finding(s) — {summary}")
    if worst_hit:
        print(f"FAILED (--fail-on {args.fail_on})")
        return EXIT_FINDINGS
    print(f"passed (nothing at or above {args.fail_on})")
    return EXIT_OK


# ── wiring ───────────────────────────────────────────────────────────────────


def _add_conn(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("database (one of)")
    g.add_argument("--dsn", help="libpq connection string; or set DATABASE_URL")
    g.add_argument(
        "--supabase-ref",
        help="Supabase project ref, audited over the Management API; "
        "or set SUPABASE_PROJECT_REF",
    )
    g.add_argument("--pat", help="Supabase personal access token; or set SUPABASE_PAT")
    p.add_argument(
        "--schema",
        action="append",
        default=None,
        help="schema to audit (repeatable, default: public)",
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="grantguard",
        description="Prove that a Postgres role cannot perform the writes it is "
        "not allowed to perform.",
    )
    p.add_argument("--version", action="version", version=f"grantguard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("describe", help="print a role's effective write surface")
    d.add_argument("--role", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    _add_conn(d)
    d.set_defaults(func=cmd_describe)

    i = sub.add_parser("init", help="generate a starter policy from live state")
    i.add_argument("--role", required=True)
    i.add_argument("--out", default="-", help="file to write, or - for stdout")
    _add_conn(i)
    i.set_defaults(func=cmd_init)

    c = sub.add_parser("check", help="compare a policy file against the database")
    c.add_argument("--policy", required=True)
    c.add_argument("--role", help="check only this role (default: every role in the file)")
    c.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default="high",
        help="exit 1 at this severity or worse (default: high)",
    )
    c.add_argument("--format", choices=("text", "json"), default="text")
    c.add_argument("--no-color", action="store_true")
    _add_conn(c)
    c.set_defaults(func=cmd_check)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "schema", None) is None:
        args.schema = ["public"]
    try:
        return args.func(args)
    except (backends.BackendError, policy.PolicyError, LookupError) as exc:
        print(f"grantguard: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
