"""Compare the declared policy against what Postgres actually enforces.

No database access here — it takes a Snapshot and a RoleRule and returns
Findings, which is what makes every rule below testable from a fixture.

The checks are ordered by the failure they catch, worst first:

  ROLE_IGNORES_RLS      the role skips every policy on every table
  NEVER_WRITABLE        a write declared impossible is reachable
  TABLE_WIDE_GRANT      a column list was declared; a table-wide grant is in force
  EXTRA_COLUMNS         more columns writable than declared
  UNDECLARED_VERB       a verb is granted that the policy says false
  UNDECLARED_TABLE      privileges on a table the policy never mentions
  OWNER_BYPASSES_RLS    the role owns the table and RLS is not FORCEd
  RLS_DISABLED          policies exist for this role but RLS is off on the table
  MISSING_VERB          declared allowed, not granted — will fail as a flat 403
  MISSING_COLUMNS       declared columns that are not actually writable
  NO_POLICY             granted, RLS on, no policy names it — sees zero rows
  TRIGGER_ONLY          a refusal that appears to rest on a trigger alone
"""

from __future__ import annotations

from .model import Finding, RoleAttrs, Snapshot
from .policy import RoleRule

WRITE_VERBS = ("INSERT", "UPDATE", "DELETE")


def check_role(snap: Snapshot, rule: RoleRule) -> list[Finding]:
    findings: list[Finding] = []
    findings += _check_attributes(snap.role, rule)
    findings += _check_never_writable(snap, rule)
    findings += _check_declared_tables(snap, rule)
    findings += _check_undeclared(snap, rule)
    findings += _check_rls(snap, rule)
    findings += _check_trigger_only(snap, rule)
    order = {"critical": 0, "high": 1, "medium": 2, "advisory": 3}
    return sorted(findings, key=lambda f: (order[f.severity], f.code, f.target))


# ── role attributes ──────────────────────────────────────────────────────────


def _check_attributes(role: RoleAttrs, rule: RoleRule) -> list[Finding]:
    out = []
    actual = {
        "superuser": role.superuser,
        "bypassrls": role.bypassrls,
        "inherit": role.inherit,
        "can_login": role.can_login,
    }
    for key, want in rule.attributes.items():
        got = actual.get(key)
        if got is None:
            continue
        if got != want:
            severe = "critical" if key in ("superuser", "bypassrls") else "high"
            out.append(
                Finding(
                    code="ROLE_ATTR",
                    severity=severe,
                    target=role.name,
                    detail=f"{key} is {got}, policy declares {want}",
                    evidence=f"pg_roles.rol{key.replace('_', '')} = {got}",
                    fix=f"alter role {role.name} "
                    f"{'' if want else 'no'}{key if key != 'can_login' else 'login'}",
                )
            )

    if role.ignores_rls:
        why = "SUPERUSER" if role.superuser else "BYPASSRLS"
        # An acknowledged BYPASSRLS is downgraded to advisory rather than dropped.
        #
        # It is sometimes the right call: a read-only role with SELECT but no
        # policy does not get an error from an RLS-enabled table, it gets ZERO
        # ROWS, silently — so a reporting role can legitimately need BYPASSRLS to
        # read at all, while holding no write anywhere.
        #
        # It stays critical when the file does NOT say so, because the common case
        # is nobody realising. But a gate that cannot be satisfied gets waived with
        # --fail-on and then ignored, which costs you every other check in the file.
        # Saying `bypassrls: true` out loud in a reviewed policy is the difference
        # between a decision and an accident.
        acknowledged = (
            rule.attributes.get("bypassrls") is True and not role.superuser
        ) or rule.attributes.get("superuser") is True
        out.append(
            Finding(
                code="ROLE_IGNORES_RLS",
                severity="advisory" if acknowledged else "critical",
                target=role.name,
                detail=(
                    f"{why} — every row-level policy on every table is skipped for "
                    "this role, so any reasoning that a policy limits it to its own "
                    "rows does not hold"
                    + (
                        ". Declared in the policy file, so this is a recorded "
                        "decision rather than a finding — the write grants below "
                        "are what bounds this role"
                        if acknowledged
                        else ""
                    )
                ),
                evidence=f"pg_roles: superuser={role.superuser} bypassrls={role.bypassrls}",
                fix=None
                if acknowledged
                else f"alter role {role.name} nobypassrls nosuperuser",
            )
        )

    if role.inherit and role.member_of:
        out.append(
            Finding(
                code="INHERITS_FROM_ROLE",
                severity="high",
                target=role.name,
                detail=(
                    "INHERIT is on and the role is a member of "
                    + ", ".join(role.member_of)
                    + " — it silently holds everything those roles hold, so this "
                    "audit's table list is not the whole picture"
                ),
                evidence=f"pg_auth_members: member of {', '.join(role.member_of)}",
                fix=f"alter role {role.name} noinherit",
            )
        )
    return out


# ── the inversion check ──────────────────────────────────────────────────────


def _check_never_writable(snap: Snapshot, rule: RoleRule) -> list[Finding]:
    out = []
    for target in rule.never_writable:
        schema, table, column = target.split(".", 2)
        qname = f"{schema}.{table}"
        hits = []
        for verb in ("INSERT", "UPDATE"):
            if column in snap.writable_columns(qname, verb):
                g = snap.grant(qname, verb)
                how = "table-wide grant" if g and g.table_level else "column grant"
                hits.append(f"{verb} ({how})")
        if hits:
            out.append(
                Finding(
                    code="NEVER_WRITABLE",
                    severity="critical",
                    target=target,
                    detail=(
                        "declared impossible, but the role can write it via "
                        + " and ".join(hits)
                    ),
                    evidence=f"has_column_privilege('{snap.role.name}', "
                    f"'{qname}', '{column}', …) = true",
                    fix=f"revoke {hits[0].split()[0].lower()} ({column}) "
                    f"on {qname} from {snap.role.name}",
                )
            )
    return out


# ── declared tables ──────────────────────────────────────────────────────────


def _check_declared_tables(snap: Snapshot, rule: RoleRule) -> list[Finding]:
    out = []
    for qname, trule in rule.tables.items():
        tbl = snap.tables.get(qname)
        for verb in ("SELECT",) + WRITE_VERBS:
            declared = trule.declared(verb)
            grant = snap.grant(qname, verb)

            # Declared false (or absent) but granted.
            if declared in (None, False):
                if grant:
                    out.append(
                        Finding(
                            code="UNDECLARED_VERB",
                            severity="high" if verb in WRITE_VERBS else "medium",
                            target=f"{qname} {verb}",
                            detail=(
                                f"{verb} is granted; policy declares "
                                f"{'false' if declared is False else 'nothing'}"
                            ),
                            evidence=(
                                f"{'table-wide' if grant.table_level else 'column'} "
                                f"{verb} grant present"
                            ),
                            fix=f"revoke {verb.lower()} on {qname} from {snap.role.name}",
                        )
                    )
                continue

            # Declared allowed but not granted at all — a dead policy: the row
            # rules look right and every call fails as a flat 403.
            if not grant:
                out.append(
                    Finding(
                        code="MISSING_VERB",
                        severity="medium",
                        target=f"{qname} {verb}",
                        detail=f"policy allows {verb}; the role has no {verb} grant, "
                        "so every attempt fails with a permission error",
                        evidence=f"no {verb} privilege on {qname}",
                        fix=f"grant {verb.lower()} on {qname} to {snap.role.name}",
                    )
                )
                continue

            wanted = trule.columns(verb)
            if wanted is None:
                continue  # declared `true` — table-wide is acceptable here

            if grant.table_level:
                out.append(
                    Finding(
                        code="TABLE_WIDE_GRANT",
                        severity="critical",
                        target=f"{qname} {verb}",
                        detail=(
                            f"policy declares {len(wanted)} column(s) "
                            f"({', '.join(wanted)}) but a TABLE-WIDE {verb} grant is "
                            f"in force, so all {len(tbl.columns) if tbl else '?'} "
                            "columns are writable. Any column-level grant on this "
                            "table is decoration"
                        ),
                        evidence=f"has_table_privilege('{snap.role.name}', "
                        f"'{qname}', '{verb}') = true",
                        fix=(
                            f"revoke {verb.lower()} on {qname} from {snap.role.name}; "
                            f"grant {verb.lower()} ({', '.join(wanted)}) on {qname} "
                            f"to {snap.role.name}"
                        ),
                    )
                )
                continue

            actual = set(grant.columns)
            extra = sorted(actual - set(wanted))
            missing = sorted(set(wanted) - actual)
            if extra:
                out.append(
                    Finding(
                        code="EXTRA_COLUMNS",
                        severity="high",
                        target=f"{qname} {verb}",
                        detail=f"writable beyond the declared set: {', '.join(extra)}",
                        evidence=f"column {verb} grants: {', '.join(sorted(actual))}",
                        fix=f"revoke {verb.lower()} ({', '.join(extra)}) on {qname} "
                        f"from {snap.role.name}",
                    )
                )
            if missing:
                out.append(
                    Finding(
                        code="MISSING_COLUMNS",
                        severity="medium",
                        target=f"{qname} {verb}",
                        detail=f"declared but not writable: {', '.join(missing)}",
                        evidence=f"column {verb} grants: {', '.join(sorted(actual)) or 'none'}",
                        fix=f"grant {verb.lower()} ({', '.join(missing)}) on {qname} "
                        f"to {snap.role.name}",
                    )
                )
    return out


def _check_undeclared(snap: Snapshot, rule: RoleRule) -> list[Finding]:
    if rule.allow_undeclared:
        return []
    out = []
    seen = set()
    for g in snap.grants:
        if g.qname in rule.tables or g.qname in seen:
            continue
        seen.add(g.qname)
        verbs = sorted({x.verb for x in snap.grants if x.qname == g.qname})
        writes = [v for v in verbs if v in WRITE_VERBS]
        out.append(
            Finding(
                code="UNDECLARED_TABLE",
                severity="high" if writes else "medium",
                target=g.qname,
                detail=(
                    f"the role holds {', '.join(verbs)} here and the policy never "
                    "mentions this table"
                ),
                evidence=f"privileges on {g.qname}: {', '.join(verbs)}",
                fix=f"either add {g.qname} to the policy, or "
                f"revoke all on {g.qname} from {snap.role.name}",
            )
        )
    return out


# ── row-level security ───────────────────────────────────────────────────────


def _check_rls(snap: Snapshot, rule: RoleRule) -> list[Finding]:
    out = []
    for qname in sorted({g.qname for g in snap.grants}):
        tbl = snap.tables.get(qname)
        if not tbl:
            continue
        pols = snap.policies_for(qname)

        if not tbl.rls_enabled:
            out.append(
                Finding(
                    code="RLS_DISABLED",
                    severity="high",
                    target=qname,
                    detail=(
                        "row-level security is OFF, so every row is visible to any "
                        "role holding the grant"
                        + (
                            f" — the {len(pols)} policy/policies on this table are "
                            "inert until it is enabled"
                            if pols
                            else ""
                        )
                    ),
                    evidence=f"pg_class.relrowsecurity = false on {qname}",
                    fix=f"alter table {qname} enable row level security",
                )
            )
        elif not pols and not snap.role.ignores_rls:
            # Guarded on ignores_rls because for a BYPASSRLS role the claim would be
            # simply false: it sees EVERY row precisely because no policy applies to
            # it. Reporting "sees zero rows" there sends someone to write a policy
            # that will never be consulted.
            out.append(
                Finding(
                    code="NO_POLICY",
                    severity="medium",
                    target=qname,
                    detail=(
                        "RLS is on and no policy names this role, so it sees zero "
                        "rows. Fails closed, but it reads as the feature being broken"
                    ),
                    evidence=f"no pg_policy row for {snap.role.name} on {qname}",
                    fix=f"create a policy on {qname} for {snap.role.name}",
                )
            )

        if tbl.owner == snap.role.name and tbl.rls_enabled and not tbl.rls_forced:
            out.append(
                Finding(
                    code="OWNER_BYPASSES_RLS",
                    severity="high",
                    target=qname,
                    detail=(
                        "the role OWNS this table, and a table owner is exempt from "
                        "its own policies unless RLS is FORCEd"
                    ),
                    evidence=f"relowner = {tbl.owner}, relforcerowsecurity = false",
                    fix=f"alter table {qname} force row level security",
                )
            )
    return out


def _check_trigger_only(snap: Snapshot, rule: RoleRule) -> list[Finding]:
    """Flag a refusal that appears to depend on a trigger rather than a grant.

    Advisory because intent is not readable from the catalogs. The shape worth
    noticing: the role holds INSERT, a policy permits it, and the only thing that
    could be refusing it is a trigger. That "cannot" disappears the day somebody
    drops the trigger, and nothing about the grant will look different.
    """
    out = []
    for qname, trule in rule.tables.items():
        tbl = snap.tables.get(qname)
        if not tbl or not tbl.triggers:
            continue
        for verb in ("INSERT", "UPDATE"):
            if trule.declared(verb) not in (None, False):
                continue
            if not snap.grant(qname, verb):
                continue
            if not any(p.cmd in (verb, "ALL") for p in snap.policies_for(qname)):
                continue
            out.append(
                Finding(
                    code="TRIGGER_ONLY",
                    severity="advisory",
                    target=f"{qname} {verb}",
                    detail=(
                        f"{verb} is granted AND permitted by policy while the policy "
                        f"file declares it disallowed. If it is refused today, the "
                        f"refusal rests on a trigger ({', '.join(tbl.triggers)}) "
                        "rather than on a privilege — dropping that trigger restores "
                        "the write with no visible change to the grant"
                    ),
                    evidence=f"{verb} grant + matching policy + trigger(s): "
                    f"{', '.join(tbl.triggers)}",
                    fix=f"revoke {verb.lower()} on {qname} from {snap.role.name} "
                    "so the refusal is structural",
                )
            )
    return out
