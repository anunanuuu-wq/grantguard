"""Every check, against fixtures, with no database.

The split between introspect.py (talks to Postgres) and check.py (pure) exists so
these run in milliseconds in CI. Each test is named for the failure it prevents,
not for the function it calls — a test called test_table_wide_grant tells you
nothing about why anyone should care.
"""

from __future__ import annotations

import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from grantguard.check import check_role  # noqa: E402
from grantguard.introspect import pg_array  # noqa: E402
from grantguard.model import Grant, Policy, RoleAttrs, Snapshot, Table  # noqa: E402
from grantguard.policy import PolicyError, loads  # noqa: E402

TASK_COLS = ("id", "title", "status", "assigned_to", "due_date", "completed_at", "updated_at")


def role(**kw) -> RoleAttrs:
    base = dict(
        name="agent", superuser=False, bypassrls=False, inherit=False, can_login=False
    )
    base.update(kw)
    return RoleAttrs(**base)


def table(**kw) -> Table:
    base = dict(
        schema="public",
        table="tm_tasks",
        owner="postgres",
        rls_enabled=True,
        rls_forced=False,
        columns=TASK_COLS,
        triggers=(),
    )
    base.update(kw)
    return Table(**base)


def snap(grants=(), policies=None, tables=None, r=None) -> Snapshot:
    if policies is None:
        policies = [
            Policy(
                name="own_rows",
                schema="public",
                table="tm_tasks",
                cmd="ALL",
                roles=("agent",),
                using="true",
                check="true",
            )
        ]
    if tables is None:
        tables = {"public.tm_tasks": table()}
    return Snapshot(role=r or role(), grants=list(grants), policies=list(policies), tables=tables)


def rule(text: str):
    return loads(text).roles["agent"]


NARROW = """
version: 1
roles:
  agent:
    tables:
      public.tm_tasks:
        select: true
        update: [status, updated_at]
        insert: false
        delete: false
    never_writable:
      - public.tm_tasks.assigned_to
      - public.tm_tasks.due_date
"""


def codes(findings):
    return sorted(f.code for f in findings)


def test_narrow_column_grant_is_clean():
    """The good state: exactly the declared columns, nothing more."""
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
        ]
    )
    assert check_role(s, rule(NARROW)) == []


def test_table_wide_grant_is_critical_even_with_column_grants_present():
    """The bug this tool exists for.

    A table-level UPDATE grant covers every column, so a column list on the same
    table is decoration. Reading the migrations suggests a restriction that is not
    in force — only asking has_table_privilege separately catches it.
    """
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            # table_level=True, and the columns list still populated — exactly the
            # shape a "restored grants" migration leaves behind.
            Grant("public", "tm_tasks", "UPDATE", True, ("status", "updated_at")),
        ]
    )
    found = check_role(s, rule(NARROW))
    assert "TABLE_WIDE_GRANT" in codes(found)
    tw = next(f for f in found if f.code == "TABLE_WIDE_GRANT")
    assert tw.severity == "critical"
    assert "revoke update" in tw.fix and "grant update (status, updated_at)" in tw.fix
    # and the forbidden columns are separately reported as reachable
    assert codes(found).count("NEVER_WRITABLE") == 2


def test_never_writable_catches_a_column_grant_too():
    """Not only table-wide. An explicit column grant on a forbidden column counts."""
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at", "due_date")),
        ]
    )
    found = check_role(s, rule(NARROW))
    assert [f.target for f in found if f.code == "NEVER_WRITABLE"] == [
        "public.tm_tasks.due_date"
    ]
    assert "EXTRA_COLUMNS" in codes(found)


def test_never_writable_covers_insert_not_only_update():
    """Writing a due date when CREATING a row is still writing a due date."""
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
            Grant("public", "tm_tasks", "INSERT", False, ("title", "due_date")),
        ]
    )
    found = check_role(s, rule(NARROW))
    nw = [f for f in found if f.code == "NEVER_WRITABLE"]
    assert [f.target for f in nw] == ["public.tm_tasks.due_date"]
    assert "INSERT" in nw[0].detail


def test_never_writable_passes_when_the_role_cannot_touch_the_table():
    """A forbidden column on a table with no grants at all must not false-positive."""
    s = snap(grants=[], policies=[], tables={})
    assert [f for f in check_role(s, rule(NARROW)) if f.code == "NEVER_WRITABLE"] == []


def test_bypassrls_is_critical_because_it_voids_every_policy():
    s = snap(
        grants=[Grant("public", "tm_tasks", "SELECT", True)],
        r=role(bypassrls=True),
    )
    found = check_role(s, rule(NARROW))
    assert "ROLE_IGNORES_RLS" in codes(found)
    assert next(f for f in found if f.code == "ROLE_IGNORES_RLS").severity == "critical"


def test_asserted_attribute_mismatch_is_reported():
    text = NARROW.replace("    tables:", "    attributes:\n      bypassrls: false\n    tables:")
    s = snap(grants=[Grant("public", "tm_tasks", "SELECT", True)], r=role(bypassrls=True))
    found = check_role(s, rule(text))
    assert "ROLE_ATTR" in codes(found)


def test_inherit_with_membership_is_flagged():
    """INHERIT + membership means the audited table list is not the whole story."""
    s = snap(
        grants=[Grant("public", "tm_tasks", "SELECT", True)],
        r=role(inherit=True, member_of=("service_role",)),
    )
    found = check_role(s, rule(NARROW))
    assert "INHERITS_FROM_ROLE" in codes(found)


def test_declared_but_ungranted_verb_is_a_dead_policy():
    """The row rules look right and every call fails as a flat 403."""
    s = snap(grants=[Grant("public", "tm_tasks", "SELECT", True)])
    found = check_role(s, rule(NARROW))
    mv = [f for f in found if f.code == "MISSING_VERB"]
    assert len(mv) == 1 and mv[0].target == "public.tm_tasks UPDATE"
    assert mv[0].severity == "medium"  # breaks the feature, does not widen access


def test_undeclared_table_is_reported_and_can_be_opted_out():
    grants = [
        Grant("public", "tm_tasks", "SELECT", True),
        Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
        Grant("public", "secrets", "UPDATE", True),
    ]
    tables = {"public.tm_tasks": table(), "public.secrets": table(table="secrets")}
    s = snap(grants=grants, tables=tables)
    found = check_role(s, rule(NARROW))
    assert "UNDECLARED_TABLE" in codes(found)

    opted = rule(NARROW + "    allow_undeclared: true\n")
    assert "UNDECLARED_TABLE" not in codes(check_role(s, opted))


def test_rls_disabled_is_high_even_with_policies_present():
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
        ],
        tables={"public.tm_tasks": table(rls_enabled=False)},
    )
    found = check_role(s, rule(NARROW))
    f = next(x for x in found if x.code == "RLS_DISABLED")
    assert f.severity == "high" and "inert" in f.detail


def test_owner_is_exempt_from_its_own_policies_unless_forced():
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
        ],
        tables={"public.tm_tasks": table(owner="agent", rls_forced=False)},
    )
    assert "OWNER_BYPASSES_RLS" in codes(check_role(s, rule(NARROW)))

    forced = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
        ],
        tables={"public.tm_tasks": table(owner="agent", rls_forced=True)},
    )
    assert "OWNER_BYPASSES_RLS" not in codes(check_role(forced, rule(NARROW)))


def test_grant_with_no_policy_sees_zero_rows():
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
        ],
        policies=[],
    )
    assert "NO_POLICY" in codes(check_role(s, rule(NARROW)))


def test_a_public_policy_counts_as_naming_this_role():
    """TO PUBLIC applies to every role — including one it was never written for."""
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
        ],
        policies=[
            Policy("everyone", "public", "tm_tasks", "ALL", ("public",), "true", "true")
        ],
    )
    assert "NO_POLICY" not in codes(check_role(s, rule(NARROW)))


def test_trigger_only_enforcement_is_advisory_and_names_the_trigger():
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", False, ("status", "updated_at")),
            Grant("public", "tm_tasks", "INSERT", False, ("title",)),
        ],
        tables={"public.tm_tasks": table(triggers=("refuse_insert",))},
    )
    found = check_role(s, rule(NARROW))
    t = next(f for f in found if f.code == "TRIGGER_ONLY")
    assert t.severity == "advisory" and "refuse_insert" in t.detail


def test_findings_are_ordered_worst_first():
    s = snap(
        grants=[
            Grant("public", "tm_tasks", "SELECT", True),
            Grant("public", "tm_tasks", "UPDATE", True, ("status",)),
            Grant("public", "other", "UPDATE", True),
        ],
        tables={"public.tm_tasks": table(), "public.other": table(table="other")},
    )
    sev = [f.severity for f in check_role(s, rule(NARROW))]
    rank = {"critical": 0, "high": 1, "medium": 2, "advisory": 3}
    assert sev == sorted(sev, key=lambda s_: rank[s_])


# ── policy file parsing ──────────────────────────────────────────────────────


def test_column_list_on_select_is_rejected():
    """SELECT is column-grantable in Postgres but not in a way this tool models,
    and silently accepting a list would imply a guarantee it does not check."""
    try:
        loads("version: 1\nroles:\n  agent:\n    tables:\n      public.t:\n        select: [a]\n")
    except PolicyError as exc:
        assert "only insert and update" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected PolicyError")


def test_unqualified_table_name_is_rejected():
    try:
        loads("version: 1\nroles:\n  agent:\n    tables:\n      tm_tasks:\n        select: true\n")
    except PolicyError as exc:
        assert "schema-qualified" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected PolicyError")


def test_never_writable_needs_a_column():
    try:
        loads(
            "version: 1\nroles:\n  agent:\n    never_writable:\n      - public.tm_tasks\n"
        )
    except PolicyError as exc:
        assert "schema.table.column" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected PolicyError")


def test_unknown_verb_is_rejected():
    try:
        loads("version: 1\nroles:\n  agent:\n    tables:\n      public.t:\n        upsert: true\n")
    except PolicyError as exc:
        assert "unknown verb" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected PolicyError")


def test_future_version_is_rejected_rather_than_half_understood():
    try:
        loads("version: 2\nroles:\n  agent: {}\n")
    except PolicyError as exc:
        assert "unsupported policy version" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected PolicyError")


# ── the array normaliser ─────────────────────────────────────────────────────


def test_pg_array_handles_both_backend_shapes():
    """psycopg gives a list; the Supabase API gives the literal string."""
    assert pg_array(["a", "b"]) == ("a", "b")
    assert pg_array("{a,b}") == ("a", "b")
    assert pg_array("{}") == ()
    assert pg_array(None) == ()


def test_pg_array_does_not_split_a_quoted_comma():
    assert pg_array('{"has,comma",plain}') == ("has,comma", "plain")


def test_pg_array_drops_null_elements():
    assert pg_array("{NULL,a}") == ("a",)


def test_pg_array_never_returns_characters():
    """The regression that made this function exist: tuple('{agent}') is 7 chars,
    so every role comparison failed while the run looked completely healthy."""
    assert pg_array("{alis_dev_agent}") == ("alis_dev_agent",)


# ── acknowledged BYPASSRLS ───────────────────────────────────────────────────

ACK_BYPASS = """
version: 1
roles:
  agent:
    attributes:
      bypassrls: true
    tables:
      public.tm_tasks:
        select: true
    allow_undeclared: true
"""


def test_declared_bypassrls_is_advisory_not_critical():
    """A gate that cannot be satisfied gets waived with --fail-on and then ignored,
    taking every other check in the file with it. Saying it out loud in a reviewed
    policy is the difference between a decision and an accident."""
    s = snap(grants=[Grant("public", "tm_tasks", "SELECT", True)], r=role(bypassrls=True))
    found = check_role(s, rule(ACK_BYPASS))
    f = next(x for x in found if x.code == "ROLE_IGNORES_RLS")
    assert f.severity == "advisory"
    assert f.fix is None
    assert "recorded decision" in f.detail
    # and it must not fail a --fail-on high gate
    assert not [x for x in found if x.severity in ("critical", "high")]


def test_undeclared_bypassrls_stays_critical():
    s = snap(grants=[Grant("public", "tm_tasks", "SELECT", True)], r=role(bypassrls=True))
    plain = rule(ACK_BYPASS.replace("      bypassrls: true", "      bypassrls: false"))
    f = next(x for x in check_role(s, plain) if x.code == "ROLE_IGNORES_RLS")
    assert f.severity == "critical" and f.fix


def test_superuser_is_never_quietly_excused_by_a_bypassrls_declaration():
    """Declaring bypassrls does not acknowledge SUPERUSER — a different, larger claim."""
    s = snap(grants=[Grant("public", "tm_tasks", "SELECT", True)], r=role(superuser=True))
    f = next(x for x in check_role(s, rule(ACK_BYPASS)) if x.code == "ROLE_IGNORES_RLS")
    assert f.severity == "critical"


def test_no_policy_is_not_reported_for_a_role_that_bypasses_rls():
    """For a BYPASSRLS role the claim is false: it sees every row BECAUSE no policy
    applies. Reporting it sends someone to write a policy nothing will consult."""
    s = snap(
        grants=[Grant("public", "tm_tasks", "SELECT", True)],
        policies=[],
        r=role(bypassrls=True),
    )
    assert "NO_POLICY" not in codes(check_role(s, rule(ACK_BYPASS)))


def test_no_policy_is_still_reported_for_an_ordinary_role():
    s = snap(grants=[Grant("public", "tm_tasks", "SELECT", True)], policies=[])
    assert "NO_POLICY" in codes(check_role(s, rule(ACK_BYPASS.replace("bypassrls: true", "bypassrls: false"))))
