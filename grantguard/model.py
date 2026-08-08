"""The facts grantguard reads out of Postgres, and the findings it reports.

Everything here is a plain dataclass on purpose. The introspection layer fills
these in from system catalogs, the check layer compares them against a declared
policy, and nothing in between needs a database connection. That split is what
makes the checks testable without a live server.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Postgres stores a policy's command as a single char in pg_policy.polcmd.
PG_CMD = {"r": "SELECT", "a": "INSERT", "w": "UPDATE", "d": "DELETE", "*": "ALL"}

WRITE_VERBS = ("INSERT", "UPDATE", "DELETE")
ALL_VERBS = ("SELECT",) + WRITE_VERBS

# Ordered worst-first. The CLI's --fail-on threshold walks this list.
SEVERITIES = ("critical", "high", "medium", "advisory")


@dataclass(frozen=True)
class RoleAttrs:
    """pg_roles, for one role."""

    name: str
    superuser: bool
    bypassrls: bool
    inherit: bool
    can_login: bool
    member_of: tuple[str, ...] = ()

    @property
    def ignores_rls(self) -> bool:
        """True when row-level security cannot constrain this role at all.

        A SUPERUSER or a role with BYPASSRLS skips every policy on every table.
        Any reasoning that starts "the policy restricts it to its own rows" is
        void for such a role, which is the single most expensive thing to get
        wrong when handing credentials to an agent.
        """
        return self.superuser or self.bypassrls


@dataclass(frozen=True)
class Grant:
    """What a role may do to one table, and whether it is table-wide.

    `table_level` is the field that matters and the reason this tool exists.

    In Postgres a table-level `GRANT UPDATE ON t` applies to EVERY column, and a
    column-level `GRANT UPDATE (a, b) ON t` applies to exactly those. Hold both
    and the table-level one wins — the column list becomes decoration that still
    shows up in pg_attribute.attacl, so reading the grants suggests a restriction
    that is not in force.

    The discriminator is cheap and exact:
        has_table_privilege(role, t, 'UPDATE')       -> table-wide
        has_any_column_privilege(role, t, 'UPDATE')  -> at least one column
    """

    schema: str
    table: str
    verb: str
    table_level: bool
    columns: tuple[str, ...] = ()

    @property
    def qname(self) -> str:
        return f"{self.schema}.{self.table}"

    def writable_columns(self, all_columns: tuple[str, ...]) -> tuple[str, ...]:
        """Every column this grant actually permits, table-wide grants expanded."""
        if self.verb not in ("INSERT", "UPDATE"):
            return ()
        return all_columns if self.table_level else self.columns


@dataclass(frozen=True)
class Policy:
    """One pg_policy row."""

    name: str
    schema: str
    table: str
    cmd: str  # already mapped through PG_CMD
    roles: tuple[str, ...]
    using: str | None
    check: str | None

    @property
    def qname(self) -> str:
        return f"{self.schema}.{self.table}"

    @property
    def applies_to_public(self) -> bool:
        """A policy granted TO PUBLIC applies to every role, including this one."""
        return "public" in self.roles or "-" in self.roles


@dataclass(frozen=True)
class Table:
    """Per-table facts that decide whether a policy can bite."""

    schema: str
    table: str
    owner: str
    rls_enabled: bool
    rls_forced: bool
    columns: tuple[str, ...] = ()
    triggers: tuple[str, ...] = ()

    @property
    def qname(self) -> str:
        return f"{self.schema}.{self.table}"


@dataclass
class Snapshot:
    """Everything read for one role, at one moment."""

    role: RoleAttrs
    grants: list[Grant] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    tables: dict[str, Table] = field(default_factory=dict)

    def grant(self, qname: str, verb: str) -> Grant | None:
        for g in self.grants:
            if g.qname == qname and g.verb == verb:
                return g
        return None

    def policies_for(self, qname: str) -> list[Policy]:
        """Policies that can apply to this role on this table.

        Includes TO PUBLIC policies, which is not pedantry — a policy written for
        `anon, authenticated` but granted TO PUBLIC also evaluates for an agent
        role, and if its expression calls a function the role cannot execute the
        query ERRORS rather than returning no rows.
        """
        return [
            p
            for p in self.policies
            if p.qname == qname
            and (self.role.name in p.roles or p.applies_to_public)
        ]

    def writable_columns(self, qname: str, verb: str) -> tuple[str, ...]:
        g = self.grant(qname, verb)
        if not g:
            return ()
        tbl = self.tables.get(qname)
        return g.writable_columns(tbl.columns if tbl else ())


@dataclass(frozen=True)
class Finding:
    """One thing that is not what the policy says it is."""

    code: str
    severity: str
    target: str
    detail: str
    evidence: str
    fix: str | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "target": self.target,
            "detail": self.detail,
            "evidence": self.evidence,
            "fix": self.fix,
        }
