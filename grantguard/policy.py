"""The declared policy: what a role is supposed to be able to do.

The file is the contract. Postgres is the truth. `check.py` compares them.

Shape (YAML or JSON — both parse to the same dict):

    version: 1
    schemas: [public]              # where to look; default public

    roles:
      alis_dev_agent:
        description: Autonomous dev agent
        attributes:
          superuser: false         # asserted, not assumed
          bypassrls: false
          inherit: false
        tables:
          public.tm_tasks:
            select: true
            update: [status, updated_at]   # EXACT set of writable columns
            insert: false
            delete: false
          public.tm_comments:
            select: true
            insert: true                   # true = table-wide is fine here
        never_writable:                    # must be impossible, not discouraged
          - public.tm_tasks.assigned_to
          - public.tm_tasks.due_date
          - public.tm_tasks.completed_at
        allow_undeclared: false            # a table not listed above is a finding

Two deliberate choices:

`update: [a, b]` means EXACTLY a and b. Writing a column list and then finding a
table-wide grant in force is the failure this tool was built for, so a list is
always read as a closed set — never a minimum.

`never_writable` is the inversion half. Everything above describes what should be
allowed and drifts open by accident. This names the writes that must be
unreachable, so CI can prove a negative instead of trusting that nobody widened
anything.
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field

VERBS = ("select", "insert", "update", "delete")


class PolicyError(ValueError):
    pass


@dataclass
class TableRule:
    qname: str
    verbs: dict[str, bool | list[str]] = field(default_factory=dict)

    def declared(self, verb: str) -> bool | list[str] | None:
        return self.verbs.get(verb.lower())

    def allows(self, verb: str) -> bool:
        d = self.declared(verb)
        return bool(d) if not isinstance(d, list) else True

    def columns(self, verb: str) -> list[str] | None:
        d = self.declared(verb)
        return d if isinstance(d, list) else None


@dataclass
class RoleRule:
    name: str
    description: str = ""
    attributes: dict[str, bool] = field(default_factory=dict)
    tables: dict[str, TableRule] = field(default_factory=dict)
    never_writable: list[str] = field(default_factory=list)
    allow_undeclared: bool = False

    @property
    def referenced_tables(self) -> set[str]:
        """Every table the file mentions, including via never_writable.

        never_writable entries must be pulled in even when the role has no
        privilege on that table at all — otherwise there is nothing to check
        against and the assertion would silently pass for the wrong reason.
        """
        out = set(self.tables)
        for target in self.never_writable:
            parts = target.split(".")
            if len(parts) >= 3:
                out.add(".".join(parts[:2]))
        return out


@dataclass
class PolicyFile:
    version: int
    schemas: tuple[str, ...]
    roles: dict[str, RoleRule]
    path: str = "<memory>"


def loads(text: str, path: str = "<memory>") -> PolicyFile:
    data = _parse(text)
    return _build(data, path)


def load(path: str | pathlib.Path) -> PolicyFile:
    p = pathlib.Path(path)
    if not p.exists():
        raise PolicyError(f"no policy file at {p}")
    return loads(p.read_text(), str(p))


def _parse(text: str) -> dict:
    try:
        import yaml  # type: ignore

        return yaml.safe_load(text) or {}
    except ImportError:
        pass
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(
            "cannot parse the policy file. Install pyyaml for YAML support, "
            f"or write it as JSON ({exc})"
        ) from exc


def _build(data: dict, path: str) -> PolicyFile:
    if not isinstance(data, dict):
        raise PolicyError("the policy file must be a mapping at the top level")

    version = data.get("version", 1)
    if version != 1:
        raise PolicyError(f"unsupported policy version {version!r} (this build knows 1)")

    schemas = tuple(data.get("schemas") or ("public",))
    raw_roles = data.get("roles")
    if not isinstance(raw_roles, dict) or not raw_roles:
        raise PolicyError("the policy file needs at least one entry under `roles:`")

    roles: dict[str, RoleRule] = {}
    for name, body in raw_roles.items():
        body = body or {}
        if not isinstance(body, dict):
            raise PolicyError(f"role {name!r} must be a mapping")

        attrs = body.get("attributes") or {}
        for k, v in attrs.items():
            if not isinstance(v, bool):
                raise PolicyError(
                    f"role {name!r} attribute {k!r} must be true or false, got {v!r}"
                )

        tables: dict[str, TableRule] = {}
        for qname, rules in (body.get("tables") or {}).items():
            if "." not in qname:
                raise PolicyError(
                    f"table {qname!r} under role {name!r} must be schema-qualified "
                    "(e.g. public.tm_tasks)"
                )
            rules = rules or {}
            if not isinstance(rules, dict):
                raise PolicyError(f"table {qname!r} under role {name!r} must be a mapping")
            verbs: dict[str, bool | list[str]] = {}
            for verb, value in rules.items():
                v = verb.lower()
                if v not in VERBS:
                    raise PolicyError(
                        f"unknown verb {verb!r} on {qname} (role {name}); "
                        f"expected one of {', '.join(VERBS)}"
                    )
                if isinstance(value, bool):
                    verbs[v] = value
                elif isinstance(value, list):
                    if v not in ("insert", "update"):
                        raise PolicyError(
                            f"{verb} on {qname} takes true/false, not a column list — "
                            "only insert and update are column-grantable in Postgres"
                        )
                    if not all(isinstance(c, str) for c in value):
                        raise PolicyError(f"column list for {verb} on {qname} must be strings")
                    verbs[v] = sorted(value)
                else:
                    raise PolicyError(
                        f"{verb} on {qname} must be true, false, or a list of columns"
                    )
            tables[qname] = TableRule(qname=qname, verbs=verbs)

        never = body.get("never_writable") or []
        if not isinstance(never, list):
            raise PolicyError(f"never_writable for {name!r} must be a list")
        for target in never:
            if not isinstance(target, str) or target.count(".") < 2:
                raise PolicyError(
                    f"never_writable entry {target!r} must be schema.table.column"
                )

        roles[name] = RoleRule(
            name=name,
            description=body.get("description", "") or "",
            attributes={k: bool(v) for k, v in attrs.items()},
            tables=tables,
            never_writable=list(never),
            allow_undeclared=bool(body.get("allow_undeclared", False)),
        )

    return PolicyFile(version=version, schemas=schemas, roles=roles, path=path)
