"""Two ways to run a read-only query, because not every Postgres is reachable.

A direct connection is the obvious one. The second exists because a managed
Postgres often is not reachable at all from where CI runs — no open port, no
pooler credentials in the runner, sometimes no direct connection offered on the
plan you are on. Supabase exposes a SQL endpoint on its Management API that needs
only a personal access token, so grantguard can audit a project from a laptop or
a GitHub runner with nothing but an environment variable.

Both backends are read-only by construction: `run` refuses anything that is not a
single SELECT/WITH statement. That is not a security boundary — a token that can
run SQL can run anything, and pretending otherwise would be theatre. It is there
so a bug in this tool cannot write to the database it was pointed at.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

# A statement is allowed if it starts with select/with and contains no statement
# separator followed by more SQL. Deliberately strict and deliberately dumb —
# every query in introspect.py is a plain SELECT.
_READ_ONLY = re.compile(r"^\s*(select|with)\b", re.IGNORECASE)
_MULTI = re.compile(r";\s*\S")


class BackendError(RuntimeError):
    pass


def _guard(query: str) -> None:
    if not _READ_ONLY.match(query):
        raise BackendError("grantguard only runs SELECT/WITH statements")
    if _MULTI.search(query):
        raise BackendError("refusing a multi-statement query")


class Backend:
    """Anything that can answer a SELECT with a list of dict rows."""

    def run(self, query: str) -> list[dict]:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - optional
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class DsnBackend(Backend):
    """A direct libpq connection. Needs psycopg (v3) or psycopg2.

    Opened read-only so the session itself refuses writes, which is a real
    boundary rather than the regex above.
    """

    def __init__(self, dsn: str):
        self._conn = self._connect(dsn)

    @staticmethod
    def _connect(dsn: str):
        try:
            import psycopg  # type: ignore

            return psycopg.connect(dsn, autocommit=True)
        except ImportError:
            pass
        try:
            import psycopg2  # type: ignore
            import psycopg2.extras  # type: ignore

            conn = psycopg2.connect(dsn)
            conn.set_session(readonly=True, autocommit=True)
            return conn
        except ImportError as exc:  # pragma: no cover
            raise BackendError(
                "a DSN backend needs psycopg or psycopg2 installed "
                "(pip install 'grantguard[postgres]')"
            ) from exc

    def run(self, query: str) -> list[dict]:
        _guard(query)
        try:  # psycopg3
            from psycopg.rows import dict_row  # type: ignore

            with self._conn.cursor(row_factory=dict_row) as cur:
                cur.execute(query)
                return list(cur.fetchall())
        except ImportError:
            import psycopg2.extras  # type: ignore

            with self._conn.cursor(
                cursor_factory=psycopg2.extras.RealDictCursor
            ) as cur:
                cur.execute(query)
                return [dict(r) for r in cur.fetchall()]

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:  # pragma: no cover
            pass


class SupabaseBackend(Backend):
    """Supabase Management API SQL endpoint. Standard library only.

    Two things about this API that read as an auth failure and are not:

    1. `api.supabase.com` sits behind Cloudflare, which rejects python-urllib's
       default User-Agent with a 403. Send a browser one or every call looks like
       a bad token. This costs people hours; it cost me some.
    2. There is no usage/quota endpoint worth relying on, so do not try to
       pre-flight the token by calling one. Just run the query.
    """

    UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
    API = "https://api.supabase.com"

    def __init__(self, project_ref: str, token: str | None = None):
        self.ref = project_ref
        self.token = token or os.environ.get("SUPABASE_PAT") or ""
        if not self.token:
            raise BackendError(
                "no Supabase token. Pass --pat or set SUPABASE_PAT "
                "(a personal access token, not the anon or service key)"
            )

    def run(self, query: str) -> list[dict]:
        _guard(query)
        url = f"{self.API}/v1/projects/{self.ref}/database/query"
        body = json.dumps({"query": query}).encode()
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "User-Agent": self.UA,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                out = json.loads(resp.read() or b"[]")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:400]
            hint = ""
            if exc.code == 403:
                hint = (
                    " — a 403 here is usually Cloudflare rejecting the "
                    "User-Agent, or a token without access to this project"
                )
            raise BackendError(f"HTTP {exc.code} from Supabase{hint}: {detail}") from exc
        except urllib.error.URLError as exc:  # pragma: no cover
            raise BackendError(f"cannot reach {self.API}: {exc.reason}") from exc
        # The endpoint answers a bare list for a SELECT.
        if isinstance(out, dict):
            if "error" in out:
                raise BackendError(str(out["error"]))
            out = out.get("result", out.get("rows", []))
        return list(out or [])


def from_args(dsn: str | None, project_ref: str | None, pat: str | None) -> Backend:
    """Pick a backend from CLI arguments and the environment."""
    dsn = dsn or os.environ.get("DATABASE_URL")
    project_ref = project_ref or os.environ.get("SUPABASE_PROJECT_REF")
    if dsn:
        return DsnBackend(dsn)
    if project_ref:
        return SupabaseBackend(project_ref, pat)
    raise BackendError(
        "no database. Pass --dsn (or set DATABASE_URL), or --supabase-ref "
        "(or set SUPABASE_PROJECT_REF) with a token in SUPABASE_PAT"
    )
