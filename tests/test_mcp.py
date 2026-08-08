"""MCP wire-protocol tests against a fake backend — no database, no network.

These exist because the two ways a stdio MCP server fails are both silent:
answering a notification, and writing something that is not JSON-RPC to stdout.
Neither shows up as an exception; both show up as a client that mysteriously
hangs or reports a protocol error with no useful location.
"""

from __future__ import annotations

import io
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from grantguard.mcp_server import Server, serve  # noqa: E402

# One table, one role, enough rows to answer every tool.
ROWS = {
    "pg_roles": [
        {
            "name": "agent",
            "superuser": False,
            "bypassrls": False,
            "inherit": False,
            "can_login": False,
            "member_of": "{}",
        }
    ],
}


class FakeBackend:
    """Answers the handful of query shapes introspect.py sends."""

    def __init__(self):
        self.queries: list[str] = []

    def run(self, query: str):
        self.queries.append(query)
        q = " ".join(query.split())
        # Order matters, and the discriminators have to be specific. The policy
        # query contains `from pg_roles ro` in a subselect, so a loose
        # `"from pg_roles r" in q` matches it and returns role rows to a caller
        # expecting policy rows — which surfaces as KeyError('roles') three
        # frames away. Match the most specific shape first.
        if "from pg_policy" in q:
            return [
                {
                    "schema": "public",
                    "tbl": "tasks",
                    "name": "own_rows",
                    "cmd": "*",
                    "roles": "{agent}",
                    "using_expr": "true",
                    "check_expr": "true",
                }
            ]
        if "from pg_roles r " in q or "from pg_roles r\n" in q or q.endswith("from pg_roles r"):
            return list(ROWS["pg_roles"])
        if "cross join (values ('SELECT', true)" in q:
            return [
                {
                    "schema": "public",
                    "tbl": "tasks",
                    "verb": "UPDATE",
                    "table_level": False,
                    "any_column": True,
                },
                {
                    "schema": "public",
                    "tbl": "tasks",
                    "verb": "SELECT",
                    "table_level": True,
                    "any_column": True,
                },
            ]
        if "has_column_privilege" in q and "a.attname as col" in q:
            return [
                {"schema": "public", "tbl": "tasks", "col": "status", "verb": "UPDATE"},
            ]
        if "relrowsecurity" in q:
            return [
                {
                    "schema": "public",
                    "tbl": "tasks",
                    "owner": "postgres",
                    "rls_enabled": True,
                    "rls_forced": False,
                    "cols": "{id,status,due_date}",
                    "trgs": "{}",
                }
            ]
        return []

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


def server() -> Server:
    return Server(lambda: FakeBackend())


def roundtrip(messages) -> list[dict]:
    out = io.StringIO()
    stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    serve(server(), stdin=stdin, stdout=out)
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
}


def test_initialize_advertises_tools():
    (resp,) = roundtrip([INIT])
    assert resp["id"] == 1
    assert resp["result"]["serverInfo"]["name"] == "grantguard"
    assert "tools" in resp["result"]["capabilities"]


def test_a_notification_gets_no_response_at_all():
    """Answering this is the classic handshake bug: strict clients reject an
    unsolicited response and the session dies with nothing useful logged."""
    out = roundtrip([INIT, {"jsonrpc": "2.0", "method": "notifications/initialized"}])
    assert len(out) == 1 and out[0]["id"] == 1


def test_every_tool_declares_a_schema_and_a_real_description():
    (resp,) = roundtrip([{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}])
    tools = resp["result"]["tools"]
    assert {t["name"] for t in tools} == {
        "describe_role",
        "explain_write",
        "check_policy",
        "list_roles",
    }
    for t in tools:
        assert t["inputSchema"]["type"] == "object"
        # A one-word description is how a model picks the wrong tool.
        assert len(t["description"]) > 80


def test_tool_result_carries_both_text_and_structured_content():
    (resp,) = roundtrip(
        [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "describe_role", "arguments": {"role": "agent"}},
            }
        ]
    )
    r = resp["result"]
    assert r["isError"] is False
    assert r["content"][0]["type"] == "text"
    assert r["structuredContent"]["role"] == "agent"
    # the fake grants UPDATE on one column only
    grants = r["structuredContent"]["tables"]["public.tasks"]["grants"]
    assert grants["UPDATE"]["writable_columns"] == ["status"]
    assert grants["UPDATE"]["table_wide"] is False


def test_explain_write_separates_reachable_from_unreachable():
    msgs = [
        {
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {
                "name": "explain_write",
                "arguments": {"role": "agent", "table": "public.tasks", "column": col},
            },
        }
        for i, col in ((1, "status"), (2, "due_date"))
    ]
    a, b = roundtrip(msgs)
    assert a["result"]["structuredContent"]["writable"] is True
    assert b["result"]["structuredContent"]["writable"] is False
    assert "no INSERT or UPDATE privilege" in b["result"]["structuredContent"]["reason"]


def test_unqualified_table_is_a_tool_error_not_a_protocol_error():
    """The model should see the mistake and retry, not have the transport fault."""
    (resp,) = roundtrip(
        [
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "explain_write",
                    "arguments": {"role": "agent", "table": "tasks", "column": "x"},
                },
            }
        ]
    )
    assert "error" not in resp
    assert resp["result"]["isError"] is True
    assert "schema-qualified" in resp["result"]["content"][0]["text"]


def test_unknown_tool_is_a_protocol_error():
    (resp,) = roundtrip(
        [
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "drop_everything", "arguments": {}},
            }
        ]
    )
    assert resp["error"]["code"] == -32601


def test_unknown_method_is_reported_not_ignored():
    (resp,) = roundtrip([{"jsonrpc": "2.0", "id": 6, "method": "resources/list"}])
    assert resp["error"]["code"] == -32601


def test_malformed_json_does_not_kill_the_session():
    out = io.StringIO()
    stdin = io.StringIO("{not json\n" + json.dumps(INIT) + "\n")
    serve(server(), stdin=stdin, stdout=out)
    lines = [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["id"] == 1  # still served the next message


def test_check_policy_inline_returns_findings():
    text = """
version: 1
roles:
  agent:
    tables:
      public.tasks:
        select: true
        update: [status]
    never_writable:
      - public.tasks.due_date
"""
    (resp,) = roundtrip(
        [
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "check_policy", "arguments": {"policy_text": text}},
            }
        ]
    )
    sc = resp["result"]["structuredContent"]
    assert sc["clean"] is True and sc["finding_count"] == 0


def test_check_policy_flags_a_forbidden_column_that_is_reachable():
    text = """
version: 1
roles:
  agent:
    tables:
      public.tasks:
        select: true
        update: [status]
    never_writable:
      - public.tasks.status
"""
    (resp,) = roundtrip(
        [
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "check_policy", "arguments": {"policy_text": text}},
            }
        ]
    )
    sc = resp["result"]["structuredContent"]
    assert sc["clean"] is False
    assert sc["worst_severity"] == "critical"
    assert any(f["code"] == "NEVER_WRITABLE" for f in sc["findings"]["agent"])


def test_every_stdout_line_is_valid_jsonrpc():
    """Anything else on stdout corrupts the stream for the client."""
    out = io.StringIO()
    stdin = io.StringIO(
        json.dumps(INIT) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}) + "\n"
    )
    serve(server(), stdin=stdin, stdout=out)
    for line in out.getvalue().splitlines():
        if not line.strip():
            continue
        msg = json.loads(line)
        assert msg["jsonrpc"] == "2.0"
        assert "id" in msg
        assert ("result" in msg) ^ ("error" in msg)


def test_backend_is_only_touched_when_a_tool_runs():
    """initialize and tools/list must not open a connection — a client that only
    lists tools should not fail because a database is unreachable."""
    opened = []

    def make():
        opened.append(1)
        return FakeBackend()

    out = io.StringIO()
    stdin = io.StringIO(
        json.dumps(INIT) + "\n" + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
    )
    serve(Server(make), stdin=stdin, stdout=out)
    assert opened == []
