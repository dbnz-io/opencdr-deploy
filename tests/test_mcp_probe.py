"""Synthetic wire tests. No child processes, network, AWS sessions or existing user settings."""

import asyncio
import json
import sys
from unittest.mock import AsyncMock

import pytest

from opencdr_deploy import mcp_probe
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.guided_install import private_write

OWNER = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "dev"}
PRIVATE = "DO_NOT_ECHO_DIAGNOSTICS"
AGENT = {"agent": {"agent_id": "one", "name": PRIVATE}}
PROFILES = {
    "observer": None,
    "triage": "detection_handling_update",
    "operator": "rules_upsert",
    "responder": "ir_actions_rollback",
    "administrator": "detection_backfill_update",
}


def _tool(name, readonly=True):
    return {
        "name": "opencdr_" + name,
        "annotations": {"readOnlyHint": readonly, "destructiveHint": not readonly},
    }


class Wire:
    """Minimal line transport for MCP 0.3/0.4 initialize, discovery and typed calls."""

    def __init__(self, fleet, profile):
        self.stdin = self.stdout = self
        self.returncode = None
        self.closed = False
        self.waited = False
        self.frames = []
        self.tools = [_tool("status")]
        for level, marker in PROFILES.items():
            if marker:
                self.tools.append(_tool(marker, False))
            if level == profile:
                break
        self.report = {
            "capabilities": {"iam_management": True},
            "deployment": OWNER,
            "private": PRIVATE,
        }
        if fleet:
            self.tools.extend([_tool("fleet_status"), _tool("fleet_agents_list")])
            self.report.update(
                product="OpenCDR Fleet Manager", fleet_contract_version="1.0.0", version="0.9.0"
            )
        else:
            self.report.update(
                product="OpenCDR Core",
                management_contract_version="2.1.0",
                status="ok",
                management_api={"auth_mode": profile},
                core_version="1.4.0",
            )
        self.pages = [{"items": [], "next_token": None}]
        self.status_result = {"structuredContent": self.report, "isError": False}

    def write(self, data):
        self.frames.append(json.loads(data))

    async def drain(self):
        pass

    async def readline(self):
        frame = self.frames[-1]
        if frame["method"] == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "opencdr"},
                "capabilities": {"tools": {}},
            }
        elif frame["method"] == "tools/list":
            result = {"tools": self.tools}
        elif frame["method"] == "tools/call":
            name = frame["params"]["name"]
            if name == "opencdr_fleet_agents_list":
                result = {"structuredContent": self.pages.pop(0)}
            elif name in {"opencdr_status", "opencdr_fleet_status"}:
                result = self.status_result
            else:
                pytest.fail("Unexpected MCP tool")
        else:
            pytest.fail("Unexpected request")
        return json.dumps({"jsonrpc": "2.0", "id": frame["id"], "result": result}).encode() + b"\n"

    def close(self):
        self.closed = True

    def kill(self):
        self.returncode = -9

    async def wait(self):
        self.waited = True
        return self.returncode


@pytest.fixture
def setup(monkeypatch, tmp_path):
    for key in (
        "OPENCDR_API_KEY",
        "OPENCDR_CORE_NAME",
        "OPENCDR_FLEET_NAME",
        "OPENCDR_FLEET_URL",
        "PYTHONPATH",
        "PYTHONHOME",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
    ):
        monkeypatch.setenv(key, PRIVATE)
    monkeypatch.setenv("HOME", str(tmp_path))

    def create(mode="core", profile="observer"):
        conn = {
            "url": "https://example.execute-api.us-east-1.amazonaws.com/dev",
            "aws_profile": "member",
            "access": profile,
        }
        expected = {"auth_mode": "iam", "mode": mode}
        env = {"OPENCDR_CONNECTION_MODE": mode, "OPENCDR_MCP_PROFILE": profile}
        if mode == "fleet":
            conn.update(security_account_id=OWNER["account_id"], region="us-east-1", stage="dev")
            expected["fleet"] = conn
            env.update(
                {
                    "OPENCDR_FLEET_URL": conn["url"],
                    "OPENCDR_FLEET_ACCOUNT_ID": conn["security_account_id"],
                    "OPENCDR_FLEET_REGION": "us-east-1",
                    "OPENCDR_FLEET_STAGE": "dev",
                    "OPENCDR_FLEET_ACCESS": profile,
                    "OPENCDR_FLEET_AWS_PROFILE": "member",
                }
            )
        else:
            expected.update(conn, deployment=OWNER)
        path = private_write(tmp_path / "connection.json", expected)
        env["OPENCDR_CONFIG_FILE"] = str(path)
        spec = {"command": sys.executable, "args": ["-I", "-m", "opencdr_mcp"], "env": env}
        process = Wire(mode == "fleet", profile)
        start = AsyncMock(return_value=process)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", start)
        return spec, expected, process, start, path

    return create


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("mode", ["core", "fleet"])
def test_initialize_discover_and_verify_without_environment_leaks(setup, mode, profile):
    spec, expected, process, start, _ = setup(mode, profile)
    result = mcp_probe.probe(spec, expected)
    assert result["profile"] == profile and result["tool_count"] == len(process.tools)
    calls = [f["params"] for f in process.frames if f["method"] == "tools/call"]
    if mode == "fleet":
        assert calls == [
            {"name": "opencdr_fleet_status", "arguments": {}},
            {"name": "opencdr_fleet_agents_list", "arguments": {"limit": 50}},
        ]
        assert result["agent_count"] == 0 and result["version"] == "0.9.0"
    else:
        assert calls == [{"name": "opencdr_status", "arguments": {}}]
        assert "agent_count" not in result and result["version"] == "1.4.0"
    assert PRIVATE not in json.dumps(result)
    assert [f["method"] for f in process.frames[:3]] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
    assert "id" not in process.frames[1]
    assert start.call_args.args == (sys.executable, "-I", "-m", "opencdr_mcp")
    options = start.call_args.kwargs
    assert options["stderr"] == asyncio.subprocess.DEVNULL
    assert PRIVATE not in options["env"].values()
    assert spec["env"].items() <= options["env"].items()
    assert process.closed and process.waited


def test_multiple_pages_and_text_result(setup):
    spec, expected, process, _, _ = setup("fleet")
    process.status_result = {"content": [{"type": "text", "text": json.dumps(process.report)}]}
    process.pages = [
        {"items": [AGENT], "next_token": "cursor+/="},
        {"items": [{"agent": {"agent_id": "two"}}], "next_token": None},
    ]
    result = mcp_probe.probe(spec, expected)
    assert result["agent_count"] == 2
    assert process.frames[-1]["params"]["arguments"] == {"limit": 50, "next_token": "cursor+/="}
    assert PRIVATE not in json.dumps(result)


@pytest.mark.parametrize(
    "last",
    [
        {"items": [AGENT], "next_token": None},
        {"items": [], "next_token": "previous"},
        {"items": [{"agent": {}}], "next_token": None},
        {"items": []},
        {"message": PRIVATE},
        {"items": [], "next_token": None, "deployment": {**OWNER, "stage": "other"}},
    ],
)
def test_partial_or_malformed_inventory_is_unknown(setup, last):
    spec, expected, process, _, _ = setup("fleet")
    process.pages = [{"items": [AGENT], "next_token": "previous"}, last]
    assert mcp_probe.probe(spec, expected)["agent_count"] is None


def test_inventory_unsupported_does_not_turn_into_zero(setup):
    spec, expected, process, _, _ = setup("fleet")
    process.tools.pop()
    assert mcp_probe.probe(spec, expected)["agent_count"] is None
    assert process.frames[-1]["params"]["name"] == "opencdr_fleet_status"


@pytest.mark.parametrize(
    "field",
    [
        "command",
        "args",
        "ambient",
        "fleet_override",
        "partial",
        "access",
        "stale",
        "mode",
        "unsafe",
    ],
)
def test_wrong_launch_details_never_start_a_process(setup, field):
    spec, expected, _, start, path = setup("fleet")
    if field == "command":
        spec["command"] = "/elsewhere/python"
    elif field == "args":
        spec["args"] = ["-c", PRIVATE]
    elif field == "ambient":
        spec["env"]["PYTHONPATH"] = PRIVATE
    elif field == "fleet_override":
        spec["env"]["OPENCDR_FLEET_URL"] = PRIVATE
    elif field == "partial":
        del spec["env"]["OPENCDR_FLEET_REGION"]
    elif field == "access":
        spec["env"]["OPENCDR_MCP_PROFILE"] = "administrator"
    elif field == "mode":
        spec["env"]["OPENCDR_CONNECTION_MODE"] = "core"
    elif field == "stale":
        path.write_text("{}")
    else:
        path.chmod(0o644)
    with pytest.raises(FleetManagerError, match="connection") as error:
        mcp_probe.probe(spec, expected)
    assert PRIVATE not in str(error.value)
    start.assert_not_called()


@pytest.mark.parametrize("problem", ["wrong_mode", "elevated", "duplicate", "mutable_status"])
def test_reject_unexpected_profile_or_tool_before_calls(setup, problem):
    spec, expected, process, _, _ = setup()
    if problem == "wrong_mode":
        process.tools.append(_tool("fleet_status"))
    elif problem == "elevated":
        process.tools.append(_tool("rules_delete", False))
    elif problem == "duplicate":
        process.tools.append(_tool("status"))
    else:
        process.tools[0] = _tool("status", False)
    with pytest.raises(FleetManagerError, match="profile"):
        mcp_probe.probe(spec, expected)
    assert process.frames[-1]["method"] == "tools/list"
    assert process.waited


@pytest.mark.parametrize(
    "override",
    [{"deployment": {**OWNER, key: "other"}} for key in OWNER]
    + [{"product": "other"}, {"fleet_contract_version": "2.0.0"}, {"capabilities": {}}],
)
def test_reject_wrong_fleet_or_contract_before_inventory(setup, override):
    spec, expected, process, _, _ = setup("fleet")
    process.report.update(override)
    with pytest.raises(FleetManagerError, match="deployment"):
        mcp_probe.probe(spec, expected)
    assert process.frames[-1]["params"]["name"] == "opencdr_fleet_status"


@pytest.mark.parametrize(
    "problem, message",
    [
        ("signin", "AWS sign-in"),
        ("version", "version"),
        ("role", "deployment"),
        ("schema", "deployment"),
        ("timeout", "timed out"),
        ("invalid", "installation"),
    ],
)
def test_redacted_failures_always_close_child(setup, monkeypatch, capsys, problem, message):
    spec, expected, process, _, _ = setup()
    if problem == "signin":
        process.status_result = {"isError": True, "content": [{"type": "text", "text": PRIVATE}]}
    elif problem == "version":
        process.report["core_version"] = PRIVATE
    elif problem == "role":
        process.report["management_api"]["auth_mode"] = "administrator"
    elif problem == "schema":
        process.report["management_contract_version"] = "1.0.0"
    elif problem == "timeout":
        monkeypatch.setattr(mcp_probe, "_TIMEOUT", 0.03)
        process.readline = lambda: asyncio.sleep(60)
    else:
        process.readline = AsyncMock(return_value=b'{"jsonrpc":"2.0","id":2,"result":{}}\n')
    with pytest.raises(FleetManagerError, match=message) as error:
        mcp_probe.probe(spec, expected)
    out = capsys.readouterr()
    assert PRIVATE not in str(error.value) + out.out + out.err
    assert process.closed and process.waited


@pytest.mark.parametrize(
    "profile, extra",
    [
        ("observer", _tool("notifications_list")),
        ("triage", _tool("rules_validate")),
        ("operator", _tool("ir_roles_upsert", False)),
        ("responder", _tool("fleet_agent_register", False)),
        ("administrator", _tool("unreviewed_write", False)),
    ],
)
def test_reject_elevated_capabilities_even_if_role_markers_match(setup, profile, extra):
    spec, expected, process, _, _ = setup("fleet", profile)
    process.tools.append(extra)
    with pytest.raises(FleetManagerError, match="profile"):
        mcp_probe.probe(spec, expected)
    assert process.frames[-1]["method"] == "tools/list"


def test_changed_connection_during_probe_invalidates_result(setup):
    spec, expected, process, _, path = setup()
    read = process.readline

    async def changed():
        path.write_text("{}")
        return await read()

    process.readline = changed
    with pytest.raises(FleetManagerError, match="connection"):
        mcp_probe.probe(spec, expected)
    assert process.waited
