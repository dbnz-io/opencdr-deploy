"""Bounded MCP stdio connection check. Never execute a client-supplied command or a write tool."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
from contextlib import suppress
from pathlib import Path

from . import mcp_runtime
from .fleet_api import FleetManagerError, agent_id, endpoint
from .guided_install import read_pinned_json
from .notification_support import version
from .stackset_deploy import unique_fields

_PROTOCOL = "2025-06-18"
_TIMEOUT = 45
_FRAME = 8_000_000  # FastMCP may include both text and structured copies of large responses.
_CONFIG = "Check the saved private MCP connection, selected access and interpreter."
_START = "Could not start OpenCDR MCP. Check its installation in the selected Python environment."
_TOOLS = "MCP tools do not match the selected profile. Check the MCP version and access settings."
_STATUS = "MCP could not read status. Check AWS sign-in, the selected profile and IAM read access."
_SCOPE = "MCP reported a different deployment or unsupported contract. Review the saved connection."
_VERSION = "MCP could not verify the deployed version. Check the selected deployment and its API."

_FLEET_ENV = {
    "OPENCDR_FLEET_URL": "url",
    "OPENCDR_FLEET_ACCOUNT_ID": "security_account_id",
    "OPENCDR_FLEET_REGION": "region",
    "OPENCDR_FLEET_STAGE": "stage",
    "OPENCDR_FLEET_ACCESS": "access",
    "OPENCDR_FLEET_AWS_PROFILE": "aws_profile",
}
_BASE_ENV = {"OPENCDR_CONFIG_FILE", "OPENCDR_CONNECTION_MODE", "OPENCDR_MCP_PROFILE"}
# MCP 0.3/0.4 add these capabilities cumulatively. The first write at each level
# is a stable discovery marker. A new write requires review before this installer
# will advertise the profile as verified. We never exercise AWS write authority.
_WRITES = {
    "observer": [],
    "triage": ["detection_handling_update", "case_extension_save", "case_mutate"],
    "operator": [
        "rules_upsert",
        "rules_delete",
        "lists_add",
        "lists_remove",
        "lists_replace",
        "lists_delete",
        "library_write",
        "library_quality",
        "review_decide",
        "review_propose",
        "review_cancel",
        "review_execute",
        "routing_drain",
        "routing_activate",
        "case_tuning_draft",
        "rule_releases_apply",
        "integrations_put",
        "integrations_preview",
        "integrations_replay",
        "settings_set",
        "settings_delete",
        "detection_consumer_update",
        "detection_consumer_reconcile",
        "fleet_agent_refresh",
        "fleet_rollout_plan",
        "fleet_rollout_apply",
        "fleet_review_execute",
        "fleet_distribution_plan",
        "fleet_distribution_apply",
        "fleet_distribution_prepare",
        "fleet_distribution_reconcile",
        "fleet_distribution_cancel",
    ],
    "responder": ["ir_actions_rollback", "ir_roles_upsert", "ir_roles_delete"],
    "administrator": [
        "detection_backfill_update",
        "case_integration",
        "detection_recovery_update",
        "detection_consumer_recover",
        "detection_handoff_accept",
        "detection_handoff_plan",
        "fleet_detection_recover",
        "fleet_case_access",
        "fleet_detection_handoff",
        "fleet_detection_reconcile",
        "fleet_agent_update",
        "fleet_agent_disable",
        "fleet_agent_enable",
        "fleet_agent_register",
        "fleet_invoke",
        "fleet_request",
    ],
}
_RESTRICTED_READS = {
    "triage": ["case_routing_preview"],
    "operator": ["rules_validate", "rules_evaluate", "rule_releases_plan", "fleet_rollout_drift"],
    "administrator": [
        "fleet_detection_recovery_context",
        "fleet_detection_handoff_context",
        "notifications_list",
        "notifications_guide",
    ],
}


class StatusUnavailable(FleetManagerError):
    """The read-only service call failed after MCP started and advertised its tools."""


def _launch(spec, expected):
    command, args, options = spec["command"], spec["args"], spec["env"]
    if (
        command not in (sys.executable, str(mcp_runtime.interpreter()))
        or not Path(command).is_absolute()
        or args != ["-I", "-m", "opencdr_mcp"]
    ):
        raise ValueError
    mode = options["OPENCDR_CONNECTION_MODE"]
    profile = options["OPENCDR_MCP_PROFILE"]
    config = Path(options["OPENCDR_CONFIG_FILE"])
    if (
        not config.is_absolute()
        or mode not in ("core", "fleet")
        or mode != expected["mode"]
        or expected["auth_mode"] != "iam"
        or profile not in _WRITES
        or not all(isinstance(v, str) for v in options.values())
    ):
        raise ValueError
    saved, digest = read_pinned_json(config, private=True)
    if saved != expected:
        raise ValueError
    target = expected["fleet"] if mode == "fleet" else expected
    if profile != target["access"] or not target["aws_profile"].strip():
        raise ValueError
    owner = (
        expected["deployment"]
        if mode == "core"
        else {
            "account_id": target["security_account_id"],
            "home_region": target["region"],
            "stage": target["stage"],
        }
    )
    endpoint(target["url"], owner["home_region"], owner["stage"])
    if not re.fullmatch(r"[0-9]{12}", owner["account_id"]):
        raise ValueError
    if set(options) != _BASE_ENV and not (
        mode == "fleet"
        and set(options) == _BASE_ENV | _FLEET_ENV.keys()
        and all(options[key] == target[field] for key, field in _FLEET_ENV.items())
    ):
        raise ValueError
    # Preserve profile and SSO discovery, never ambient keys or OpenCDR/Python overrides.
    inherit = (
        "HOME",
        "PATH",
        "LANG",
        "LC_ALL",
        "AWS_CONFIG_FILE",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_CA_BUNDLE",
    )
    env = {k: os.environ[k] for k in inherit if k in os.environ}
    return [command, *args], {**env, **options}, config, digest, owner


class _Session:
    def __init__(self, process):
        self.process = process
        self.sequence = 0

    async def send(self, method, params, *, notify=False):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.sequence += 1
            message["id"] = self.sequence
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        await self.process.stdin.drain()
        if notify:
            return
        raw = await self.process.stdout.readline()
        if not raw.endswith(b"\n") or len(raw) > _FRAME:
            raise ValueError
        reply = json.loads(raw, object_pairs_hook=unique_fields)
        if (
            reply.get("jsonrpc") != "2.0"
            or type(reply.get("id")) is not int
            or reply["id"] != self.sequence
            or "error" in reply
            or not isinstance(reply.get("result"), dict)
        ):
            raise ValueError
        return reply["result"]

    async def initialize(self):
        result = await self.send(
            "initialize",
            {
                "protocolVersion": _PROTOCOL,
                "clientInfo": {"name": "ocdr", "version": "1"},
                "capabilities": {},
            },
        )
        if (
            result["protocolVersion"] != _PROTOCOL
            or result["serverInfo"]["name"] != "opencdr"
            or not isinstance(result["capabilities"]["tools"], dict)
        ):
            raise ValueError
        await self.send("notifications/initialized", {}, notify=True)

    async def call(self, name, arguments):
        result = await self.send("tools/call", {"name": name, "arguments": arguments})
        if result.get("isError", False) is not False:
            raise ValueError
        body = result.get("structuredContent")
        if body is None:
            [block] = result["content"]
            if block["type"] != "text":
                raise ValueError
            body = json.loads(block["text"], object_pairs_hook=unique_fields)
        if not isinstance(body, dict):
            raise ValueError
        return body


def _tools(result, fleet, profile):
    """Reject partial discovery, unexpected writes and conflicting profile indicators."""
    tools = {}
    if result.get("nextCursor") is not None or not isinstance(result["tools"], list):
        raise ValueError
    allowed, markers, forbidden = set(), set(), set()
    levels = list(_WRITES)
    for level, changes in _WRITES.items():
        if levels.index(level) > levels.index(profile):
            forbidden.update(changes)
            forbidden.update(_RESTRICTED_READS.get(level, []))
        elif changes:
            markers.add(changes[0])
            allowed.update(changes)
    for tool in result["tools"]:
        name = tool["name"]
        action = name.removeprefix("opencdr_")
        read = tool["annotations"]["readOnlyHint"]
        if (
            name in tools
            or not re.fullmatch(r"opencdr_[a-z0-9_]+", name)
            or type(read) is not bool
            or (read and tool["annotations"].get("destructiveHint") is not False)
            or (not fleet and action.startswith("fleet_"))
            or action in forbidden
            or (read and action in allowed)
            or (not read and action not in allowed)
        ):
            raise ValueError
        tools[name] = read
    if any("opencdr_" + key not in tools for key in markers):
        raise ValueError
    status = "opencdr_fleet_status" if fleet else "opencdr_status"
    if tools.get(status) is not True or tools.get("opencdr_fleet_agents_list") is False:
        raise ValueError
    return tools, status


def _identity(report, owner, fleet, profile):
    product = "OpenCDR Fleet Manager" if fleet else "OpenCDR Core"
    contract = "fleet_contract_version" if fleet else "management_contract_version"
    if (
        report.get("product") != product
        or report.get("deployment") != owner
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", report.get(contract, ""))
        or report[contract].split(".")[0] != ("1" if fleet else "2")
        or report.get("capabilities", {}).get("iam_management") is not True
        or (not fleet and report.get("status") != "ok")
        or (not fleet and report.get("management_api", {}).get("auth_mode", profile) != profile)
    ):
        raise FleetManagerError(_SCOPE)
    release = version(report.get("version" if fleet else "core_version"))
    if not release:
        raise FleetManagerError(_VERSION)
    return release


async def _agents(session, owner):
    ids, tokens = set(), set()
    args = {"limit": 50}
    for _ in range(100):
        page = await session.call("opencdr_fleet_agents_list", args)
        items = page["items"]
        if not isinstance(items, list) or len(items) > 50 or page.get("deployment", owner) != owner:
            raise ValueError
        for item in items:
            key = agent_id(item["agent"]["agent_id"])
            if key in ids:
                raise ValueError
            ids.add(key)
        token = page["next_token"]
        if token is None:
            return len(ids)
        if not isinstance(token, str) or not 0 < len(token) <= 4096 or token in tokens:
            raise ValueError
        tokens.add(token)
        args["next_token"] = token
    raise ValueError


async def _check(argv, env, owner):
    fleet = env["OPENCDR_CONNECTION_MODE"] == "fleet"
    profile = env["OPENCDR_MCP_PROFILE"]
    inventory_deadline = asyncio.get_running_loop().time() + _TIMEOUT - 1
    process = await asyncio.create_subprocess_exec(
        *argv,
        env=env,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        limit=_FRAME,
    )
    try:
        session = _Session(process)
        try:
            await session.initialize()
        except Exception:
            raise FleetManagerError(_START) from None
        try:
            tools, status = _tools(await session.send("tools/list", {}), fleet, profile)
        except Exception:
            raise FleetManagerError(_TOOLS) from None
        try:
            report = await session.call(status, {})
        except Exception:
            raise StatusUnavailable(_STATUS) from None
        try:
            release = _identity(report, owner, fleet, profile)
        except (TypeError, ValueError, KeyError, AttributeError):
            raise FleetManagerError(_SCOPE) from None
        result = {"version": release, "tool_count": len(tools), "profile": profile}
        if fleet:
            result["agent_count"] = None
            if "opencdr_fleet_agents_list" in tools:
                # Failure, pagination limits and timeouts must never report a partial count.
                with suppress(Exception):
                    deadline = min(inventory_deadline, asyncio.get_running_loop().time() + 12)
                    async with asyncio.timeout_at(deadline):
                        result["agent_count"] = await _agents(session, owner)
        return result
    finally:
        process.stdin.close()
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
        with suppress(TimeoutError):
            await asyncio.wait_for(process.wait(), timeout=1)


def probe(spec: dict, expected: dict) -> dict:
    """Probe the exact saved connection. Inventory is optional and never inferred."""
    try:
        argv, env, config, digest, owner = _launch(spec, expected)
    except Exception:
        raise FleetManagerError(_CONFIG) from None
    try:
        result = asyncio.run(asyncio.wait_for(_check(argv, env, owner), timeout=_TIMEOUT))
    except FleetManagerError:
        raise
    except TimeoutError:
        raise FleetManagerError("MCP timed out. Check AWS sign-in and retry.") from None
    except Exception:
        raise FleetManagerError(_START) from None
    try:
        read_pinned_json(config, digest, private=True)
    except Exception:
        raise FleetManagerError(_CONFIG) from None
    return result
