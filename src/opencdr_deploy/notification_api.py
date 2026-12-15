"""Notification settings and receipts. Keep URLs and tokens out of durable CLI state."""

import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import detection_packages
from . import guided_install as guide
from .detection_activation import digest
from .fleet_api import FleetManagerError, agent_id

CHANNELS = {
    "slack": "Slack",
    "discord": "Discord",
    "email": "Email via Amazon SNS",
    "securityhub": "AWS Security Hub",
    "jira": "Jira Cloud",
    "webhook": "Custom HTTPS webhook",
}
LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
INVALID = "The notification service returned an unexpected result. Check the original request."
UNKNOWN = "The result is unknown. Keep this request and run ocdr notifications resume."
ID = r"[0-9a-f]{32}"
STATES = {"accepted", "unknown", "failed", "pending", "skipped", "sending"}
require = guide.require


class Rejected(FleetManagerError):
    """The service explicitly refused the request."""


class ReadUnavailable(FleetManagerError):
    """A read did not return a service result."""


def _deployment(target):
    return {"account_id": target.account, "home_region": target.region, "stage": target.stage}


def _request(target, api, path, body=None):
    method = "GET" if body is None else "POST"
    if target.mode == "fleet":
        path = "/v1" + path
    try:
        code, result = api.request(method, path, body)
    except (KeyboardInterrupt, EOFError, Exception) as err:
        if body is None:
            raise ReadUnavailable(
                "Could not read notification status. Check your AWS session."
            ) from None
        raise FleetManagerError(UNKNOWN) from err
    if body is None and code >= 500:
        raise ReadUnavailable(
            "Notification status is unavailable. Check the service and AWS access."
        )
    if code in {400, 401, 403, 404, 409, 422, 428}:
        product = "Fleet Manager" if target.mode == "fleet" else "Core"
        reason = result.get("error_code", result.get("code")) if isinstance(result, dict) else None
        message = (
            {
                "notification_collection_disabled": "Enable Fleet detection collection first.",
                "notification_agent_unavailable": "Check that selected IAM agents are enabled.",
                "notification_explicit_agents_required": "Select individual IAM agents.",
                "notification_stack_mismatch": "Check the original Fleet stack with its owner.",
                "notification_scope_too_large": "Limit the old and new scope to 90 agents total.",
                "notification_direct_administrator_required": "Select a direct IAM administrator.",
                "notification_review_expired_or_changed": "Review changed or expired.",
                "notification_destination_changed": "Check the current destination.",
                "notification_revision_conflict": "Run ocdr notifications list.",
                "notification_legacy_channel": "Check this existing route with its owner.",
                "notification_legacy_webhook_migration_required": "Migrate the existing webhook.",
                "notification_global_disabled": "Check disabled Core alerts with its owner.",
                "notification_review_expired": "Review expired. Check the original request.",
                "notification_review_unavailable": "Check the policy and review grant.",
            }.get(reason)
            if isinstance(reason, str)
            else None
        )
        errors = {
            400: "Check the destination, supported channels and account selection.",
            401: "Renew your AWS session and check the selected account.",
            403: "Check administrator access and the owner's approval policy.",
            404: (
                f"This {product} did not expose notification management. "
                "Check the installed version and administrator access."
                if path.endswith("/notifications")
                else "This request or review is unavailable."
            ),
            409: "The configuration or review changed. Check ocdr notifications list.",
            422: "The destination could not be validated. Check its settings.",
            428: "This change requires an owner review. Check the approval policy.",
        }
        raise Rejected(f"{product} declined the request (HTTP {code}). {message or errors[code]}")
    require(
        code == 200
        and isinstance(result, dict)
        and result.get("deployment") == _deployment(target),
        INVALID if body is None else UNKNOWN,
    )
    return result


def _scope(ids):
    require(
        isinstance(ids, list)
        and ids
        and (ids == ["*"] or (all(agent_id(x) for x in ids) and len(set(ids)) == len(ids))),
        INVALID,
    )
    return ids


def _levels(levels):
    require(
        isinstance(levels, list)
        and levels
        and all(i in LEVELS for i in levels)
        and len(set(levels)) == len(levels),
        INVALID,
    )
    return [level for level in LEVELS if level in levels]


def inventory(target, api):
    """Whitelist every output field, including in JSON mode."""
    data = _request(target, api, "/notifications")
    rev, supported = data.get("revision"), data.get("supported")
    require(
        type(data.get("version")) is int
        and data["version"] == 1
        and type(rev) is int
        and rev >= 0
        and isinstance(supported, list)
        and supported
        and all(isinstance(ch, str) and ch in CHANNELS for ch in supported)
        and len(set(supported)) == len(supported)
        and isinstance(data.get("channels"), list),
        INVALID,
    )
    result = {
        "deployment": _deployment(target),
        "mode": target.mode,
        "revision": rev,
        "supported": supported,
        "channels": {},
    }
    if target.mode == "core":
        require(
            data.get("review_setup")
            in {"empty", "configured", "notification-only", "package-only", "blocked"},
            INVALID,
        )
        result["review_setup"] = data["review_setup"]
        # Earlier v1 runtimes omit the preflight hints. The write remains authoritative.
        for field in ("global_enable_blocked", "legacy_webhook_migration_required"):
            blocked = data.get(field, False)
            require(type(blocked) is bool, INVALID)
            result[field] = blocked
        result["notifications_enabled"] = data.get("notifications_enabled") is True
        result["custom_routing"] = data.get("custom_routing") is True
        result["legacy_channels"] = [k for k in CHANNELS if k in data.get("legacy_channels", [])]
    else:
        require(type(data.get("owner_review_required")) is bool, INVALID)
        result["owner_review_required"] = data["owner_review_required"]
        require(type(data.get("collection_enabled")) is bool, INVALID)
        result["collection_enabled"] = data["collection_enabled"]
    for row in data["channels"]:
        require(
            isinstance(row, dict)
            and row.get("channel") in supported
            and row["channel"] not in result["channels"],
            INVALID,
        )
        item = {"severities": _levels(row["severities"])}
        if target.mode == "core":
            item["enabled"] = row.get("enabled") is True
        if target.mode == "fleet":
            item["agents"] = _scope(row.get("agents"))
        for field in ("last_test", "last_delivery"):
            receipt = row.get(field)
            if isinstance(receipt, dict) and receipt.get("state") in STATES:
                item[field] = {"state": receipt["state"]}
                if guide.matches(ID, receipt.get("request_id")):
                    item[field]["request_id"] = receipt["request_id"]
        result["channels"][row["channel"]] = item
    change = data.get("last_change")
    if (
        isinstance(change, dict)
        and guide.matches(ID, change.get("request_id"))
        and change.get("channel") in CHANNELS
        and change.get("action") in ("setup", "remove")
    ):
        result["last_change"] = {key: change[key] for key in ("channel", "action", "request_id")}
    return result


def _record_path(registry, target, channel):
    require(channel in CHANNELS, INVALID)
    path = Path(registry)
    key = digest([target.mode, _deployment(target)])[:24]
    return path.with_name(f"{path.name}.notifications-{key}-{channel}.json")


def pending(registry, target, channel):
    path = _record_path(registry, target, channel)
    try:
        data = guide.read_json(path, private=True)
    except FileNotFoundError:
        return None
    require(
        data.get("deployment") == _deployment(target)
        and data.get("mode") == target.mode
        and data.get("channel") == channel
        and data.get("action") in {"setup", "remove", "test"}
        and guide.matches(ID, data.get("request_id"))
        and type(data.get("expected_rev")) is int,
        INVALID,
    )
    if "approval_id" in data:
        require(guide.matches(ID, data["approval_id"]), INVALID)
    if data["action"] == "setup":
        _levels(data["severities"])
        if target.mode == "fleet":
            _scope(data["agents"])
    return data


def _save_review(path, record):
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex)
    guide.private_write(temporary, record)
    os.replace(temporary, path)


@contextmanager
def _lock(registry, target, channel):
    import fcntl

    path = _record_path(registry, target, channel)
    lock = path.with_name(path.name + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FleetManagerError("Another terminal is managing this destination.") from None
        yield path
    finally:
        os.close(fd)


def _body(record, config):
    body = {
        k: record[k]
        for k in ("expected_rev", "channel", "request_id", "agents", "severities", "bootstrap")
        if k in record
    }
    if record["action"] == "setup":
        body["config"] = config
    return body


def _matches(data, record):
    require(data["revision"] == record["expected_rev"] + 1, UNKNOWN)
    row = data["channels"].get(record["channel"])
    if record["action"] == "remove":
        require(row is None, UNKNOWN)
    else:
        require(
            row
            and row.get("enabled", True)
            and data.get("notifications_enabled", True)
            and set(row["severities"]) == set(record["severities"])
            and set(row.get("agents", [])) == set(record.get("agents", [])),
            UNKNOWN,
        )


def _review_read(target, api, path):
    try:
        return _request(target, api, path)
    except (Rejected, ReadUnavailable):
        # Expired grants can hide the original review. This proves no outcome.
        return None


def _review(target, api, record):
    key = record["approval_id"]
    result = _review_read(target, api, "/reviews/" + key)
    if result is None:
        return None
    review = result["review"]
    require(
        review["approval_id"] == key
        and type(review["rev"]) is int
        and review["state"]
        in {"pending", "approved", "rejected", "withdrawn", "expired", "executed", "succeeded"},
        INVALID,
    )
    if target.mode == "core":
        binding = result["binding"]
        plan = binding["plan"]
        material = binding["material"]
        owner = detection_packages.owner(_deployment(target))
        content = material["content"]
        require(
            review["binding_sha256"] == digest(binding)
            and review["owner"] == binding["owner"] == owner
            and review["proposer"] == binding["proposer"] == record["actor"]
            and review["expires_at"] == binding["expires_at"]
            and plan["operation"] == "configuration.write"
            and plan["response_required"] is False
            and len(plan["targets"]) == 1
            and plan["targets"][0]["target_id"] == owner
            and plan["content_sha256"] == digest(content) == record["content_sha256"]
            and plan["dependencies_sha256"] == digest(material["dependencies"])
            and content["kind"] == "configuration.write"
            and len(content["changes"]) == 1,
            INVALID,
        )
        change = content["changes"][0]
        require(
            change["resource"] == "settings"
            and change["id"] == "global"
            and change["action"] == "put"
            and change["expected_rev"] == record["expected_rev"],
            INVALID,
        )
        channels = change["document"]["channels"]
        channel = record["channel"]
        if record["action"] == "setup":
            ref = f"ssm:/opencdr-{target.stage}/settings/global/notifications/{channel}/"
            require(
                channels[channel]
                == {
                    "enabled": True,
                    "severities": record["severities"],
                    "destination_ref": ref + record["config_digest"],
                }
                and change["document"]["notifications_enabled"] is True,
                INVALID,
            )
        else:
            require(channel not in channels, INVALID)
    return review


def _current(review, record, revision):
    # GET can still report pending or approved after the review's deadline.
    return (
        type(review.get("expires_at")) is int
        and review["expires_at"] > time.time()
        and (revision is None or revision == record["expected_rev"])
    )


def _core_finish(target, api, record, consent, *, revision=None):
    key = record["approval_id"]
    path = "/reviews/" + key
    review = _review(target, api, record)
    if review is None:
        return "unknown"
    if review["state"] in {"withdrawn", "rejected"}:
        return "closed"
    authorized_here = False
    if review["state"] == "pending":
        if not _current(review, record, revision):
            return "unknown"
        if not record["can_self_approve"] or target.actor(api) != record["actor"]:
            return "pending"
        require(
            review["expires_at"] > time.time() + 5,
            "The review expired. Check the Core review inbox.",
        )
        if not consent(
            "Approve this exact change as sole reviewer and apply it?", "Approve and apply"
        ):
            return "pending"
        authorized_here = True
        _request(
            target,
            api,
            path + "/decisions",
            {
                "approve": True,
                "mode": "self_exception",
                "expected_rev": review["rev"],
                "request_id": digest([key, "approve"])[:32],
                "reason": "Approve reviewed notification settings",
            },
        )
        review = _review(target, api, record)
    if review is None:
        return "unknown"
    # The change may have succeeded before expiry. Only an explicit empty
    # execution result on a current approval permits proceeding to apply.
    result = _review_read(target, api, path + "/execution")
    if result is None or "execution" not in result:
        return "unknown"
    receipt = result["execution"]
    if receipt is None:
        if review["state"] != "approved" or not _current(review, record, revision):
            return "unknown"
        require(review["expires_at"] > time.time() + 5, "The original approval expired.")
        if not authorized_here and not consent(
            "Apply this approved change?", "Apply approved change"
        ):
            return "pending"
        _request(
            target,
            api,
            path + "/execute",
            {
                "expected_rev": review["rev"],
                "request_id": digest([key, "execute"])[:32],
                "reason": "Apply reviewed notification settings",
            },
        )
        result = _review_read(target, api, path + "/execution")
        if result is None:
            return "unknown"
        receipt = result.get("execution")
    require(
        receipt
        and receipt["approval_id"] == key
        and receipt["binding_sha256"] == review["binding_sha256"]
        and receipt["state"] == "succeeded"
        and receipt["stored"] is True,
        UNKNOWN,
    )
    data = inventory(target, api)
    if data["revision"] != record["expected_rev"] + 1:
        return "unknown"
    _matches(data, record)
    return "saved" if record["action"] == "setup" else "removed"


def _fleet_apply(target, api, record, body):
    state = "saved" if record["action"] == "setup" else "removed"
    result = _request(
        target,
        api,
        "/notifications/" + record["action"],
        {**body, "approval_id": record["approval_id"]},
    )
    require(
        result.get("state") == state
        and result.get("revision") == record["expected_rev"] + 1
        and result.get("request_id") == record["request_id"]
        and result.get("channel") == record["channel"],
        UNKNOWN,
    )
    _matches(inventory(target, api), record)
    return "cleanup-" + state if result.get("credential_cleanup_pending") else state


def _finish(path, state):
    if state in {
        "removed",
        "saved",
        "cleanup-saved",
        "cleanup-removed",
        "failed",
        "accepted",
        "closed",
        "cancelled",
    }:
        path.unlink()
    return state


def submit(registry, target, api, action, body, consent, *, owner_review=False):
    """Never retry an interrupted change or test. Journal only non-secret fields."""
    channel = body["channel"]
    record = {
        k: body[k]
        for k in ("expected_rev", "channel", "agents", "severities", "bootstrap")
        if k in body
    }
    record.update(
        mode=target.mode, deployment=_deployment(target), action=action, request_id=uuid.uuid4().hex
    )
    with _lock(registry, target, channel) as path:
        require(
            pending(registry, target, channel) is None,
            "Check the earlier request with ocdr notifications resume first.",
        )
        payload = _body(record, body.get("config"))
        if action != "test" and target.mode == "core":
            record["actor"] = target.actor(api)
            if action == "setup":
                record["config_digest"] = digest(body["config"])
        guide.private_write(path, record)
        try:
            if action == "test":
                result = _request(target, api, "/notifications/test", payload)
                require(
                    result.get("state") in {"accepted", "failed", "unknown"}
                    and result.get("request_id") == record["request_id"]
                    and result.get("revision") == record["expected_rev"],
                    UNKNOWN,
                )
                return _finish(path, result["state"])
            if target.mode == "fleet":
                result = _request(
                    target, api, "/notifications/review", {**payload, "action": action}
                )
            else:
                result = _request(target, api, "/notifications/" + action, payload)
        except Rejected:
            path.unlink()
            raise
        require(
            result.get("state") == "pending"
            and guide.matches(ID, result.get("approval_id"))
            and result.get("revision") == record["expected_rev"],
            UNKNOWN,
        )
        record["approval_id"] = result["approval_id"]
        if target.mode == "fleet":
            require(result.get("owner_review_required") is owner_review, UNKNOWN)
            record["owner_review_required"] = owner_review
            _save_review(path, record)
            if owner_review:
                return "pending"
            if not consent("Apply the reviewed Fleet change?", "Apply Fleet change"):
                return _finish(path, "cancelled")
            try:
                return _finish(path, _fleet_apply(target, api, record, payload))
            except Rejected:
                path.unlink()
                raise
        require(
            result.get("actor") == record["actor"]
            and guide.matches(guide.SHA, result.get("content_sha256"))
            and type(result.get("can_self_approve")) is bool
            and record["approval_id"]
            == detection_packages.review_id(
                detection_packages.owner(_deployment(target)), record["actor"], record["request_id"]
            ),
            UNKNOWN,
        )
        record.update(
            content_sha256=result["content_sha256"], can_self_approve=result["can_self_approve"]
        )
        _save_review(path, record)
        return _finish(path, _core_finish(target, api, record, consent))


def reconcile(registry, target, api, original, consent, read_config):
    """Read before acting. A test with a lost response is never sent again."""
    channel = original["channel"]
    with _lock(registry, target, channel) as path:
        record = pending(registry, target, channel)
        require(record and record == original, "The saved request changed. Check its status again.")
        data = inventory(target, api)
        if record["action"] == "test":
            receipt = data["channels"].get(channel, {}).get("last_test", {})
            if receipt.get("request_id") == record["request_id"] and receipt.get("state") in {
                "accepted",
                "failed",
            }:
                return _finish(path, receipt["state"])
            return "unknown"
        if target.mode == "core":
            if "approval_id" not in record:
                return "unknown"
            state = _core_finish(target, api, record, consent, revision=data["revision"])
            return _finish(path, state)
        if data.get("last_change") == {k: record[k] for k in ("action", "channel", "request_id")}:
            _matches(data, record)
            return _finish(path, "removed" if record["action"] == "remove" else "saved")
        if not record.get("owner_review_required"):
            return "unknown"
        review = _review(target, api, record)
        if review is None:
            return "unknown"
        if review["state"] in {"withdrawn", "rejected"}:
            return _finish(path, "closed")
        if not _current(review, record, data["revision"]):
            return "unknown"
        if review["state"] == "pending":
            return "pending"
        if review["state"] != "approved":
            return "unknown"
        if not consent("Apply the original approved Fleet change?", "Apply approved change"):
            return "pending"
        cfg = read_config(target, channel) if record["action"] == "setup" else None
        return _finish(path, _fleet_apply(target, api, record, _body(record, cfg)))


def stop_tracking(registry, target, record):
    """Explicit local-only close after an operator has independently reconciled the outcome."""
    with _lock(registry, target, record["channel"]) as path:
        require(pending(registry, target, record["channel"]) == record, INVALID)
        path.unlink()
