"""Evidence and optional first activation for Fleet detection collection."""

import time
from argparse import Namespace
from pathlib import Path

from . import guided_fleet_reuse, guided_registration
from . import guided_install as guide
from . import guided_wizard as wizard
from . import regional_install as regional
from .fleet_api import agent_id, endpoint


def _registration(args, config, account):
    """Require the complete registration, including endpoint, for this child plan."""
    core = config["core"]
    accounts = config.get("organization", {}).get("target_account_ids", [core["account_id"]])
    guide.require(account in accounts and guide.matches(r"\d{12}", account), "Unknown member")
    path = guide.companion(args.plan, "member", f"{account}.registration.json")
    review, pin = guide.read_pinned_json(path, private=True)
    body = review["registration"]
    name = agent_id(f"core-{account}-{core['region']}-{core['stage']}")
    expected = {
        "agent_id": name,
        "name": name,
        "account_id": account,
        "region": core["region"],
        "stage": core["stage"],
        "api_url": endpoint(body["api_url"], core["region"], core["stage"]),
        "auth_mode": "iam",
        "allow_writes": False,
        "allow_triage": False,
        "enabled": True,
    }
    guide.require(
        review.get("schema") == guided_registration.SCHEMA
        and guide.matches(guide.SHA, args.plan_sha256)
        and review.get("plan_sha256") == args.plan_sha256
        and guide.encode(body) == guide.encode(expected),
        "The registration differs from this installation",
    )
    claim = guided_registration.claim_file(args, expected)
    if claim.exists() or claim.is_symlink():
        guide.require(
            guide.read_json(claim, private=True) == {"agent_id": name, "registration_sha256": pin},
            "The registration attempt differs from the saved review",
        )
    return expected


def _positive(value):
    return type(value) is int and value > 0


def _revision(agent, expected):
    # Python considers 0 == False. Reject malformed wire types, especially authorization flags.
    guide.require(
        all(type(agent.get(k)) is type(v) and agent[k] == v for k, v in expected.items())
        and _positive(agent.get("rev")),
        "Live registration differs from review",
    )
    return agent["rev"]


def _state(status, name, revision):
    if status.get("agent_id") != name:
        return "unverified"
    if any(
        status.get(field) is not None
        for field in (
            "handoff_intent_id",
            "handoff_pending_request",
            "reconciliation_request_id",
            "reconciliation_pending_request",
        )
    ):
        return "review needed"
    if status.get("receipt_pending") is True:
        return "receipt pending"
    if status.get("receipt_pending") is not False:
        return "unverified"
    if status.get("enabled") is False:
        return "paused"
    if status.get("enabled") is not True:
        return "unverified"
    if status.get("state") in {"not_collected", "catching_up"}:
        return "catching up"
    if status.get("consumer_id") is not None or status.get("delivery_protocol") is not None:
        sequence = status.get("last_sequence")
        acknowledged = status.get("consumer_acknowledged_sequence")
        if (
            status.get("delivery_protocol") != "receipts-v1"
            or not status.get("consumer_id")
            or not _positive(status.get("consumer_rev"))
            or type(sequence) is not int
            or sequence < 0
            or type(acknowledged) is not int
            or sequence != acknowledged
        ):
            return "unverified"
    if status.get("stale") is True and status.get("state") == "ready":
        return "stale"
    interval = status.get("poll_interval_seconds")
    success = status.get("success_ms")
    if (
        status.get("state") == "ready"
        and status.get("registration_current") is True
        and status.get("stale") is False
        and status.get("has_more") is False
        and _positive(status.get("checkpoint_generation"))
        and all(
            _positive(status.get(key)) and status[key] == revision
            for key in ("registration_rev", "verified_registration_rev")
        )
        and _positive(interval)
        and 60 <= interval <= 3600
        and _positive(success)
        and 0 <= time.time() * 1000 - success <= 3 * interval * 1000
        and not status.get("error_code")
    ):
        return "verified"
    return "unverified"


def observe_collection(args, config, account):
    """An unavailable Fleet observation must not invalidate a successful Core install."""
    try:
        expected = _registration(args, config, account)
        api = guided_registration.fleet_api(args, config)
        name = expected["agent_id"]
        path = f"/v1/agents/{name}"
        code, view = api.request("GET", path)
        if code != 200:
            return "unverified"
        revision = _revision(view["agent"], expected)
        code, status = api.request("GET", path + "/detections/status")
        result = _state(status, name, revision) if code == 200 else "unverified"
        if result == "verified":
            # Both reads include a checkpoint. A concurrent handoff or new generation
            # needs a fresh observation before we can call this installation current.
            previous = view["detections"]
            if (
                _state(previous, name, revision) != "verified"
                or previous["checkpoint_generation"] != status["checkpoint_generation"]
            ):
                return "unverified"
        return result
    except Exception:
        # Isolate this optional read, including malformed local files and provider responses.
        return "unverified"


def _inventory(summary):
    args = Namespace(plan=Path(summary["plan"]), plan_sha256=summary["plan_sha256"])
    _, plan = regional.open_parent(args)
    guide.require(not plan["excluded"], "Incomplete scope")
    first = plan["cohorts"][0]
    reviewed = {}
    for cohort in plan["cohorts"]:
        child, config = regional.receipt_for(args, plan, cohort, create=False)
        for account in cohort["members"]:
            body = _registration(child, config, account)
            reviewed[body["agent_id"]] = body
    observed = {
        (row["account_id"], row["region"])
        for row in summary["targets"]
        if row["deployment"] == "verified"
        and row["detection"] == "active"
        and row["fleet_registration"] == "registered"
    }
    guide.require(
        len(observed) == len(summary["targets"]) == len(reviewed)
        and observed == {(body["account_id"], body["region"]) for body in reviewed.values()},
        "Incomplete registration evidence",
    )
    config = first["config"]
    fleet = config["fleet"]
    if guide.is_reused_fleet(config):
        _, stack, api = guided_fleet_reuse.verify(fleet)
    else:
        child, config = regional.receipt_for(args, plan, first, create=False)
        review = guide.read_review(child, "fleet", config)
        _, stack, verified = guide.verify_stack(review, fleet)
        guide.require(verified, "Fleet deployment changed")
        api = guided_registration.fleet_api(child, config)
    inventory = api.agents()
    guide.require(inventory.get("next_token") is None, "Incomplete Fleet inventory")
    return stack, inventory["items"], reviewed


def _inventory_state(stack, rows, reviewed):
    # Polling affects the entire stack. A partial or shared inventory is never a safe shortcut.
    values = [
        item.get("ParameterValue")
        for item in stack["Parameters"]
        if item["ParameterKey"] == "DetectionPollingEnabled"
    ]
    if values not in (["false"], ["true"]) or not rows or len(rows) != len(reviewed):
        return "review"
    paused = values == ["false"]
    seen = set()
    for row in rows:
        agent = row["agent"]
        name = agent["agent_id"]
        if name not in reviewed or name in seen:
            return "review"
        seen.add(name)
        rev = _revision(agent, reviewed[name])
        status = row["detections"]
        state = _state(status, name, rev)
        if not paused:
            if state not in {"catching up", "receipt pending", "verified"}:
                return "review"
        elif (
            state != "paused"
            or status["state"] != "not_collected"
            or type(status["checkpoint_generation"]) is not int
            or status["checkpoint_generation"] != 0
            or status["handoff_intent_id"] is not None
            or status["reconciliation_request_id"] is not None
            or status.get("consumer_id") is not None
            or status.get("delivery_protocol") is not None
        ):
            return "review"
    return "paused" if paused else "enabled"


def offer_collection(summary, reference=None):
    """Only offer a write for the exact Fleet created by this installation."""
    if summary.get("setup") != "complete" or not any(
        row.get("collection") not in {"verified", "not used"} for row in summary.get("targets", [])
    ):
        return
    wizard.heading("Fleet detection collection · Next steps")
    say = wizard.print_wrapped
    try:
        stack, rows, reviewed = _inventory(summary)
        say(f"Fleet stack · {stack['StackId']}")
        state = _inventory_state(stack, rows, reviewed)
        if state == "paused":
            say("Polling is paused for the whole Fleet. Core feeds remain active.", color="33")
            if reference:
                from .guided_polling import activate

                activate(summary, reference)
                return
            say(
                "1. Have the Fleet administrator verify each Core subscription, generation "
                "and owner. Resolve any pending receipts or ownership changes first."
            )
            # Rebuilding a release plan can also change the API deployment or substitute
            # redacted NoEcho values. Preserve the deployed template and previous values.
            say(
                "2. Check for pending updates or storage recovery. Once clear, create a "
                "CloudFormation change set on this stack using its current template. "
                "Keep previous values for all other settings, including hidden ones."
            )
            say(
                "3. Review and approve only DetectionPollingEnabled changing from false to true "
                "(the --enable-detection-polling setting). If the result is unclear, check "
                "the original change set before taking further action."
            )
        elif state == "enabled":
            summary["fleet_polling"] = "enabled"
            if reference:
                from .guided_polling import _wait_for_collection

                _wait_for_collection(summary)
                return
            say("Polling is enabled. Allow the next scheduled poll to finish.")
        else:
            say(
                "Have the Fleet administrator review the full registration list, polling "
                "and outstanding receipts before changing this shared setting. Keep the "
                "existing consumers and checkpoints.",
                color="33",
            )
        name = next(iter(reviewed))
        say(
            f"Check each agent’s status in Fleet. Example · GET /v1/agents/{name}/detections/status"
        )
    except (EOFError, KeyboardInterrupt, wizard.Back):
        summary["setup"] = "paused"
        say("Collection setup paused. Run ocdr install core to resume this plan.")
        return
    except Exception:
        say(
            "The original Fleet or its complete registration list could not be verified. "
            "Check your saved plan, Fleet profile and permission to read agents.",
            color="33",
        )
    say("Run ocdr install core and continue the saved installation to check collection again.")
