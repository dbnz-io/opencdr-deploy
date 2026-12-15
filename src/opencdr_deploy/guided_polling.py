"""First activation of polling on a dedicated, installer-created Fleet."""

import time
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from . import fleet_control_plane as cloud
from . import fleet_installation, fleet_wizard, guided_consumer, guided_fleet_reuse
from . import guided_collection as collection
from . import guided_install as guide
from . import guided_wizard as wizard
from . import regional_install as regional
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import FleetManagerError, aws_client
from .release_builder import MAPPING_TYPE, NOTIFICATION_MAPPING, notification_stream
from .storage_bindings import current_binding
from .storage_quarantine import require_unlocked

SETTING = "DetectionPollingEnabled"
RULE = "DetectionScheduleEventsRuleSchedule1"
FUNCTION = "AWS::Lambda::Function"
RULE_TYPE = "AWS::Events::Rule"
CHANGE_ERROR = "The change set does not match the reviewed Fleet polling update."
RESUME = "Run ocdr install core and resume this plan to check the original operation."


def _agents(session, cfn, stack_id):
    """Cross-check the eventually consistent Fleet index against its base table."""
    table = guided_fleet_reuse.stack_resource(
        cfn, stack_id, "RegistryTable", "AWS::DynamoDB::Table"
    )
    client = aws_client(session, "dynamodb")
    names, cursors = set(), set()
    params = {
        "TableName": table,
        "ConsistentRead": True,
        "FilterExpression": "begins_with(#id, :agent)",
        "ExpressionAttributeNames": {"#id": "id"},
        "ExpressionAttributeValues": {":agent": {"S": "AGENT#"}},
        "ProjectionExpression": "#id, agent_id, rev, detection_lease_until, detection_token",
    }
    for _ in range(100):
        page = guided_fleet_reuse.scoped_read(
            "dynamodb:Scan (Fleet registry)", client.scan, **params
        )
        for item in page["Items"]:
            name = item["agent_id"]["S"]
            guide.require(
                name not in names
                and item["id"] == {"S": "AGENT#" + name}
                and item["rev"] == {"N": "1"}
                and "detection_lease_until" not in item
                and "detection_token" not in item,
                "An agent has changed or already has a polling lease.",
            )
            names.add(name)
        key = page.get("LastEvaluatedKey")
        if not key:
            return names
        token = digest(key)
        guide.require(token not in cursors, "Incomplete Fleet registry scan.")
        cursors.add(token)
        params["ExclusiveStartKey"] = key
    raise FleetManagerError("Incomplete Fleet registry scan.")


def _fresh_agent(api, body):
    name = body["agent_id"]
    route = f"/v1/agents/{name}"
    code, view = api.request("GET", route)
    guide.require(
        code == 200 and collection._revision(view["agent"], body) == 1,
        "Check the original agent registration.",
    )
    code, status = api.request("GET", route + "/detections/status")
    guide.require(
        code == 200
        and status == view["detections"]
        and collection._state(status, name, 1) == "paused"
        and status["state"] == "not_collected"
        and status["checkpoint_generation"] == 0,
        "The agent is no longer waiting for first collection.",
    )
    code, context = api.request("GET", route + "/detections/recover")
    guide.require(
        code == 200,
        "Check execute-api:Invoke on the Fleet administrator GET detections/recover route.",
    )
    expected = {
        "agent_id": name,
        "expected_registration_rev": 1,
        "expected_generation": 0,
        "previous_consumer_id": None,
        "previous_checkpoint": {
            "sequence": 0,
            "cursor": None,
            "principal": None,
            "receipt_id": None,
        },
    }
    guide.require(
        code == 200 and guide.encode({k: context[k] for k in expected}) == guide.encode(expected),
        "This Fleet has existing delivery history. Review consumer recovery first.",
    )


def _resources(template):
    """Review only the schedule, participating functions and native stream switch."""
    resources = template["Resources"]
    rule = resources[RULE]
    guide.require(
        not current_binding(template)
        and template["Conditions"][SETTING] == {"Fn::Equals": [{"Ref": SETTING}, "true"]}
        and rule["Type"] == RULE_TYPE
        and rule["Properties"]["State"] == {"Fn::If": [SETTING, "ENABLED", "DISABLED"]},
        "This Fleet does not have a supported polling schedule.",
    )
    functions = {
        key: FUNCTION
        for key, row in resources.items()
        if row["Type"] == FUNCTION
        and row["Properties"]
        .get("Environment", {})
        .get("Variables", {})
        .get("DETECTION_POLLING_ENABLED")
        == {"Ref": SETTING}
    }
    guide.require(
        {"DetectionScheduleLambdaFunction", "DetectionPollLambdaFunction"} <= functions.keys(),
        "The Fleet runtime does not support this polling switch.",
    )
    changes = {RULE: RULE_TYPE, **functions}
    if notification_stream(resources):
        changes[NOTIFICATION_MAPPING] = MAPPING_TYPE
    return changes


def _original(reference, fleet):
    args = fleet_wizard.plan_args(reference)
    config = guide.read_plan(args.plan, args.plan_sha256)
    guide.require(
        config["mode"] == "fleet"
        and fleet_installation.reuse(args, config, profile=fleet["profile"]) == fleet,
        "Reopen the original Fleet installation before enabling collection.",
    )
    return guide.read_review(args, "fleet", config)["template_sha256"]


def _unchanged_settings(stack):
    return digest(
        {
            "other_parameters": {
                key: row.get("ParameterValue")
                for key, row in cloud._parameter_rows(stack).items()
                if key != SETTING
            },
            "outputs": cloud._outputs(stack),
        }
    )


def _preflight(summary, reference):
    args = fleet_wizard.plan_args(summary)
    _, plan = regional.open_parent(args)
    fleet = plan["cohorts"][0]["config"]["fleet"]
    template_hash = _original(reference, fleet)
    cfn, stack, api = guided_fleet_reuse.verify(fleet)
    stack_id = stack["StackId"]
    template = template_body(cfn, StackName=stack_id)
    guide.require(digest(template) == template_hash, "Fleet deployment template changed.")
    resources = _resources(template)
    require_unlocked(api.session, stack)
    rows = api.agents()
    reviewed, proofs = {}, {}
    for cohort in plan["cohorts"]:
        child, config = regional.receipt_for(args, plan, cohort, create=False)
        guide.require(config["fleet"] == fleet, "Different Fleets in this installation.")
        for account in cohort["members"]:
            agent = collection._registration(child, config, account)
            name = agent["agent_id"]
            _fresh_agent(api, agent)
            proofs[name] = guided_consumer.verify_fresh(child, config, account, agent, fleet)
            reviewed[name] = agent
    guide.require(
        not plan["excluded"]
        and len(reviewed) == len(summary["targets"])
        and rows.get("next_token") is None
        and collection._inventory_state(stack, rows["items"], reviewed) == "paused"
        and _agents(api.session, cfn, stack_id) == set(reviewed),
        "The Fleet inventory is incomplete, shared or already collecting.",
    )
    # Deployment, registration and recovery must be serialized by the operator.
    live = guide.described_stack(cfn, stack_id)
    guide.require(
        live
        and live["StackId"] == stack_id
        and live["StackStatus"] in cloud.STABLE
        and cloud._snapshot(stack) == cloud._snapshot(live),
        "The Fleet stack changed during review.",
    )
    require_unlocked(api.session, live)
    scope = {
        "plan_sha256": args.plan_sha256,
        "fleet_plan_sha256": reference["plan_sha256"],
        "stack_id": stack_id,
        "template_sha256": template_hash,
        "stack_snapshot": cloud._snapshot(live),
        "unchanged_settings": _unchanged_settings(live),
        "registrations": digest(reviewed),
        "consumers": digest(proofs),
        "resources": resources,
    }
    if NOTIFICATION_MAPPING in resources:
        from .notification_api import inventory

        target = SimpleNamespace(
            mode="fleet", account=fleet["account_id"], region=fleet["region"], stage=fleet["stage"]
        )
        settings = inventory(target, api)
        guide.require(
            settings.get("collection_enabled") is False,
            "Fleet did not confirm collection is paused. Check its current polling setting.",
        )
        scope["notifications"] = {
            "revision": settings["revision"],
            "channels": {
                name: {"severities": value["severities"], "agents": value["agents"]}
                for name, value in settings["channels"].items()
            },
        }
    return fleet, cfn, live, scope


def _changes(cfn, arn, stack, attempt):
    page = cfn.describe_change_set(ChangeSetName=arn, StackName=stack["StackId"])
    scope = attempt["scope"]
    guide.require(
        page.get("ChangeSetId") == arn
        and page.get("ChangeSetName") == attempt["name"]
        and page.get("StackId") == scope["stack_id"] == stack["StackId"]
        and page.get("Status") == "CREATE_COMPLETE"
        and page.get("ExecutionStatus") == "AVAILABLE"
        and cloud._snapshot(stack) == scope["stack_snapshot"]
        and digest(template_body(cfn, ChangeSetName=arn)) == scope["template_sha256"],
        CHANGE_ERROR,
    )
    before, after = cloud._parameter_rows(stack), cloud._parameter_rows(page)
    guide.require(
        before.keys() == after.keys()
        and before[SETTING].get("ParameterValue") == "false"
        and after[SETTING].get("ParameterValue") == "true"
        and not after[SETTING].get("UsePreviousValue")
        and all(
            after[k].get("UsePreviousValue") is True
            or (
                "ParameterValue" in after[k]
                and after[k]["ParameterValue"] == before[k].get("ParameterValue")
            )
            for k in before.keys() - {SETTING}
        ),
        CHANGE_ERROR,
    )
    changes, seen = {}, set()
    while True:
        for item in page["Changes"]:
            row = item["ResourceChange"]
            name = row["LogicalResourceId"]
            kind = row["ResourceType"]
            key = {RULE: "State", NOTIFICATION_MAPPING: "Enabled"}.get(name, "Environment")
            guide.require(
                item["Type"] == "Resource"
                and row["Action"] == "Modify"
                and row["Replacement"] == "False"
                and row["Scope"] == ["Properties"]
                and name not in changes
                and scope["resources"].get(name) == kind
                and all(detail["Target"].get("Name") == key for detail in row.get("Details", [])),
                CHANGE_ERROR,
            )
            changes[name] = kind
        token = page.get("NextToken")
        if not token:
            break
        guide.require(token not in seen and len(seen) < 100, CHANGE_ERROR)
        seen.add(token)
        page = cfn.describe_change_set(ChangeSetName=arn, NextToken=token)
        guide.require(
            page["ChangeSetId"] == arn and page["StackId"] == stack["StackId"], CHANGE_ERROR
        )
    guide.require(changes == scope["resources"], CHANGE_ERROR)
    return {"attempt": attempt, "change_set_arn": arn, "changes": changes, SETTING: True}


def _path(summary, part):
    return guide.companion(Path(summary["plan"]), "fleet", f"polling-{part}.json")


def _get(summary, part):
    path = _path(summary, part)
    return guide.read_json(path, private=True) if path.exists() or path.is_symlink() else None


def _save(summary, part, body):
    try:
        guide.private_write(_path(summary, part), body)
    except FileExistsError:
        guide.require(_get(summary, part) == body, CHANGE_ERROR)


def _prepare(summary, fleet, cfn, stack, scope):
    # Persist the name and token before calling AWS. A lost reply can only reattach
    # to this attempt, never authorize a replacement operation.
    attempt = _get(summary, "attempt")
    create = attempt is None
    if create:
        attempt = {"scope": scope, "name": "opencdr-polling-" + uuid4().hex}
        guide.private_write(_path(summary, "attempt"), attempt)
    guide.require(
        attempt["scope"] == scope
        and guide.matches(r"opencdr-polling-[a-f0-9]{32}", attempt["name"]),
        "The original polling review changed. Inspect the saved change set in CloudFormation.",
    )
    if (
        not create
        and _get(summary, "prepared") is None
        and cloud._describe_change(cfn, stack, attempt["name"]) is None
    ):
        guide.require(
            _get(summary, "review") is None and _get(summary, "apply-started") is None,
            CHANGE_ERROR,
        )
        wizard.print_wrapped(
            "AWS has no record of the original preparation. A retry uses the same request "
            "and cannot execute it."
        )
        if wizard.ask_yes_no("Retry preparing the original change?") != "yes":
            return None
        create = True
    if create:
        response = cfn.create_change_set(
            StackName=scope["stack_id"],
            ChangeSetName=attempt["name"],
            ClientToken=attempt["name"],
            Description="OpenCDR first collection " + digest(attempt),
            ChangeSetType="UPDATE",
            UsePreviousTemplate=True,
            Parameters=[
                {
                    "ParameterKey": key,
                    **(
                        {"ParameterValue": "true"} if key == SETTING else {"UsePreviousValue": True}
                    ),
                }
                for key in sorted(cloud._parameter_rows(stack))
            ],
            Capabilities=["CAPABILITY_NAMED_IAM"],
        )
        arn = response["Id"]
        guide.require(
            response.get("StackId") == stack["StackId"] and cloud._change_arn(fleet, attempt, arn),
            CHANGE_ERROR,
        )
        _save(summary, "prepared", {"attempt": attempt, "arn": arn})
    prepared = _get(summary, "prepared")
    for _ in range(30):
        item = cloud._describe_change(cfn, stack, prepared["arn"] if prepared else attempt["name"])
        if item is not None:
            arn = item["ChangeSetId"]
            guide.require(
                item["StackId"] == stack["StackId"]
                and item["ChangeSetName"] == attempt["name"]
                and item["Description"] == "OpenCDR first collection " + digest(attempt)
                and cloud._change_arn(fleet, attempt, arn),
                CHANGE_ERROR,
            )
            prepared = {"attempt": attempt, "arn": arn}
            _save(summary, "prepared", prepared)
            if item["Status"] not in cloud.PREPARING:
                return _changes(cfn, arn, stack, attempt)
        time.sleep(3)
    raise FleetManagerError("AWS has not confirmed the original polling change set.")


def _executed(cfn, stack, review):
    arn = review["change_set_arn"]
    if stack.get("ChangeSetId") is not None:
        return stack["ChangeSetId"] == arn
    # Some stack descriptions omit ChangeSetId. Require the exact executed ARN
    # or an AWS stack event carrying the execution token when the set has expired.
    info = cloud._describe_change(cfn, stack, arn)
    if info is not None:
        return (
            info.get("ChangeSetId") == arn
            and info.get("StackId") == stack["StackId"]
            and info.get("ExecutionStatus") == "EXECUTE_COMPLETE"
        )
    for page in cfn.get_paginator("describe_stack_events").paginate(
        StackName=stack["StackId"], PaginationConfig={"MaxItems": 1000}
    ):
        for event in page["StackEvents"]:
            if (
                event.get("ResourceType") == "AWS::CloudFormation::Stack"
                and event.get("PhysicalResourceId") == stack["StackId"]
                and event.get("ResourceStatus") == "UPDATE_COMPLETE"
            ):
                return event.get("ClientRequestToken") == review["attempt"]["name"]
    return False


def reconcile(summary):
    """Resume an outstanding update before normal Core checks require a stable Fleet."""
    previous = _get(summary, "apply-started")
    if previous is None:
        return False
    try:
        review = _get(summary, "review")
        attempt = review["attempt"]
        scope = attempt["scope"]
        arn = review["change_set_arn"]
        _, plan = regional.open_parent(fleet_wizard.plan_args(summary))
        fleet = guided_fleet_reuse.normalize(plan["cohorts"][0]["config"]["fleet"])
        guide.require(
            previous == {"review_sha256": digest(review)}
            and attempt == _get(summary, "attempt")
            and _get(summary, "prepared") == {"attempt": attempt, "arn": arn}
            and scope["plan_sha256"] == summary["plan_sha256"]
            and scope["stack_id"] == fleet["stack_id"]
            and all(row["config"]["fleet"] == fleet for row in plan["cohorts"])
            and guide.matches(r"opencdr-polling-[a-f0-9]{32}", attempt["name"])
            and cloud._change_arn(fleet, attempt, arn),
            "The retained polling operation does not match this Core plan.",
        )
        completed = _get(summary, "verified")
        if completed is not None:
            guide.require(completed == previous, CHANGE_ERROR)
            return True
        session = guide.own_session(fleet)
        guide.require(
            guided_fleet_reuse.caller(session, fleet) == fleet["principal_id"],
            "Use the Fleet profile that approved the original change.",
        )
        wizard.print_wrapped("A polling update was already submitted or its outcome is unknown.")
        _monitor(aws_client(session, "cloudformation"), review)
        _save(summary, "verified", previous)
        return True
    except (KeyError, IndexError, AttributeError, TypeError) as error:
        raise FleetManagerError(
            "Check the saved polling review and original Fleet stack."
        ) from error


def _monitor(cfn, review):
    scope = review["attempt"]["scope"]
    stack_id = scope["stack_id"]
    for index in range(60):
        stack = guide.described_stack(cfn, stack_id)
        guide.require(stack and stack["StackId"] == stack_id, "Original Fleet unavailable.")
        status = stack["StackStatus"]
        if (
            status == "UPDATE_COMPLETE"
            and cloud._parameter_rows(stack)[SETTING].get("ParameterValue") == "true"
        ):
            guide.require(
                digest(template_body(cfn, StackName=stack_id)) == scope["template_sha256"]
                and _unchanged_settings(stack) == scope["unchanged_settings"]
                and _executed(cfn, stack, review),
                "AWS did not confirm the original polling update. Check the existing stack.",
            )
            return
        guide.require(
            status in cloud.PENDING
            or (status in cloud.STABLE and cloud._snapshot(stack) == scope["stack_snapshot"]),
            "Review the original Fleet update in CloudFormation before continuing.",
        )
        if index % 6 == 0:
            wizard.print_wrapped("Checking the original Fleet update · Ctrl+C pauses monitoring.")
        time.sleep(5)
    raise FleetManagerError("AWS has yet to confirm polling. No second update will be submitted.")


def _readback(summary):
    args = fleet_wizard.plan_args(summary)
    _, plan = regional.open_parent(args)
    targets = {(r["account_id"], r["region"]): r for r in summary["targets"]}
    for cohort in plan["cohorts"]:
        child, config = regional.receipt_for(args, plan, cohort, create=False)
        for account in cohort["members"]:
            row = targets[(account, cohort["region"])]
            row["collection"] = collection.observe_collection(child, config, account)
    return all(row["collection"] == "verified" for row in targets.values())


def _wait_for_collection(summary):
    wizard.print_wrapped(
        "Polling enabled. Checking the first collection for up to two minutes. "
        "Press Ctrl+C to finish sooner."
    )
    for index in range(9):
        if index:
            time.sleep(15)
        if _readback(summary):
            wizard.print_wrapped("✓ Fleet collection verified for all planned agents.", color="32")
            return
        if any(
            r["collection"] not in {"verified", "receipt pending", "catching up", "paused"}
            for r in summary["targets"]
        ):
            break
    for row in summary["targets"]:
        wizard.print_wrapped(
            f"{row['account_id']} · {row['region']} · Collection {row['collection']}"
        )
    wizard.print_wrapped("Collection still needs verification. " + RESUME, color="33")


def activate(summary, reference):
    """A declined or interrupted follow-up leaves a working Core installation intact."""
    say = wizard.print_wrapped
    try:
        if reconcile(summary):
            say("This plan already ran its collection update. Review the current setting in Fleet.")
            return
        say("Checking the original Fleet, registry and Core consumer records…")
        fleet, cfn, stack, scope = _preflight(summary, reference)
        say(f"Fleet · {fleet['account_id']} · {fleet['region']} · {fleet['stage']}")
        say(f"AWS profile · {fleet['profile']}")
        for row in summary["targets"]:
            say(f"Core · {row['account_id']} · {row['region']}")
        say(
            "Turn on scheduled collection for this entire Fleet, including future enabled IAM "
            "agents. AWS usage may incur charges. Keep registrations and deployments unchanged "
            "during this update. Core stays active if you skip this step.",
            color="33",
        )
        if "notifications" in scope:
            say("This also turns on Fleet notification delivery for new detections.")
            channels = scope["notifications"]["channels"]
            if not channels:
                say("No destinations configured. You can add them later.")
            for name, settings in channels.items():
                agents = settings["agents"]
                audience = "all enabled agents" if agents == ["*"] else ", ".join(agents)
                say(f"{name} · {', '.join(settings['severities'])} · {audience}")
            say("Keep notification settings unchanged during this update.")
        if (
            _get(summary, "attempt") is None
            and wizard.ask_yes_no("Prepare the polling change for review?") != "yes"
        ):
            say("Polling stays paused. " + RESUME)
            return
        say("Checking the Fleet polling change set…")
        review = _prepare(summary, fleet, cfn, stack, scope)
        if review is None:
            say("Polling stays paused. " + RESUME)
            return
        _save(summary, "review", review)
        count = sum(kind == FUNCTION for kind in review["changes"].values())
        say(
            f"Enable the schedule and update {count} Lambda environments. "
            "Keep the current template and every other parameter. No resources replaced."
        )
        wizard.confirm(
            _path(summary, "review"),
            digest(review),
            "Enable collection and notification delivery for the entire Fleet?"
            if "notifications" in scope
            else "Enable detection collection for the entire Fleet?",
            action="Enable collection",
            digest=digest,
            show_review=False,
        )
        _, cfn, live, fresh = _preflight(summary, reference)
        arn = review["change_set_arn"]
        guide.require(
            fresh == scope and _changes(cfn, arn, live, review["attempt"]) == review,
            CHANGE_ERROR,
        )
        guide.private_write(_path(summary, "apply-started"), {"review_sha256": digest(review)})
        cfn.execute_change_set(
            StackName=live["StackId"],
            ChangeSetName=arn,
            ClientRequestToken=review["attempt"]["name"],
        )
        _monitor(cfn, review)
        _save(summary, "verified", {"review_sha256": digest(review)})
        summary["fleet_polling"] = "enabled"
        _wait_for_collection(summary)
    except (*regional.REGIONAL_FAILURES, AttributeError, KeyError, TypeError, IndexError) as error:
        if str(error) == "No approval recorded for this step":
            say("Polling change left for review. " + RESUME)
        else:
            reason = (
                wizard._setup_error(error)
                if isinstance(error, regional.REGIONAL_FAILURES)
                else "Unexpected AWS evidence. Check Fleet and Core permissions."
            )
            say("Collection needs attention. " + reason, color="33")
            say("Check the original Fleet stack before retrying. " + RESUME)
