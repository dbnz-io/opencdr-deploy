"""Connect an installed Fleet Manager to a Control Plane workspace."""

import getpass
import json
import time
import warnings
from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from uuid import uuid4

from botocore.exceptions import ClientError

from . import artifacts, fleet_installation
from . import guided_install as guide
from .core_console_observer import _trust
from .deployment_template import digest
from .detection_activation import template_body
from .fleet_api import aws_client
from .storage_quarantine import require_unlocked

BOOTSTRAP = "PlatformBootstrapRoleArn"
EXTERNAL = "PlatformExternalId"
CONDITION = "PlatformConnectionEnabled"
ROLE = "PlatformConnectionInvokeRole"
POLICY = "ReadOpenCDRFleetInventory"
SECRET = "PlatformConnectionSecret"
OUTPUT = "PlatformConnectionSecretArn"
ROUTES = ("status", "agents", "detections", "detections/detail")
ADDITIONS = [
    {"Action": "Add", "LogicalResourceId": ROLE, "ResourceType": "AWS::IAM::Role"},
    {
        "Action": "Add",
        "LogicalResourceId": SECRET,
        "ResourceType": "AWS::SecretsManager::Secret",
    },
]
STABLE = {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
PENDING = {"UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"}
PREPARING = {"CREATE_PENDING", "CREATE_IN_PROGRESS"}
POLL_LIMIT = 90
POLL_SECONDS = 10


def _path(args, name):
    from .fleet_workspace_companion import journal_plan

    return guide.companion(journal_plan(args), "fleet", f"control-plane-{name}.json")


def _read(args, name):
    path = _path(args, name)
    if path.exists() or path.is_symlink():
        return guide.read_json(path, private=True)
    return None


def _write(args, name, record):
    try:
        guide.private_write(_path(args, name), record)
    except FileExistsError:
        guide.require(
            _read(args, name) == record, "The saved Fleet connection operation differs from review."
        )


def _workspace_digest(role, external):
    return digest({"bootstrap_role_arn": role, "external_id": external})


def _scope(args, record):
    return {
        "plan_sha256": args.plan_sha256,
        "stack_id": record["stack_id"],
        "template_sha256": record["template_sha256"],
    }


def _live(args, config):
    guide.require(
        config.get("mode") == "fleet" and guide.read_plan(args.plan, args.plan_sha256) == config,
        "Use the original Fleet Manager installation plan for the workspace connection.",
    )
    target = config["fleet"]
    record = guide.read_review(args, "fleet", config)
    session = guide.own_session(target)
    cfn = aws_client(session, "cloudformation")
    stack = guide.described_stack(cfn, record["stack_id"])
    guide.require(
        stack is not None
        and stack.get("StackId") == record["stack_id"]
        and stack.get("StackName") == guide.stack_name(config, "fleet"),
        "The original physical Fleet stack could not be verified.",
    )
    return session, cfn, stack, _scope(args, record)


def _parameter_rows(value):
    rows = value.get("Parameters", [])
    guide.require(
        isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
        "AWS returned invalid Fleet stack parameters.",
    )
    entries = {row.get("ParameterKey"): row for row in rows}
    guide.require(
        len(entries) == len(rows) and all(isinstance(name, str) for name in entries),
        "AWS returned ambiguous Fleet stack parameters.",
    )
    return entries


def _outputs(stack):
    rows = stack.get("Outputs", [])
    guide.require(
        isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
        "AWS returned invalid Fleet stack outputs.",
    )
    outputs = {row.get("OutputKey"): row.get("OutputValue") for row in rows}
    guide.require(len(outputs) == len(rows), "AWS returned ambiguous Fleet stack outputs.")
    return outputs


def _live_template(cfn, stack, scope):
    template = template_body(cfn, StackName=stack["StackId"])
    guide.require(
        digest(template) == scope["template_sha256"],
        "The Fleet template differs from the original reviewed installation.",
    )
    return template


def _snapshot(stack):
    return digest(
        {
            "parameters": {
                name: row.get("ParameterValue") for name, row in _parameter_rows(stack).items()
            },
            "updated": str(stack.get("LastUpdatedTime", stack.get("CreationTime"))),
        }
    )


def _blank(stack):
    rows = _parameter_rows(stack)
    external = rows.get(EXTERNAL, {}).get("ParameterValue")
    return (
        rows.get(BOOTSTRAP, {}).get("ParameterValue") == ""
        and (external == "" or guide.matches(r"\*{4,1224}", external))
        and OUTPUT not in _outputs(stack)
    )


def _stage_sub(sub, expected, stage):
    return sub == expected or (
        isinstance(sub, list)
        and len(sub) == 2
        and sub[0] == expected
        and sub[1] in ({"Stage": {"Ref": "Stage"}}, {"Stage": stage})
    )


def _route_matches(resource, route, stage):
    sub = resource.get("Fn::Sub") if isinstance(resource, dict) else None
    expected = (
        "arn:${AWS::Partition}:execute-api:${AWS::Region}:${AWS::AccountId}:"
        "${ApiGatewayRestApi}/${Stage}/GET/management/observer/v1/" + route
    )
    return _stage_sub(sub, expected, stage)


def _connection_secret(secret, stage):
    expected = {
        "version": 1,
        "endpoint": "https://${ApiGatewayRestApi}.execute-api.${AWS::Region}.${AWS::URLSuffix}/${Stage}",
        "accountId": "${AWS::AccountId}",
        "region": "${AWS::Region}",
        "stage": "${Stage}",
        "roleArn": f"${{{ROLE}.Arn}}",
        "externalId": f"${{{EXTERNAL}}}",
    }
    properties = secret.get("Properties", {})
    sub = properties.get("SecretString", {}).get("Fn::Sub")
    return properties.keys() <= {"Description", "SecretString"} and _stage_sub(
        sub, json.dumps(expected, separators=(",", ":")), stage
    )


def _require_observer_template(template, stage):
    parameters = template.get("Parameters", {})
    resources = template.get("Resources", {})
    role = resources.get(ROLE, {})
    properties = role.get("Properties", {})
    policies = properties.get("Policies", [])
    statement = (
        policies[0].get("PolicyDocument", {}).get("Statement", []) if len(policies) == 1 else []
    )
    allowed = statement[0] if len(statement) == 1 else {}
    routes = allowed.get("Resource", [])
    optional = routes[-1].get("Fn::If") if routes and isinstance(routes[-1], dict) else None
    secret = resources.get(SECRET, {})
    outputs = template.get("Outputs", {})
    output = outputs.get(OUTPUT, {})
    public_fields = json.dumps({"metadata": template.get("Metadata"), "outputs": outputs})
    guide.require(
        "Transform" not in template
        and EXTERNAL not in public_fields
        and parameters.get(BOOTSTRAP, {}).get("Default") == ""
        and parameters.get(EXTERNAL, {}).get("Default") == ""
        and parameters.get(EXTERNAL, {}).get("NoEcho") is True
        and role.get("Type") == "AWS::IAM::Role"
        and role.get("Condition") == CONDITION
        and properties.keys() <= {"AssumeRolePolicyDocument", "Policies", "Description"}
        and len(policies) == 1
        and policies[0].get("PolicyName") == POLICY
        and properties.get("AssumeRolePolicyDocument")
        == {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": {"Ref": BOOTSTRAP}},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": {"Ref": EXTERNAL}}},
                }
            ],
        }
        and allowed.keys() == {"Effect", "Action", "Resource"}
        and allowed.get("Effect") == "Allow"
        and allowed.get("Action") == "execute-api:Invoke"
        and len(routes) == len(ROUTES) + 1
        and all(
            _route_matches(resource, route, stage)
            for resource, route in zip(routes[:-1], ROUTES, strict=True)
        )
        and isinstance(optional, list)
        and len(optional) == 3
        and optional[0] == "StackSetEvidenceEnabled"
        and _route_matches(optional[1], "deployments/stackset", stage)
        and optional[2] == {"Ref": "AWS::NoValue"}
        and secret.get("Type") == "AWS::SecretsManager::Secret"
        and secret.get("Condition") == CONDITION
        and _connection_secret(secret, stage)
        and output.get("Condition") == CONDITION
        and output.get("Value") == {"Ref": SECRET},
        "This Fleet release lacks the expected native Control Plane observer. "
        "Review a compatible Fleet release before connecting the workspace.",
    )


def _attempt(args, scope):
    value = _read(args, "attempt")
    if value is not None:
        guide.require(
            value.get("scope") == scope
            and guide.matches(r"opencdr-fleet-console-[0-9a-f]{32}", value.get("name"))
            and guide.matches(guide.SHA, value.get("workspace_sha256"))
            and guide.matches(guide.CONSOLE_ROLE, value.get("bootstrap_role_arn"))
            and guide.matches(guide.SHA, value.get("stack_snapshot")),
            "The saved workspace connection belongs to another Fleet installation.",
        )
    return value


def _describe_change(cfn, stack, name):
    try:
        return cfn.describe_change_set(StackName=stack["StackId"], ChangeSetName=name)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") in {
            "ChangeSetNotFound",
            "ChangeSetNotFoundException",
        }:
            return None
        raise


def _change_arn(target, attempt, value):
    return (
        isinstance(value, str)
        and value.startswith(
            f"arn:aws:cloudformation:{target['region']}:{target['account_id']}:"
            f"changeSet/{attempt['name']}/"
        )
        and guide.matches(r"[0-9A-Za-z-]{1,128}", value.rsplit("/", 1)[-1])
    )


def _acknowledgment(args, config, attempt):
    acknowledgment = _read(args, "prepared")
    if acknowledgment is None:
        return None
    arn = acknowledgment.get("change_set_arn")
    guide.require(
        _change_arn(config["fleet"], attempt, arn)
        and acknowledgment == {"attempt": attempt, "change_set_arn": arn},
        "The saved Fleet workspace change set differs from the original preparation.",
    )
    return arn


def _require_parameter_change(info, stack, attempt):
    reviewed = _parameter_rows(info)
    live = _parameter_rows(stack)
    bootstrap = reviewed.get(BOOTSTRAP, {})
    external = reviewed.get(EXTERNAL, {})
    external_value = external.get("ParameterValue")
    guide.require(
        reviewed.keys() == live.keys()
        and bootstrap.get("ParameterValue") == attempt["bootstrap_role_arn"]
        and not bootstrap.get("UsePreviousValue")
        and not external.get("UsePreviousValue")
        and (
            guide.matches(r"\*{4,1224}", external_value)
            or (
                guide.matches(guide.CONSOLE_EXTERNAL_ID, external_value)
                and _workspace_digest(bootstrap["ParameterValue"], external_value)
                == attempt["workspace_sha256"]
            )
        )
        and all(
            reviewed[key].get("UsePreviousValue") is True
            or (
                "ParameterValue" in reviewed[key]
                and reviewed[key]["ParameterValue"] == live[key].get("ParameterValue")
            )
            for key in live.keys() - {BOOTSTRAP, EXTERNAL}
        ),
        "The workspace change set does not preserve the original Fleet parameters.",
    )


def _review(cfn, stack, scope, attempt, arn):
    info, changes = guide.changeset_details(cfn, arn)
    guide.require(
        info.get("ChangeSetId") == arn
        and info.get("ChangeSetName") == attempt["name"]
        and info.get("StackId") == stack["StackId"]
        and info.get("Status") == "CREATE_COMPLETE"
        and info.get("ExecutionStatus") == "AVAILABLE"
        and changes == ADDITIONS
        and digest(template_body(cfn, ChangeSetName=arn)) == scope["template_sha256"]
        and _blank(stack)
        and _snapshot(stack) == attempt["stack_snapshot"],
        "The workspace change set differs from the two expected Fleet observer resources.",
    )
    _require_parameter_change(info, stack, attempt)
    return {"attempt": attempt, "change_set_arn": arn, "changes": changes}


def _companion(args, config, session, cfn, stack, scope, template):
    native_keys = {
        "Parameters": {BOOTSTRAP, EXTERNAL},
        "Conditions": {CONDITION},
        "Resources": {ROLE, SECRET},
        "Outputs": {OUTPUT},
    }
    if not getattr(args, "workspace_sha256", None) and any(
        names & template.get(section, {}).keys() for section, names in native_keys.items()
    ):
        return None
    from .fleet_workspace_companion import Companion

    return Companion(args, config, session, cfn, stack, scope, template)


def status(args, config):
    session, cfn, stack, scope = _live(args, config)
    attempt = _attempt(args, scope)
    applied = _read(args, "apply-started")
    current = stack.get("StackStatus")
    if current in PENDING:
        return {
            "state": "applying" if applied is not None else "blocked",
            "message": "AWS is updating the Fleet stack.",
        }
    if current not in STABLE:
        return {"state": "blocked", "message": f"The Fleet stack is {current or 'unavailable'}."}

    template = _live_template(cfn, stack, scope)
    companion = _companion(args, config, session, cfn, stack, scope, template)
    if companion is not None:
        return companion.status()
    _require_observer_template(template, config["fleet"]["stage"])
    if OUTPUT in _outputs(stack):
        return {"state": "ready-to-export"}
    if guide.PLATFORM_FIELDS & config["fleet"].keys():
        return {"state": "blocked", "message": "The planned Fleet workspace connection is absent."}
    if not _blank(stack):
        return {
            "state": "blocked",
            "message": (
                "The Fleet stack has workspace parameters but no verified connection secret. "
                "Check the original workspace change in CloudFormation before retrying. "
                "Console connection JSON becomes available after AWS verifies the role and secret."
            ),
        }

    if attempt is None:
        return {"state": "ready-to-configure"}
    arn = _acknowledgment(args, config, attempt)
    info = _describe_change(cfn, stack, arn or attempt["name"])
    if applied is not None:
        if info is not None and info.get("ExecutionStatus") in {
            "EXECUTE_IN_PROGRESS",
            "EXECUTE_COMPLETE",
        }:
            return {"state": "applying", "message": "AWS is verifying the Fleet workspace update."}
        return {
            "state": "apply-unconfirmed",
            "message": "AWS has not confirmed the applied workspace connection. Check again.",
        }
    if arn is None:
        return {
            "state": "preparing",
            "retry_prepare": True,
            "message": "AWS has yet to acknowledge the original workspace change set.",
        }
    guide.require(
        info is not None
        and info.get("ChangeSetId") == arn
        and info.get("StackId") == stack["StackId"],
        "AWS could not verify the original workspace change set.",
    )
    if info.get("Status") in PREPARING:
        return {"state": "preparing", "message": "AWS is preparing the workspace change set."}
    if info.get("Status") != "CREATE_COMPLETE" or info.get("ExecutionStatus") != "AVAILABLE":
        return {"state": "blocked", "message": "The original AWS workspace review is unavailable."}
    review = _review(cfn, stack, scope, attempt, arn)
    _write(args, "review", review)
    return {
        "state": "ready-to-apply",
        "review": str(_path(args, "review")),
        "review_sha256": artifacts.sha256(guide.encode(review)),
    }


def prepare(args, config, workspace_input, *, approval=None):
    guide.require(
        isinstance(workspace_input, dict)
        and workspace_input.keys() == guide.PLATFORM_FIELDS
        and isinstance(workspace_input["platform_connection_file"], (str, Path))
        and guide.matches(guide.SHA, workspace_input["platform_connection_sha256"]),
        "Use the private workspace bootstrap file and its exact digest.",
    )
    workspace, _ = guide.platform_input_file(
        workspace_input["platform_connection_file"], workspace_input["platform_connection_sha256"]
    )
    bootstrap, external = workspace["bootstrap_role_arn"], workspace["external_id"]
    session, cfn, stack, scope = _live(args, config)
    guide.require(stack.get("StackStatus") in STABLE, "Verify the deployed Fleet first.")
    template = _live_template(cfn, stack, scope)
    companion = _companion(args, config, session, cfn, stack, scope, template)
    if companion is not None:
        return companion.prepare(bootstrap, external, approval=approval)
    guide.require(
        not (guide.PLATFORM_FIELDS & config["fleet"].keys()) and _blank(stack),
        "Verify a deployed Fleet stack with an empty workspace connection before preparing.",
    )
    _require_observer_template(template, config["fleet"]["stage"])
    previous = _attempt(args, scope)
    attempt = {
        "scope": scope,
        "name": previous["name"] if previous else "opencdr-fleet-console-" + uuid4().hex,
        "workspace_sha256": _workspace_digest(bootstrap, external),
        "bootstrap_role_arn": bootstrap,
        "stack_snapshot": _snapshot(stack),
    }
    guide.require(
        previous is None or previous == attempt,
        "The selected workspace or Fleet settings differ from the saved connection attempt.",
    )
    if previous is not None and _acknowledgment(args, config, attempt):
        return status(args, config)

    live = _parameter_rows(stack)
    guide.require(
        {BOOTSTRAP, EXTERNAL} <= live.keys(),
        "The original Fleet stack has no supported workspace parameters.",
    )
    if approval is not None:
        approval.confirm(attempt)
    require_unlocked(session, stack)
    _write(args, "attempt", attempt)
    result = cfn.create_change_set(
        StackName=stack["StackId"],
        ChangeSetName=attempt["name"],
        ClientToken=attempt["name"],
        ChangeSetType="UPDATE",
        UsePreviousTemplate=True,
        Parameters=[
            {
                "ParameterKey": key,
                **(
                    {"ParameterValue": bootstrap if key == BOOTSTRAP else external}
                    if key in {BOOTSTRAP, EXTERNAL}
                    else {"UsePreviousValue": True}
                ),
            }
            for key in sorted(live)
        ],
        Capabilities=["CAPABILITY_NAMED_IAM"],
    )
    arn = result.get("Id")
    guide.require(
        _change_arn(config["fleet"], attempt, arn) and result.get("StackId") == stack["StackId"],
        "AWS returned a different Fleet workspace change set.",
    )
    ack = {"attempt": attempt, "change_set_arn": arn}
    _write(args, "prepared", ack)
    if approval is not None:
        approval.acknowledge(ack)
    return status(args, config)


def apply(args, config, review_sha256):
    guide.require(guide.matches(guide.SHA, review_sha256), "Review the exact AWS workspace change.")
    saved = guide.read_json(_path(args, "review"), review_sha256, private=True)
    session, cfn, stack, scope = _live(args, config)
    template = _live_template(cfn, stack, scope)
    companion = _companion(args, config, session, cfn, stack, scope, template)
    if companion is not None:
        return companion.apply(saved, review_sha256)
    attempt = _attempt(args, scope)
    guide.require(
        attempt is not None and stack.get("StackStatus") in STABLE,
        "The original workspace review is unavailable for this Fleet stack.",
    )
    arn = _acknowledgment(args, config, attempt)
    guide.require(
        arn is not None
        and _read(args, "apply-started") is None
        and _review(cfn, stack, scope, attempt, arn) == saved,
        "The Fleet workspace review changed or was already applied. Check its status.",
    )
    _live_template(cfn, stack, scope)
    require_unlocked(session, stack)
    guide.private_write(
        _path(args, "apply-started"),
        {"review_sha256": review_sha256, "change_set_arn": arn, "attempt": attempt},
    )
    cfn.execute_change_set(
        StackName=stack["StackId"],
        ChangeSetName=arn,
        ClientRequestToken=attempt["name"],
    )
    return {"state": "applying"}


def _verify_live_role(session, stack, bundle, bootstrap):
    iam = aws_client(session, "iam")
    name = bundle["roleArn"].rsplit("/", 1)[-1]
    role = iam.get_role(RoleName=name).get("Role", {})
    inline = iam.list_role_policies(RoleName=name)
    attached = iam.list_attached_role_policies(RoleName=name)
    guide.require(
        role.get("Arn") == bundle["roleArn"]
        and role.get("AssumeRolePolicyDocument") == _trust(bootstrap, bundle["externalId"])
        and inline.get("PolicyNames") == [POLICY]
        and not inline.get("IsTruncated")
        and attached.get("AttachedPolicies") == []
        and not attached.get("IsTruncated"),
        "The Fleet observer's live IAM trust or policy inventory differs from the connection.",
    )
    api = urlsplit(bundle["endpoint"]).hostname.split(".", 1)[0]
    prefix = (
        f"arn:aws:execute-api:{bundle['region']}:{bundle['accountId']}:"
        f"{api}/{bundle['stage']}/GET/management/observer/v1/"
    )
    routes = set(ROUTES)
    if _parameter_rows(stack).get("StackSetEvidenceObject", {}).get("ParameterValue"):
        routes.add("deployments/stackset")
    response = iam.get_role_policy(RoleName=name, PolicyName=POLICY)
    document = response.get("PolicyDocument", {})
    statements = document.get("Statement", [])
    statement = statements[0] if len(statements) == 1 else {}
    resources = statement.get("Resource", [])
    guide.require(
        response.get("RoleName") == name
        and response.get("PolicyName") == POLICY
        and document.get("Version") == "2012-10-17"
        and statement.keys() == {"Effect", "Action", "Resource"}
        and statement.get("Effect") == "Allow"
        and statement.get("Action") == "execute-api:Invoke"
        and isinstance(resources, list)
        and all(isinstance(resource, str) for resource in resources)
        and set(resources) == {prefix + route for route in routes},
        "The live Fleet observer role does not match the expected read-only routes.",
    )


def verified_bundle(args, config):
    session, cfn, stack, scope = _live(args, config)
    template = _live_template(cfn, stack, scope)
    companion = _companion(args, config, session, cfn, stack, scope, template)
    if companion is not None:
        return companion.bundle()
    attempt = _attempt(args, scope)
    guide.require(
        stack.get("StackStatus") in STABLE and OUTPUT in _outputs(stack),
        "Verify the Fleet workspace connection in AWS before exporting it.",
    )
    _require_observer_template(template, config["fleet"]["stage"])
    bundle = guide.fleet_connection_bundle(args, config)
    bootstrap = _parameter_rows(stack).get(BOOTSTRAP, {}).get("ParameterValue")
    guide.require(
        guide.matches(guide.CONSOLE_ROLE, bootstrap),
        "AWS did not report the workspace role configured for this Fleet.",
    )
    if attempt is not None:
        guide.require(
            bootstrap == attempt["bootstrap_role_arn"]
            and _workspace_digest(bootstrap, bundle["externalId"]) == attempt["workspace_sha256"],
            "The Fleet connection changed or belongs to another workspace.",
        )
    _verify_live_role(session, stack, bundle, bootstrap)
    return bundle


def export_connection(args, config, *, present=False):
    from .fleet_workspace_companion import journal_args

    return fleet_installation.save_connection(
        journal_args(args), verified_bundle(args, config), present=present
    )


def handoff_status(args, config, *, stack=None):
    """Only classify a saved export as ready after a fresh read. No files are written."""
    from .fleet_workspace_companion import journal_plan
    from .regional_install import REGIONAL_FAILURES

    path = guide.companion(journal_plan(args), "fleet", "connection.json")
    try:
        if path.exists() or path.is_symlink():
            saved = guide.read_json(path, private=True)
            if guide.encode(saved) != guide.encode(verified_bundle(args, config)):
                return "export-unverified"
            return "file-ready-to-import"
        if (
            not getattr(args, "workspace_sha256", None)
            and stack is not None
            and OUTPUT in _outputs(stack)
        ):
            return "ready-to-export"
        if _read(args, "attempt") is not None:
            return "setup-started"
    except REGIONAL_FAILURES:
        return "export-unverified"
    return "setup-skipped"


def _workspace_field(wizard, label, hidden):
    # Never record these fields in the wizard draft or supply them as prompt defaults.
    if not hidden:
        return wizard.ask(label)
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(f"{label} (hidden): ").strip()
        except getpass.GetPassWarning:
            raise guide.FleetManagerError(
                "Hidden input is unavailable. Use the private installer input file."
            ) from None
    if value.casefold() == "/back":
        raise wizard.Back
    if value.casefold() == "/exit":
        raise EOFError
    return value


def _workspace_input(wizard, temporary):
    print()
    wizard.print_wrapped(
        "In the Control Plane website", indent="1  ", continuation="   ", color="1"
    )
    wizard.print_wrapped(
        "Open Fleet Manager → Setup → Connect an existing Fleet Manager in your workspace. "
        "The Role ARN and External ID identify which workspace can read this Fleet."
    )
    wizard.print_wrapped(
        "Copy PlatformBootstrapRoleArn and the full PlatformExternalId, even if it wraps."
    )
    print()
    wizard.print_wrapped("In this terminal", indent="2  ", continuation="   ", color="1")
    wizard.print_wrapped(
        "Paste one value at a time. Input is visible and may stay in scrollback. "
        "At Role ARN, you can enter a private installer input file path or /paste to hide input."
    )
    wizard.print_wrapped("Enter on an empty field pauses setup. Use /back to go back.")
    hidden = False
    while True:
        role = _workspace_field(wizard, "Role ARN", hidden)
        if not role:
            return None
        if not hidden and role.casefold() == "/paste":
            hidden = True
            wizard.print_wrapped("Input is hidden. Review will show the role ARN.")
            continue
        if not guide.matches(guide.CONSOLE_ROLE, role):
            # Keep the former direct file-path input without echoing malformed identifiers
            # in filesystem errors. Validate and pin the original private file as before.
            if not hidden and not role.startswith("arn:"):
                try:
                    path = wizard.setup_path(role)
                    if path.is_file() or role.startswith(("/", "./", "../", "~/")):
                        return wizard._read_bootstrap(path)
                except (OSError, ValueError):
                    wizard.print_wrapped("Check the private installer input file path.", color="33")
                    continue
                except guide.FleetManagerError as error:
                    wizard.print_wrapped(str(error), color="33")
                    continue
            wizard.print_wrapped(
                "Check Role ARN. Copy the full arn:aws:iam::…:role/… from this workspace.",
                color="33",
            )
            continue
        while True:
            try:
                external = _workspace_field(wizard, "External ID", hidden)
            except wizard.Back:
                break
            if not external:
                return None
            if guide.matches(guide.CONSOLE_EXTERNAL_ID, external):
                path = guide.private_write(
                    Path(temporary) / "workspace.json",
                    {"bootstrap_role_arn": role, "external_id": external},
                )
                return wizard._read_bootstrap(path)
            wizard.print_wrapped(
                "Check External ID. Copy opencdr-v1- and all 64 characters that follow it.",
                color="33",
            )


def _access_review(wizard, fleet, role, companion_stack):
    print()
    wizard.print_wrapped(f"Existing Control Plane role · {role}")
    wizard.print_wrapped(
        f"Target Fleet · {fleet['account_id']} · {fleet['region']} · stage {fleet['stage']}"
    )
    if companion_stack:
        wizard.print_wrapped(f"Separate workspace stack · {companion_stack}")
    wizard.print_wrapped(
        "The new Fleet observer role lets this workspace read Fleet status, agents and "
        "detections. It cannot trigger response actions through this connection."
    )
    change = "create a separate workspace stack" if companion_stack else "update the Fleet stack"
    wizard.print_wrapped(
        f"AWS will {change}, add the read-only observer role and store the connection "
        "in Secrets Manager. Storage and requests may incur charges."
    )


class _ConnectionApproval:
    """Bind a single interactive decision to a directly acknowledged AWS request."""

    def __init__(self, wizard, args, config, temporary):
        self.wizard, self.args, self.config = wizard, args, config
        self.path = Path(temporary) / "proposal.json"
        self.attempt_pin = self.review_pin = self.expires_at = None

    def confirm(self, attempt):
        fleet = self.config["fleet"]
        companion = attempt.get("companion", {}).get("stack_name")
        proposal = {
            "fleet": {key: fleet[key] for key in ("account_id", "region", "stage")},
            "attempt": attempt,
            "changes": ADDITIONS,
        }
        guide.private_write(self.path, proposal)
        pin = artifacts.sha256(guide.encode(proposal))
        _access_review(self.wizard, fleet, attempt["bootstrap_role_arn"], companion)
        self.wizard.print_wrapped(
            "OpenCDR will prepare the AWS changes and apply them automatically only if "
            "they match this review."
        )
        self.wizard.confirm(
            self.path,
            pin,
            "Create this workspace connection?",
            action="Create workspace connection",
            show_review=False,
        )
        self.expires_at = time.monotonic() + POLL_LIMIT * POLL_SECONDS
        # A decision can take time. Check the original Fleet again before preparing.
        session, cfn, stack, scope = _live(self.args, self.config)
        guide.require(
            scope == attempt["scope"]
            and stack.get("StackStatus") in STABLE
            and _snapshot(stack) == attempt["stack_snapshot"]
            and _read(self.args, "apply-started") is None
            and _read(self.args, "prepared") is None,
            "The Fleet or workspace request changed. Check its status before continuing.",
        )
        template = _live_template(cfn, stack, scope)
        live = _companion(self.args, self.config, session, cfn, stack, scope, template)
        guide.require(
            (live is None and companion is None and _blank(stack))
            or (live is not None and live.binding == attempt.get("companion")),
            "The original Fleet observer changed. Check its status before continuing.",
        )
        self.attempt_pin = digest(attempt)

    def acknowledge(self, ack):
        # Only the response from this create call can authorize automatic execution.
        guide.require(
            self.attempt_pin == digest(ack["attempt"]),
            "The AWS request differs from the approved workspace connection.",
        )
        self.attempt_pin = None
        self.review_pin = artifacts.sha256(guide.encode({**ack, "changes": ADDITIONS}))


def _paused(wizard, args, config, state="setup-paused"):
    """Report only the local evidence, including when AWS never acknowledged a write."""
    wizard.print_wrapped("Workspace setup paused.")
    try:
        record = guide.read_review(args, "fleet", config)
        attempt = _attempt(args, _scope(args, record))
        if attempt:
            wizard.print_wrapped(f"Saved request · {attempt['name']}")
            if (_read(args, "apply-started") or {}).get("attempt") == attempt:
                wizard.print_wrapped(
                    "OpenCDR recorded an apply attempt. Check its AWS status before continuing."
                )
            elif (_read(args, "prepared") or {}).get("attempt") == attempt:
                wizard.print_wrapped(
                    "AWS acknowledged the change set. No apply attempt is recorded here."
                )
            else:
                wizard.print_wrapped("AWS preparation is unconfirmed. Keep the original request.")
    except (guide.FleetManagerError, OSError, ValueError):
        wizard.print_wrapped("The saved request could not be verified. Keep the original plan.")
    if getattr(args, "workspace_sha256", None):
        wizard.print_wrapped(
            "Run ocdr install connect, choose Connect another workspace and enter the same "
            "Role ARN and External ID to resume this request."
        )
    else:
        wizard.print_wrapped("Run ocdr install connect for this Fleet to check and resume setup.")
    return {"control_plane": state}


def _another_workspace(wizard):
    wizard.print_wrapped(
        "This Fleet already has a workspace connection. You can keep it and add another."
    )
    choice = wizard.choose(
        "Control Plane connection",
        {
            "original": "Use the original connection JSON",
            "another": "Connect another workspace · enter Role ARN and External ID",
            "exit": "Finish for now",
        },
        default="original",
    )
    if choice == "exit":
        raise wizard.Back
    return choice == "another"


def connect(plan_reference, *, another=False):
    """Run the deferred connection step for a Fleet plan, including on resume."""
    from . import guided_wizard as wizard
    from .fleet_workspace_companion import additional_args
    from .regional_install import REGIONAL_FAILURES

    wizard.terminal()
    args = Namespace(
        plan=Path(plan_reference["plan"]),
        plan_sha256=plan_reference["plan_sha256"],
        output=None,
    )
    config = guide.read_plan(args.plan, args.plan_sha256)
    guide.require(config["mode"] == "fleet", "Choose a verified Fleet Manager installation.")
    wizard.heading("Connect Fleet to the Control Plane")
    fleet = config["fleet"]
    wizard.print_wrapped(f"{fleet['account_id']} · {fleet['region']} · stage {fleet['stage']}")
    original = args
    choosing = False
    pending_approval = None
    checks = 0
    while True:
        try:
            current = status(args, config)
            step = current["state"]
            if pending_approval is not None and (
                step not in {"preparing", "ready-to-apply"}
                or checks >= POLL_LIMIT
                or time.monotonic() >= pending_approval.expires_at
            ):
                pending_approval = None
            select = False
            if args is original and step == "ready-to-export":
                saved = guide.companion(original.plan, "fleet", "connection.json")
                choosing = another or saved.exists()
                select = choosing and (another or _another_workspace(wizard))
            elif args is original and another:
                wizard.print_wrapped(
                    "Verify the original connection before adding another workspace.", color="33"
                )
                break
            if select or step == "ready-to-configure" or current.get("retry_prepare"):
                pending_approval = None
                if select:
                    wizard.print_wrapped(
                        "Enter the values from the new workspace. Your original access and "
                        "JSON file stay in place. Use the same two values to resume later."
                    )
                if current.get("retry_prepare"):
                    wizard.print_wrapped(
                        "AWS has not confirmed preparation. Use the same workspace values "
                        "to retry the original request."
                    )
                with TemporaryDirectory(prefix="ocdr-workspace-") as temporary:
                    workspace = _workspace_input(wizard, temporary)
                    if workspace is None:
                        break
                    settings, _ = guide.platform_input_file(
                        workspace["platform_connection_file"],
                        workspace["platform_connection_sha256"],
                    )
                    role = settings["bootstrap_role_arn"]
                    if select:
                        args = additional_args(original, config, role, settings["external_id"])
                        current = status(args, config)
                        if current["state"] != "ready-to-configure" and not current.get(
                            "retry_prepare"
                        ):
                            # Resume, verify or export only this specific workspace's operation.
                            continue
                    approval = _ConnectionApproval(wizard, args, config, temporary)
                    try:
                        result = prepare(args, config, workspace, approval=approval)
                    except wizard.Back:
                        if select:
                            args = original
                            another = True
                        continue
                    if (
                        approval.review_pin
                        and result["state"] in {"preparing", "ready-to-apply"}
                        and not result.get("retry_prepare")
                    ):
                        pending_approval = approval
                checks = 0
            elif step == "ready-to-apply":
                review_path, pin = Path(current["review"]), current["review_sha256"]
                review = guide.read_json(review_path, pin, private=True)
                companion_stack = current.get("companion_stack")
                role = review["attempt"]["bootstrap_role_arn"]
                if pending_approval is None:
                    _access_review(wizard, fleet, role, companion_stack)
                    wizard.confirm(
                        review_path,
                        pin,
                        "Apply the reviewed AWS changes?",
                        action="Create workspace connection",
                        show_review=False,
                    )
                else:
                    guide.require(
                        pin == pending_approval.review_pin,
                        "The AWS review differs from this request. Check the original operation.",
                    )
                pending_approval = None
                apply(args, config, pin)
                checks = 0
            elif step in {"preparing", "applying"} and checks < POLL_LIMIT:
                if checks % 6 == 0:
                    wizard.print_wrapped(
                        f"{current['message']} Next check in {POLL_SECONDS} seconds. "
                        "Ctrl+C pauses monitoring."
                    )
                time.sleep(POLL_SECONDS)
                checks += 1
            elif step == "ready-to-export":
                path = export_connection(args, config, present=True)
                from . import fleet_reporting_setup

                fleet_reporting_setup.after_connect(args, config, path)
                if args is not original:
                    wizard.print_wrapped(
                        "Use this JSON in the workspace that supplied these values. "
                        "Your original connection is unchanged."
                    )
                    wizard.print_wrapped(
                        "If the platform reports FLEET-02, ask its administrator to authorize "
                        "this workspace’s observer role and External ID."
                    )
                result = {"control_plane": "connection-file-saved", "connection": path}
                if current.get("companion_stack"):
                    result["companion_stack"] = current["companion_stack"]
                return result
            else:
                wizard.print_wrapped(current.get("message") or f"Workspace connection · {step}.")
                if (
                    wizard.choose(
                        "Next step", ["Do this later", "Check status"], default="Do this later"
                    )
                    == "Do this later"
                ):
                    return _paused(wizard, args, config, step)
                checks = 0
        except (wizard.Back, wizard.ApprovalDeclined, EOFError, KeyboardInterrupt):
            break
        except REGIONAL_FAILURES as error:
            pending_approval = None
            try:
                if wizard._refresh_sso(fleet["profile"], error):
                    continue
                print(wizard._setup_error(error))
                if (
                    wizard.choose(
                        "Control Plane connection",
                        ["Do this later", "Check status"],
                        default="Do this later",
                    )
                    == "Do this later"
                ):
                    break
            except (wizard.Back, EOFError, KeyboardInterrupt):
                break
    if choosing and args is original:
        wizard.print_wrapped("Your original workspace connection is unchanged.")
        return {"control_plane": "setup-paused"}
    return _paused(wizard, args, config)
