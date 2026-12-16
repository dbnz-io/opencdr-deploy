"""Reviewed account-local EventBridge forwarding without a Core source checkout."""

from __future__ import annotations

import json
import re
import uuid
from importlib.resources import files
from pathlib import Path

import yaml
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from . import deployment_template
from . import guided_install as guide
from .fleet_api import FleetManagerError
from .sso_access import open_session

SCHEMA = "opencdr.regional-forwarding/v1"

# Canonical deployment_template.digest pins, independent of claims and live AWS responses.
LEGACY_FORWARDER = "0ac375eb0494746edb20fb25e7d53fe6f654c2ccc8488eb0f220c07f94bec85f"
FORWARDER = "2d12e49ef05c5fcbe186ede548e9e26fcc4200fec369135fe3924b2f8e83cf34"
CONFIGURABLE_FORWARDER = "b08e4ad24469b8f8f86160548470064af23f742966319a79cc60ed6a00005a35"
TRAIL = "CloudTrailEnabled"
FINDINGS = "GuardDutyFindingsEnabled"
SOURCE_DEFAULTS = {TRAIL: "true", FINDINGS: "true"}
FINDINGS_PATTERN = "7356ca22973bbf4b539eb508a2626432d75592398f3c87fee9e980ffc746268d"
LEGACY_TRAIL_PATTERN = "975d2678ff162c46679f869d4fa562ecb28bc55e3a99af4702224ed6209a9f34"
TRAIL_PATTERN = "5455fba5b94e20ffcceb387971ee414b30cff815e10168ec41a311891cbacfcc"
# release_builder.portable replaces five literal eventSource suffixes with Fn::Sub.
PORTABLE_TRAIL_PATTERN = "60f6eff6624b06cbc9946ecd44d34efc60d2480fc5df72c51167476be10c5e4e"
READ_MANAGEMENT = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"

CONFIG = Config(
    connect_timeout=4,
    read_timeout=12,
    retries={"total_max_attempts": 1},
    ignore_configured_endpoint_urls=True,
)
COMPLETE = {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
GUID = r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
DENIED = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedException",
    "ForbiddenException",
    "UnrecognizedClientException",
}
CHANGE_MISSING = {"ChangeSetNotFound", "ChangeSetNotFoundException"}


class CloudRequestError(FleetManagerError):
    def __init__(self, action, code):
        super().__init__(f"AWS {action} returned {code}")
        self.action = action
        self.code = code


class TemplateLoader(yaml.SafeLoader):
    """Read only the CloudFormation intrinsics used by the bundled template."""


def _intrinsic(loader, tag, node):
    if tag in ("If", "Equals"):
        return {"Fn::" + tag: loader.construct_sequence(node, deep=True)}
    value = loader.construct_scalar(node)
    if tag == "Ref":
        return {"Ref": value}
    if tag == "Sub":
        return {"Fn::Sub": value}
    if tag == "GetAtt":
        return {"Fn::GetAtt": value.split(".", 1)}
    raise ValueError("Unsupported forwarding template intrinsic")


TemplateLoader.add_multi_constructor("!", _intrinsic)


def _source_parameter():
    return {"Type": "String", "AllowedValues": ["true", "false"], "Default": "true"}


def _source_condition(name):
    return {"Fn::Equals": [{"Ref": name}, "true"]}


def _configurable_template():
    """Pin the new source switches over the same reviewed regional event patterns."""
    template = _template(FORWARDER)
    template["Parameters"].update({key: _source_parameter() for key in SOURCE_DEFAULTS})
    template["Conditions"] = {
        "ForwardCloudTrail": _source_condition(TRAIL),
        "ForwardGuardDutyFindings": _source_condition(FINDINGS),
    }
    props = template["Resources"]["ForwardingRule"]["Properties"]
    pattern = props["EventPattern"]
    findings = pattern["$or"][0]
    pattern["$or"][0] = {"Fn::If": ["ForwardGuardDutyFindings", findings, {"Ref": "AWS::NoValue"}]}
    props["EventPattern"] = {"Fn::If": ["ForwardCloudTrail", pattern, findings]}
    props["State"] = {
        "Fn::If": [
            "ForwardCloudTrail",
            READ_MANAGEMENT,
            {"Fn::If": ["ForwardGuardDutyFindings", "ENABLED", "DISABLED"]},
        ]
    }
    return template


def _template(pin=FORWARDER):
    names = {
        LEGACY_FORWARDER: "cross-region-forwarder-legacy.yaml",
        FORWARDER: "cross-region-forwarder.yaml",
    }
    if pin == CONFIGURABLE_FORWARDER:
        template = _configurable_template()
    else:
        guide.require(pin in names, "Unknown regional forwarding contract")
        raw = files("opencdr_deploy").joinpath("data", names[pin]).read_text()
        template = yaml.load(raw, Loader=TemplateLoader)  # noqa: S506 — restricted SafeLoader above
    guide.require(
        deployment_template.digest(template) == pin,
        "The bundled regional forwarding template differs from its approved contract",
    )
    return template


def _aws_call(action, fn, *, missing=False, **params):
    try:
        return fn(**params)
    except ClientError as err:
        info = err.response.get("Error", {})
        code = info.get("Code", "Unknown")
        if missing and (
            code in CHANGE_MISSING
            or (
                code == "ValidationError"
                and info.get("Message") == f"Stack with id {params.get('StackName')} does not exist"
            )
        ):
            return None
        raise CloudRequestError(action, code) from None
    except BotoCoreError:
        raise CloudRequestError(action, "AWSRequestUnconfirmed") from None


def _name(scope):
    return f"opencdr-{scope['stage']}-region-forwarder"


def _stack_arn(scope, identifier, *, home=False):
    region = scope["home_region" if home else "source_region"]
    prefix = f"arn:aws:cloudformation:{region}:{scope['account_id']}:stack/"
    expected_name = (
        rf"(?:opencdr-{scope['stage']}|StackSet-[A-Za-z0-9-]+)" if home else re.escape(_name(scope))
    )
    return guide.matches(re.escape(prefix) + expected_name + "/" + GUID, identifier)


def _scope(target):
    fields = {"profile", "account_id", "home_region", "stage", "source_region"}
    guide.require(
        isinstance(target, dict)
        and fields
        <= set(target)
        <= fields | {"home_stack_id", "home_template_sha256", "source_settings"}
        and (
            "home_template_sha256" not in target
            or target.get("home_stack_id")
            and guide.matches(guide.SHA, target["home_template_sha256"])
        ),
        "Use one reviewed home Core and source Region",
    )
    guide.require(
        guide.matches(guide.PROFILE, target["profile"])
        and guide.matches(r"[0-9]{12}", target["account_id"])
        and guide.matches(guide.STAGE, target["stage"])
        and all(
            guide.matches(guide.REGION, target[key]) and "gov" not in target[key]
            for key in ("home_region", "source_region")
        )
        and target["home_region"] != target["source_region"],
        "Use distinct commercial AWS Regions in the same account",
    )
    scope = {key: target[key] for key in sorted(fields)}
    if target.get("home_stack_id"):
        guide.require(
            _stack_arn(scope, target["home_stack_id"], home=True),
            "The reviewed home Core stack is outside the selected account and Region",
        )
        scope["home_stack_id"] = target["home_stack_id"]
    if "source_settings" in target:
        settings = target["source_settings"]
        guide.require(
            "home_template_sha256" in target
            and type(settings) is dict
            and settings.keys() == SOURCE_DEFAULTS.keys()
            and all(value in ("true", "false") for value in settings.values()),
            "Use the two event source settings from the reviewed home Core",
        )
        scope["source_settings"] = dict(settings)
    return scope


def _aws(scope):
    home_region, source_region = scope["home_region"], scope["source_region"]
    session = open_session(profile_name=scope["profile"], region_name=home_region)
    sts = session.client("sts", config=CONFIG)
    caller = _aws_call("sts:GetCallerIdentity", sts.get_caller_identity)
    account = scope["account_id"]
    guide.require(
        caller.get("Account") == account
        and guide.matches(
            rf"arn:aws:(?:sts|iam)::{account}:[A-Za-z0-9+=,.@_/-]+",
            caller.get("Arn"),
        )
        and guide.matches(r"[A-Z0-9]+(?::.+)?", caller.get("UserId")),
        "AWS profile identity differs from the reviewed forwarding account",
    )
    return {
        "home": session.client("cloudformation", region_name=home_region, config=CONFIG),
        "home_events": session.client("events", region_name=home_region, config=CONFIG),
        "source": session.client("cloudformation", region_name=source_region, config=CONFIG),
        "source_events": session.client("events", region_name=source_region, config=CONFIG),
        "iam": session.client("iam", config=CONFIG),
        "principal_id": caller["UserId"].split(":", 1)[0],
    }


def _describe(cfn, identifier, *, missing=False):
    response = _aws_call(
        "cloudformation:DescribeStacks",
        cfn.describe_stacks,
        missing=missing,
        StackName=identifier,
    )
    if response is None:
        return None
    stacks = response.get("Stacks", [])
    guide.require(len(stacks) == 1, "CloudFormation did not identify one exact stack")
    return stacks[0]


def _value_map(stub, field, key, value):
    rows = stub.get(field, [])
    guide.require(
        isinstance(rows, list)
        and all(
            isinstance(row, dict)
            and isinstance(row.get(key), str)
            and isinstance(row.get(value), str)
            for row in rows
        ),
        f"AWS returned incomplete {field.lower()}",
    )
    data = {row[key]: row[value] for row in rows}
    guide.require(len(data) == len(rows), f"AWS returned duplicate {field.lower()}")
    return data


def _home(scope, aws):
    home_name = f"opencdr-{scope['stage']}"
    home_id = scope.get("home_stack_id", home_name)
    live = _describe(aws["home"], home_id)
    physical = live.get("StackId")
    parameters = _value_map(live, "Parameters", "ParameterKey", "ParameterValue")
    stage = parameters.get("Stage")
    guide.require(
        _stack_arn(scope, physical, home=True)
        and live.get("StackStatus") in COMPLETE
        and (
            physical == home_id if "home_stack_id" in scope else live.get("StackName") == home_name
        )
        and (stage == scope["stage"] or stage is None and live.get("StackName") == home_name),
        "Core home stack, stage and physical AWS identity could not be verified",
    )
    outputs = _value_map(live, "Outputs", "OutputKey", "OutputValue")
    account, region = scope["account_id"], scope["home_region"]
    bus = f"arn:aws:events:{region}:{account}:event-bus/default"
    role = outputs.get("RegionForwarderRoleArn")
    guide.require(
        outputs.get("DefaultEventBusArn") == bus
        and guide.matches(rf"arn:aws:iam::{account}:role/[A-Za-z0-9+=,.@_/-]{{1,512}}", role),
        "The home Core does not expose the expected account-local forwarding outputs",
    )
    resource = _aws_call(
        "cloudformation:DescribeStackResource",
        aws["home"].describe_stack_resource,
        StackName=physical,
        LogicalResourceId="RegionForwarderRole",
    )["StackResourceDetail"]
    role_name = role.rsplit("/", 1)[-1]
    guide.require(
        resource.get("ResourceType") == "AWS::IAM::Role"
        and resource.get("PhysicalResourceId") == role_name,
        "The home forwarding role is not owned by the verified Core stack",
    )
    _verify_home_policies(scope, aws, bus, role, role_name)
    home = {"stack_id": physical, "event_bus_arn": bus, "role_arn": role}
    if (
        "source_settings" in scope
        or "CoreConfigurationVersion" in outputs
        or parameters.keys() & SOURCE_DEFAULTS.keys()
    ):
        settings = {key: parameters.get(key) for key in SOURCE_DEFAULTS}
        guide.require(
            outputs.get("CoreConfigurationVersion") == "1"
            and stage == scope["stage"]
            and settings == scope.get("source_settings", SOURCE_DEFAULTS),
            "The home Core event sources differ from the reviewed settings",
        )
        home["source_settings"] = settings
    return home


def _verify_home_policies(scope, aws, bus, role, role_name):
    account, stage = scope["account_id"], scope["stage"]
    iam = aws["iam"]
    actual = _aws_call("iam:GetRole", iam.get_role, RoleName=role_name)["Role"]
    trust = actual.get("AssumeRolePolicyDocument", {}).get("Statement", [])
    expected_trust = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": account},
            "ArnLike": {"aws:SourceArn": f"arn:aws:events:*:{account}:rule/{_name(scope)}"},
        },
    }
    guide.require(
        actual.get("Arn") == role and trust == [expected_trust],
        "The home forwarding role trust differs from the native account and rule scope",
    )
    permission = (
        _aws_call(
            "iam:GetRolePolicy",
            iam.get_role_policy,
            RoleName=role_name,
            PolicyName="put-events-to-home-bus",
        )
        .get("PolicyDocument", {})
        .get("Statement", [])
    )
    guide.require(
        len(permission) == 1
        and set(permission[0]) == {"Effect", "Action", "Resource"}
        and permission[0]["Effect"] == "Allow"
        and permission[0]["Action"] in ("events:PutEvents", ["events:PutEvents"])
        and permission[0]["Resource"] in (bus, [bus]),
        "The home forwarding role does not grant the exact native destination bus",
    )
    observed = _aws_call(
        "events:DescribeEventBus",
        aws["home_events"].describe_event_bus,
        Name="default",
    )
    policy = json.loads(observed.get("Policy") or "{}")
    statements = [
        {key: value for key, value in row.items() if key != "Sid"}
        for row in policy.get("Statement", [])
        if row.get("Sid") == f"opencdr-{stage}-allow-region-forwarding"
    ]
    guide.require(
        observed.get("Arn") == bus
        and statements
        == [
            {
                "Effect": "Allow",
                "Principal": {"AWS": role},
                "Action": "events:PutEvents",
                "Resource": bus,
            }
        ],
        "The home event bus does not grant the exact native forwarding role",
    )


def _receiver_contract(scope, aws, home, home_pin):
    # Unpinned legacy callers may only observe or prepare the original v1 contract.
    if home_pin is None:
        guide.require(
            "source_settings" not in home, "Verify the configurable home Core release first"
        )
        return LEGACY_FORWARDER
    receiver = _template_body(aws["home"], StackName=home["stack_id"])
    guide.require(
        isinstance(receiver, dict)
        and deployment_template.digest(receiver) == home_pin
        and isinstance(receiver.get("Resources"), dict),
        "The home Core template differs from the reviewed deployment",
    )
    resources = receiver["Resources"]
    processor = resources.get("ProcessorLambdaFunction", {})
    guide.require(
        processor.get("Type") == "AWS::Lambda::Function"
        and processor.get("Properties", {}).get("FunctionName")
        == {"Fn::Sub": "opencdr-${Stage}-processor"},
        "The reviewed home Core processor is unavailable",
    )
    # Generated logical IDs depend on the release build stage. Bind the portable
    # processor names and unqualified targets instead, in both deployment modes.
    rules = [
        resource["Properties"]
        for resource in resources.values()
        if resource.get("Type") == "AWS::Events::Rule"
        and any(
            target.get("Arn") == {"Fn::GetAtt": ["ProcessorLambdaFunction", "Arn"]}
            for target in resource.get("Properties", {}).get("Targets", [])
        )
    ]
    invalid = "The home Core receiver differs from a supported forwarding contract"
    guide.require(len(rules) == 2, invalid)
    settings = home.get("source_settings")
    params = receiver.get("Parameters", {})
    conditions = receiver.get("Conditions", {})
    outputs = receiver.get("Outputs", {})
    guide.require(all(isinstance(item, dict) for item in (params, conditions, outputs)), invalid)
    if settings is not None:
        guide.require(
            outputs.get("CoreConfigurationVersion") == {"Value": "1"}
            and all(
                params.get(key) == _source_parameter()
                and conditions.get("Core" + key) == _source_condition(key)
                for key in SOURCE_DEFAULTS
            ),
            invalid,
        )
    else:
        guide.require(
            "CoreConfigurationVersion" not in outputs
            and not params.keys() & SOURCE_DEFAULTS.keys(),
            invalid,
        )
    contracts = {}
    for index in (1, 2):
        name = f"opencdr-${{Stage}}-processor-rule-{index}"
        matches = [rule for rule in rules if rule.get("Name") == {"Fn::Sub": name}]
        guide.require(len(matches) == 1, invalid)
        rule = matches[0]
        guide.require(
            set(rule) <= {"Name", "State", "EventPattern", "Targets", "EventBusName"}
            and rule.get("EventBusName", "default") == "default"
            and rule["Targets"]
            == [
                {
                    "Arn": {"Fn::GetAtt": ["ProcessorLambdaFunction", "Arn"]},
                    "Id": {"Fn::Sub": name + "-target"},
                }
            ],
            invalid,
        )
        state = rule.get("State")
        if settings is not None:
            key, enabled = (FINDINGS, "ENABLED") if index == 1 else (TRAIL, READ_MANAGEMENT)
            guide.require(state == {"Fn::If": ["Core" + key, enabled, "DISABLED"]}, invalid)
            state = enabled
        contracts[index] = (state, deployment_template.digest(rule.get("EventPattern")))
    guide.require(contracts[1] == ("ENABLED", FINDINGS_PATTERN), invalid)
    if settings is None and contracts[2] == ("ENABLED", LEGACY_TRAIL_PATTERN):
        # Preserve v1 receipts exactly, with no additional EventBridge permissions.
        return LEGACY_FORWARDER
    expected = ((READ_MANAGEMENT, TRAIL_PATTERN), (READ_MANAGEMENT, PORTABLE_TRAIL_PATTERN))
    guide.require(contracts[2] in expected, invalid)
    _verify_receiver(scope, aws["home_events"], settings or SOURCE_DEFAULTS)
    home["template_sha256"] = home_pin
    return CONFIGURABLE_FORWARDER if settings is not None else FORWARDER


def _verify_receiver(scope, events, settings):
    account, region, stage = scope["account_id"], scope["home_region"], scope["stage"]
    processor = f"arn:aws:lambda:{region}:{account}:function:opencdr-{stage}-processor"
    expected = (
        (1, "ENABLED" if settings[FINDINGS] == "true" else "DISABLED", FINDINGS_PATTERN),
        (2, READ_MANAGEMENT if settings[TRAIL] == "true" else "DISABLED", TRAIL_PATTERN),
    )
    for index, state, pattern in expected:
        name = f"opencdr-{stage}-processor-rule-{index}"
        rule = _aws_call(
            "events:DescribeRule", events.describe_rule, Name=name, EventBusName="default"
        )
        guide.require(
            rule.get("Arn") == f"arn:aws:events:{region}:{account}:rule/{name}"
            and rule.get("EventBusName", "default") == "default"
            and not rule.get("ScheduleExpression")
            and rule.get("State") == state
            and isinstance(rule.get("EventPattern"), str)
            and deployment_template.digest(json.loads(rule["EventPattern"])) == pattern,
            "The live home Core receiver rule differs from its approved contract",
        )
        page = _aws_call(
            "events:ListTargetsByRule",
            events.list_targets_by_rule,
            Rule=name,
            EventBusName="default",
        )
        guide.require(
            not page.get("NextToken")
            and page.get("Targets") == [{"Arn": processor, "Id": name + "-target"}],
            "The live home Core receiver target differs from the approved processor",
        )


def _parameters(scope, home):
    return {
        "ServiceName": "opencdr",
        "Stage": scope["stage"],
        "HomeEventBusArn": home["event_bus_arn"],
        "HomeForwarderRoleArn": home["role_arn"],
        **home.get("source_settings", {}),
    }


def _planned(scope, aws, home_pin):
    home = _home(scope, aws)
    pin = _receiver_contract(scope, aws, home, home_pin)
    template = _template(pin)
    return {
        "schema": SCHEMA,
        "scope": scope,
        "home_core": home,
        "stack_name": _name(scope),
        "principal_id": aws["principal_id"],
        "template_sha256": deployment_template.digest(template),
        "parameters": _parameters(scope, home),
        "resources": {key: item["Type"] for key, item in template["Resources"].items()},
    }


def _result(scope, state, **kwargs):
    return {
        "schema": SCHEMA,
        "scope": scope,
        "state": state,
        "configuration_verified": state == "verified",
        "event_delivery": "not-observed",
        **kwargs,
    }


def _error_result(scope, error):
    if isinstance(error, CloudRequestError):
        return _result(
            scope,
            "blocked" if error.code in DENIED else "unavailable",
            aws_action=error.action,
            aws_code=error.code,
            detail=str(error),
        )
    return _result(
        scope,
        "unavailable",
        detail="AWS client or local profile unavailable"
        if isinstance(error, BotoCoreError)
        else str(error),
    )


def _dispatch(scope, request, unconfirmed_state, action, call, **params):
    try:
        _aws_call(action, call, **params)
    except CloudRequestError as error:
        if error.code in DENIED:
            return _error_result(scope, error)
        return _result(
            scope,
            unconfirmed_state,
            request=request,
            aws_action=error.action,
            aws_code=error.code,
        )
    return None


def _record(path):
    if Path(path).exists() or Path(path).is_symlink():
        return guide.read_json(path, private=True)
    return None


def _apply_path(path):
    return Path(f"{path}.apply.json")


def _template_body(cfn, **params):
    document = _aws_call("cloudformation:GetTemplate", cfn.get_template, **params)["TemplateBody"]
    try:
        return yaml.load(document, Loader=TemplateLoader) if isinstance(document, str) else document
    except yaml.YAMLError as error:
        raise FleetManagerError("The reviewed CloudFormation template could not be read") from error


def _reviewed_changes(cfn, change):
    change_id = change["ChangeSetId"]
    page, seen, resources = change, set(), []
    while True:
        for item in page.get("Changes", []):
            row = item.get("ResourceChange", {})
            guide.require(
                item.get("Type") == "Resource" and row.get("Action") == "Add",
                "The regional forwarder may only create its reviewed resources",
            )
            resources.append((row.get("LogicalResourceId"), row.get("ResourceType")))
        cursor = page.get("NextToken")
        if not cursor:
            break
        guide.require(cursor not in seen and len(seen) < 16, "Regional change pagination failed")
        seen.add(cursor)
        page = _aws_call(
            "cloudformation:DescribeChangeSet",
            cfn.describe_change_set,
            ChangeSetName=change_id,
            NextToken=cursor,
        )
    guide.require(len(dict(resources)) == len(resources), "AWS repeated a reviewed resource")
    return dict(resources)


def _change(cfn, planned, claim):
    scope = planned["scope"]
    request = claim["request"]
    name = planned["stack_name"]
    change = _aws_call(
        "cloudformation:DescribeChangeSet",
        cfn.describe_change_set,
        missing=True,
        ChangeSetName=request,
        StackName=name,
    )
    if change is None:
        return _result(scope, "preparation-unconfirmed", request=request)
    identifier = change.get("ChangeSetId")
    prefix = (
        f"arn:aws:cloudformation:{scope['source_region']}:{scope['account_id']}:"
        f"changeSet/{request}/"
    )
    guide.require(
        guide.matches(re.escape(prefix) + GUID, identifier)
        and change.get("ChangeSetName") == request
        and change.get("StackName") == name
        and _stack_arn(scope, change.get("StackId")),
        "The forwarding change set differs from the original request",
    )
    if change.get("Status") in {"CREATE_PENDING", "CREATE_IN_PROGRESS"}:
        return _result(scope, "preparation-pending", request=request)
    if change.get("Status") != "CREATE_COMPLETE":
        return _result(scope, "failed", request=request, aws_state=change.get("Status"))
    if change.get("ExecutionStatus") != "AVAILABLE":
        return _result(scope, "apply-unconfirmed", request=request)
    guide.require(
        _value_map(change, "Parameters", "ParameterKey", "ParameterValue") == planned["parameters"]
        and _reviewed_changes(cfn, change) == planned["resources"]
        and deployment_template.digest(_template_body(cfn, ChangeSetName=identifier))
        == planned["template_sha256"],
        "AWS forwarding change set body differs from the exact review",
    )
    reviewed = {
        **planned,
        "request": request,
        "change_set_arn": identifier,
        "stack_id": change["StackId"],
    }
    return _result(
        scope,
        "ready-to-apply",
        review=reviewed,
        review_sha256=deployment_template.digest(reviewed),
    )


def _expected_rule(planned):
    """Compute the resolved rule independently of the live template and rule."""
    pin = planned["template_sha256"]
    if pin != CONFIGURABLE_FORWARDER:
        return _template(pin)["Resources"]["ForwardingRule"]["Properties"]
    branches = _template(FORWARDER)["Resources"]["ForwardingRule"]["Properties"]["EventPattern"][
        "$or"
    ]
    trail = planned["parameters"][TRAIL] == "true"
    findings = planned["parameters"][FINDINGS] == "true"
    if trail:
        return {
            "State": READ_MANAGEMENT,
            "EventPattern": {"$or": branches if findings else branches[1:]},
        }
    return {"State": "ENABLED" if findings else "DISABLED", "EventPattern": branches[0]}


def _verify_source(scope, aws, live, planned):
    name, stack_id = planned["stack_name"], live.get("StackId")
    guide.require(
        _stack_arn(scope, stack_id)
        and live.get("StackName") == name
        and _value_map(live, "Parameters", "ParameterKey", "ParameterValue")
        == planned["parameters"]
        and deployment_template.digest(_template_body(aws["source"], StackName=stack_id))
        == planned["template_sha256"],
        "The existing forwarding stack differs from the reviewed native template or destination",
    )
    events = aws["source_events"]
    rule = _aws_call(
        "events:DescribeRule",
        events.describe_rule,
        Name=name,
        EventBusName="default",
    )
    prefix = f"arn:aws:events:{scope['source_region']}:{scope['account_id']}:rule/"
    expected = _expected_rule(planned)
    guide.require(
        rule.get("Arn") == prefix + name
        and rule.get("EventBusName", "default") == "default"
        and not rule.get("ScheduleExpression")
        and rule.get("State") == expected["State"]
        and isinstance(rule.get("EventPattern"), str)
        and deployment_template.digest(json.loads(rule["EventPattern"]))
        == deployment_template.digest(expected["EventPattern"]),
        "The live forwarding rule identity, event pattern or enabled state differs from review",
    )
    target_page = _aws_call(
        "events:ListTargetsByRule",
        events.list_targets_by_rule,
        Rule=name,
        EventBusName="default",
    )
    parameters = planned["parameters"]
    outputs = _value_map(live, "Outputs", "OutputKey", "OutputValue")
    queue = f"arn:aws:sqs:{scope['source_region']}:{scope['account_id']}:{name}-dlq"
    guide.require(
        not target_page.get("NextToken")
        and outputs.get("ForwardingRuleArn") == prefix + name
        and outputs.get("ForwardingDeadLetterQueueArn") == queue
        and target_page.get("Targets")
        == [
            {
                "Id": "HomeRegionBus",
                "Arn": parameters["HomeEventBusArn"],
                "RoleArn": parameters["HomeForwarderRoleArn"],
                "DeadLetterConfig": {"Arn": queue},
                "RetryPolicy": {"MaximumEventAgeInSeconds": 86400, "MaximumRetryAttempts": 185},
            }
        ],
        "The live forwarding target, retry settings or dead-letter queue differs from review",
    )


def _observe(scope, receipt_path, aws, planned):
    cfn, name = aws["source"], planned["stack_name"]
    claim = _record(receipt_path)
    applied = _record(_apply_path(receipt_path))
    if claim is not None:
        guide.require(claim.get("plan") == planned, "The exact reviewed forwarding plan changed")
    if applied is not None:
        guide.require(
            claim is not None
            and applied.get("request") == claim.get("request")
            and _stack_arn(scope, applied.get("stack_id")),
            "The forwarding apply record differs from the original request",
        )
    live = _describe(cfn, applied["stack_id"] if applied is not None else name, missing=True)
    if live is not None and live.get("StackStatus") in COMPLETE:
        _verify_source(scope, aws, live, planned)
        return _result(scope, "verified", stack_id=live["StackId"], home_core=planned["home_core"])
    if applied is not None:
        state = live.get("StackStatus") if live is not None else None
        if state and ("FAILED" in state or "ROLLBACK" in state or state.startswith("DELETE_")):
            return _result(scope, "failed", aws_state=state, request=claim["request"])
        return _result(
            scope,
            "applying" if state == "CREATE_IN_PROGRESS" else "apply-unconfirmed",
            request=claim["request"],
        )
    if claim is not None:
        return _change(cfn, planned, claim)
    if live is not None:
        return _result(scope, "unavailable", detail="A different or pending stack owns this name")
    return _result(scope, "ready-to-prepare", review=planned)


def status(target, receipt_path):
    scope = _scope(target)
    try:
        aws = _aws(scope)
        planned = _planned(scope, aws, target.get("home_template_sha256"))
        return _observe(scope, receipt_path, aws, planned)
    except (FleetManagerError, BotoCoreError, OSError, ValueError) as error:
        return _error_result(scope, error)


def prepare(target, receipt_path):
    scope = _scope(target)
    try:
        aws = _aws(scope)
        planned = _planned(scope, aws, target.get("home_template_sha256"))
        state = _observe(scope, receipt_path, aws, planned)
        if state["state"] != "ready-to-prepare":
            return state
        request = "opencdr-forward-" + uuid.uuid4().hex
        claim = {"plan": planned, "request": request}
        try:
            guide.private_write(receipt_path, claim)
        except FileExistsError:
            return _observe(scope, receipt_path, aws, planned)
        cfn = aws["source"]
        unconfirmed = _dispatch(
            scope,
            request,
            "preparation-unconfirmed",
            "cloudformation:CreateChangeSet",
            cfn.create_change_set,
            StackName=planned["stack_name"],
            ChangeSetName=request,
            ChangeSetType="CREATE",
            ClientToken=request,
            OnStackFailure="ROLLBACK",
            TemplateBody=json.dumps(_template(planned["template_sha256"]), separators=(",", ":")),
            Parameters=[
                {"ParameterKey": key, "ParameterValue": value}
                for key, value in planned["parameters"].items()
            ],
        )
        return unconfirmed or _change(cfn, planned, claim)
    except (FleetManagerError, BotoCoreError, OSError, ValueError) as error:
        return _error_result(scope, error)


def apply(target, receipt_path, *, expected_review_sha256):
    scope = _scope(target)
    try:
        aws = _aws(scope)
        planned = _planned(scope, aws, target.get("home_template_sha256"))
        state = _observe(scope, receipt_path, aws, planned)
        if state["state"] != "ready-to-apply":
            return state
        guide.require(
            state["review_sha256"] == expected_review_sha256,
            "The original regional forwarding approval digest does not match",
        )
        reviewed = state["review"]
        claim = {
            "request": reviewed["request"],
            "stack_id": reviewed["stack_id"],
            "review_sha256": expected_review_sha256,
        }
        try:
            guide.private_write(_apply_path(receipt_path), claim)
        except FileExistsError:
            return _observe(scope, receipt_path, aws, planned)
        unconfirmed = _dispatch(
            scope,
            reviewed["request"],
            "apply-unconfirmed",
            "cloudformation:ExecuteChangeSet",
            aws["source"].execute_change_set,
            ChangeSetName=reviewed["change_set_arn"],
            ClientRequestToken=reviewed["request"],
        )
        return unconfirmed or _observe(scope, receipt_path, aws, planned)
    except (FleetManagerError, BotoCoreError, OSError, ValueError) as error:
        return _error_result(scope, error)
