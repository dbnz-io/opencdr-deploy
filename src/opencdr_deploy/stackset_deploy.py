"""Plan, execute and observe narrowly scoped, reviewed Core StackSet deployments."""

from __future__ import annotations

import base64
import json
import re
import uuid
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_read
from .artifacts import configuration_parameters, load_release, sha256
from .deployment_template import digest, materialize
from .fleet_api import FleetManagerError
from .sso_access import open_session
from .stackset_runtime_access import require_runtime_readers
from .stacksets import STACK_SET_NOT_FOUND_CODES
from .storage_bindings import METADATA_KEY

SCHEMA = "opencdr.stackset-deployment-plan/v1"
PREFIX = "opencdr-stacksets/"
_ARCHIVE_RENDERER = "regional-v1"
_ARCHIVE_NAME = "opencdr-${Stage}-archive-${AWS::AccountId}"
_REGIONAL_NAME = _ARCHIVE_NAME + "-${AWS::Region}"
# Organizations reports the member integration for both trusted access and delegation.
# The administrator service-linked role has a different trust principal.
STACKSETS_SERVICE_PRINCIPAL = "member.org.stacksets.cloudformation.amazonaws.com"
PLAN_TTL = timedelta(hours=24)
MAX_ACCOUNTS = 50
ACCOUNT = r"[0-9]{12}"
OU = r"ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}"
REGION = r"[a-z]{2,5}(?:-[a-z0-9]+)+-[1-9][0-9]{0,2}"
STAGE = r"[a-z][a-z0-9-]{0,17}"
HASH = r"[a-f0-9]{64}"
STACK_NAME = r"[A-Za-z][A-Za-z0-9-]{0,127}"
STACK_ID = rf"{STACK_NAME}:[0-9a-f]{{8}}-(?:[0-9a-f]{{4}}-){{3}}[0-9a-f]{{12}}"
BUCKET = r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
ROLE = r"arn:aws(?:-cn|-us-gov)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}"
SCOPE_FIELDS = (
    "account_id",
    "region",
    "organization_id",
    "management_account_id",
    "stack_set_name",
    "stack_set_arn",
    "stage",
    "artifact_bucket",
    "artifact_bucket_owner",
    "organizational_unit_id",
    "target_account_id",
    "call_as",
    "principal_arn",
)
PREFERENCES = {
    "FailureToleranceCount": 0,
    "MaxConcurrentCount": 1,
    "RegionConcurrencyType": "SEQUENTIAL",
    "ConcurrencyMode": "STRICT_FAILURE_TOLERANCE",
}
TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED")
IN_PROGRESS = ("RUNNING", "QUEUED", "STOPPING")
INSTANCE_STATES = (
    "PENDING",
    "RUNNING",
    "SUCCEEDED",
    "FAILED",
    "CANCELLED",
    "SKIPPED_SUSPENDED_ACCOUNT",
)
CONFIG = Config(
    connect_timeout=5,
    read_timeout=25,
    retries={"total_max_attempts": 1},
    ignore_configured_endpoint_urls=True,
)


def require(condition, message):
    if not condition:
        raise FleetManagerError(message)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def sorted_strings(value, pattern, low, high):
    require(
        isinstance(value, list)
        and low <= len(value) <= high
        and all(matches(pattern, item) for item in value)
        and len(set(value)) == len(value),
        "Use distinct, exact AWS scope identifiers",
    )
    return sorted(value)


def partition(region):
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    require(not re.match(r"us-iso|eu-iso|eusc-", region), "Unsupported AWS partition")
    return "aws"


def scope_from(value):
    require(isinstance(value, dict) and set(value) == set(SCOPE_FIELDS), "Invalid reviewed scope")
    scope = dict(value)
    for name in ("account_id", "management_account_id", "artifact_bucket_owner"):
        require(matches(ACCOUNT, scope[name]), "Use exact AWS account IDs")
    for name, pattern in (
        ("region", REGION),
        ("organization_id", r"o-[a-z0-9]{10,32}"),
        ("stage", STAGE),
        ("artifact_bucket", BUCKET),
        ("stack_set_name", STACK_NAME),
    ):
        require(matches(pattern, scope[name]), "Invalid AWS administration or release scope")
    require(len(scope["region"]) <= 32, "Invalid AWS Region")
    require(
        scope["call_as"] in ("self", "delegated-admin")
        and (scope["account_id"] == scope["management_account_id"]) == (scope["call_as"] == "self"),
        "SELF requires the organization management account and delegated mode a member account",
    )
    if scope["stack_set_arn"] is not None:
        start = set_arn_prefix(scope)
        require(
            isinstance(scope["stack_set_arn"], str)
            and scope["stack_set_arn"].startswith(start)
            and known_set_id(scope["stack_set_arn"][len(start) :], scope),
            "Use an exact StackSet ARN in the approved management account and Region",
        )
    scope["organizational_unit_id"] = sorted_strings(scope["organizational_unit_id"], OU, 1, 50)
    scope["target_account_id"] = sorted_strings(
        scope["target_account_id"], ACCOUNT, 1, MAX_ACCOUNTS
    )
    scope["principal_arn"] = sorted_strings(scope["principal_arn"], ROLE, 0, 25)
    require(
        scope["management_account_id"] not in scope["target_account_id"],
        "Service-managed StackSets cannot deploy into the Organizations management account",
    )
    require(
        all(arn.split(":")[1] == partition(scope["region"]) for arn in scope["principal_arn"]),
        "Management roles must belong to the approved AWS partition",
    )
    require(
        scope["artifact_bucket_owner"] == scope["account_id"],
        "The AWS caller must own the bucket whose immutable policy is reviewed",
    )
    return scope


def set_arn_prefix(scope):
    return (
        f"arn:{partition(scope['region'])}:cloudformation:{scope['region']}:"
        f"{scope['management_account_id']}:stackset/"
    )


def known_set_id(value, scope):
    return matches(STACK_ID, value) and value.split(":", 1)[0] == scope["stack_set_name"]


def scope_digest(scope):
    stable = {
        "region",
        "organization_id",
        "management_account_id",
        "stack_set_name",
        "stage",
        "artifact_bucket",
        "artifact_bucket_owner",
        "organizational_unit_id",
        "target_account_id",
        "principal_arn",
    }
    return digest({name: scope[name] for name in stable})


def error_code(exc):
    return exc.response.get("Error", {}).get("Code")


def client_request(scope, stack=None):
    stack = stack or scope["stack_set_arn"] or scope["stack_set_name"]
    return {
        "StackSetName": stack.rsplit("/", 1)[-1],
        "CallAs": "SELF" if scope["call_as"] == "self" else "DELEGATED_ADMIN",
    }


def client_session(profile, scope, session):
    session = session or open_session(profile_name=profile, region_name=scope["region"])
    identity = session.client("sts", config=CONFIG).get_caller_identity()
    caller = identity.get("Arn", "").split(":", 5)
    require(
        identity.get("Account") == scope["account_id"]
        and len(caller) == 6
        and caller[:2] == ["arn", partition(scope["region"])]
        and caller[2] in ("sts", "iam")
        and caller[3] == ""
        and caller[4] == scope["account_id"]
        and bool(caller[5]),
        "AWS caller does not match the reviewed account and partition",
    )
    return session


def pages(method, field, **kwargs):
    items, tokens = [], set()
    token = None
    for _ in range(30):
        page = method(**kwargs, **({"NextToken": token} if token else {}))
        values = page.get(field)
        require(isinstance(values, list), "AWS returned incomplete inventory")
        items.extend(values)
        token = page.get("NextToken")
        if token is None:
            return items
        require(
            isinstance(token, str) and 0 < len(token) <= 4096 and token not in tokens,
            "AWS returned an invalid pagination token",
        )
        tokens.add(token)
    raise FleetManagerError("AWS inventory exceeded the reviewed read budget")


def verify_organization(client, scope):
    org = client.describe_organization().get("Organization", {})
    require(
        org.get("Id") == scope["organization_id"]
        and org.get("FeatureSet") == "ALL"
        and org.get("MasterAccountId") == scope["management_account_id"],
        "AWS Organizations owner or feature set does not match the approved scope",
    )
    principals = pages(client.list_aws_service_access_for_organization, "EnabledServicePrincipals")
    require(
        any(item.get("ServicePrincipal") == STACKSETS_SERVICE_PRINCIPAL for item in principals),
        "AWS Organizations trusted access for StackSets is disabled",
    )
    if scope["call_as"] == "delegated-admin":
        delegates = pages(
            client.list_delegated_administrators,
            "DelegatedAdministrators",
            ServicePrincipal=STACKSETS_SERVICE_PRINCIPAL,
        )
        require(
            any(
                item.get("Id") == scope["account_id"]
                and item.get("State", item.get("Status")) == "ACTIVE"
                for item in delegates
            ),
            "The approved caller is not an active StackSets delegated administrator",
        )
    parents = {}
    for account in scope["target_account_id"]:
        state = client.describe_account(AccountId=account).get("Account", {})
        require(
            state.get("Id") == account and state.get("State", state.get("Status")) == "ACTIVE",
            "An approved account is missing or inactive",
        )
        rows = pages(client.list_parents, "Parents", ChildId=account)
        require(
            len(rows) == 1
            and rows[0].get("Type") == "ORGANIZATIONAL_UNIT"
            and rows[0].get("Id") in scope["organizational_unit_id"],
            "An approved account is outside the reviewed organizational units",
        )
        parents[account] = rows[0]["Id"]
    require(
        set(parents.values()) == set(scope["organizational_unit_id"]), "An approved OU is unused"
    )
    return parents


def require_core_retention(template):
    """Enforce the same storage contract during selection and deployment."""
    resources = template["Resources"]
    retain_generated_bucket(template)
    data_resources = {"AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable", "AWS::S3::Bucket"}
    require(
        all(
            item.get("DeletionPolicy") == item.get("UpdateReplacePolicy") == "Retain"
            for item in resources.values()
            if item.get("Type") in data_resources
        ),
        "StackSets require retention for every persistent Core resource; use a hardened release",
    )


def _regional_archive(template, scope):
    """Qualify only known global names. Never rewrite unrelated references or filters."""
    body = json.dumps(template)
    names = (
        ("ArchiveBucket", "AWS::S3::Bucket", "BucketName", _ARCHIVE_NAME),
        ("OpsDashboard", "AWS::CloudWatch::Dashboard", "DashboardName", "opencdr-${Stage}-ops"),
        ("CostBudget", "AWS::Budgets::Budget", "BudgetName", "opencdr-${Stage}-monthly-cost"),
    )
    for logical, kind, key, original in names:
        if logical not in template["Resources"]:
            continue
        resource = template["Resources"][logical]
        props = resource.get("Properties")
        if logical == "CostBudget" and isinstance(props, dict):
            props = props.get("Budget")
        regional = original + "-${AWS::Region}"
        require(
            resource.get("Type") == kind
            and "Condition" not in resource
            and isinstance(props, dict)
            and props.get(key) in ({"Fn::Sub": original}, {"Fn::Sub": regional})
            and body.count(original) == 1,
            f"Review the Core {logical} name and references before regional installation",
        )
        props[key] = {"Fn::Sub": regional}
    for account in scope["target_account_id"]:
        name = f"opencdr-{scope['stage']}-archive-{account}-{scope['region']}"
        require(
            matches(BUCKET, name) and name != scope["artifact_bucket"],
            "Choose a shorter stage or a separate artifact bucket for the regional archive",
        )


def source_template(
    directory, release_hash, scope, *, regional_archive=False, configuration=None, retained=None
):
    manifest, template = load_release(directory, release_hash)
    require(manifest["product"] == "opencdr", "StackSets deploy a reviewed OpenCDR Core release")
    runtime = (Path(directory) / "runtime.zip").read_bytes()
    raw_template = (Path(directory) / "template.json").read_bytes()
    require(
        len(raw_template) <= 1_000_000
        and sha256(raw_template) == manifest["files"]["template.json"]
        and json.loads(raw_template) == template,
        "Template changed after release validation",
    )
    require(
        len(runtime) <= 250_000_000 and sha256(runtime) == manifest["files"]["runtime.zip"],
        "Runtime changed after release validation",
    )
    require(
        "Transform" not in template and b'"Fn::Transform"' not in raw_template,
        "Service-managed StackSets require a template without transforms",
    )
    require(METADATA_KEY not in template.get("Metadata", {}), "Recovered storage is not greenfield")
    require_core_retention(template)
    resources = template["Resources"]
    require(
        all(
            item.get("Type") not in {"AWS::CloudFormation::Stack", "AWS::CloudFormation::Macro"}
            for item in resources.values()
        ),
        "Service-managed StackSets require a template without nested stacks or macros",
    )
    code = {"S3Bucket": {"Ref": "ArtifactBucket"}, "S3Key": {"Ref": "ArtifactKey"}}
    functions = [item for item in resources.values() if item.get("Type") == "AWS::Lambda::Function"]
    require(
        functions and all(item.get("Properties", {}).get("Code") == code for item in functions),
        "All Core runtime functions must bind the exact reviewed release ZIP",
    )
    root = f"{PREFIX}opencdr/{manifest['version']}/{release_hash}"
    parameters = {
        "Stage": scope["stage"],
        "ArtifactBucket": scope["artifact_bucket"],
        "ArtifactKey": root + "/runtime.zip",
        "LegacyApiEnabled": "false",
        "ManagementPrincipalArns": ",".join(scope["principal_arn"]),
        "PreserveRoleNames": "false",
    }
    if configuration is not None:
        require(
            scope["stack_set_arn"] is None,
            "A runtime upgrade cannot change the reviewed Core configuration.",
        )
        parameters.update(configuration_parameters(template, configuration, stackset=True))
    if retained is not None:
        from . import core_config

        require(
            scope["stack_set_arn"] is not None
            and isinstance(retained, dict)
            and retained
            and retained.keys() <= core_config.PARAMETER_NAMES
            and all(isinstance(value, str) for value in retained.values()),
            "Only retain known Core settings on a runtime upgrade.",
        )
        core_config.validate_parameters(retained, template, stackset=True)
        parameters.update(retained)
    require(
        all(
            "Default" in spec
            for name, spec in template["Parameters"].items()
            if name not in parameters
        ),
        "Core release requires parameters outside the StackSet deployment contract",
    )
    # Templates without the shipped naming contract keep their existing names.
    # A literal custom bucket alone is not a reason to transform a release.
    qualify = regional_archive and (
        "OpsDashboard" in resources
        or "CostBudget" in resources
        or resources.get("ArchiveBucket", {}).get("Properties", {}).get("BucketName")
        in ({"Fn::Sub": _ARCHIVE_NAME}, {"Fn::Sub": _REGIONAL_NAME})
    )
    if qualify:
        require("ArchiveBucket" in resources, "Review the regional Core archive bucket")
        _regional_archive(template, scope)
    deployed = materialize(template, parameters)
    body = json.dumps(deployed, sort_keys=True, separators=(",", ":")).encode()
    require(len(body) <= 1_000_000, "Materialized Core template exceeds the AWS limit")
    artifact = {
        "manifest_sha256": release_hash,
        "version": manifest["version"],
        "runtime_sha256": manifest["files"]["runtime.zip"],
        "runtime_key": parameters["ArtifactKey"],
        "template_sha256": sha256(body),
        "template_key": root + "/templates/" + sha256(body) + ".json",
        "parameters": parameters,
    }
    if configuration is not None:
        artifact["configuration"] = configuration
    if retained is not None:
        artifact["retained_parameters"] = retained
    if qualify:
        artifact["archive_naming"] = _ARCHIVE_RENDERER
    return artifact, deployed, runtime, body


def reviewed_source(directory, native):
    """Old approvals, including parallel CREATEs, replay the original bytes."""
    artifact = native["artifact"]
    rendered = source_template(
        directory,
        artifact["manifest_sha256"],
        native["scope"],
        regional_archive=artifact.get("archive_naming") == _ARCHIVE_RENDERER,
        configuration=artifact.get("configuration"),
        retained=artifact.get("retained_parameters"),
    )
    require(rendered[0] == artifact, "Local release no longer matches the reviewed plan")
    return rendered


def retain_generated_bucket(template):
    """Retain only Serverless's recognized internal AES256 publication bucket."""
    name = "ServerlessDeploymentBucket"
    resources = template["Resources"]
    expected = {
        "Type": "AWS::S3::Bucket",
        "Properties": {
            "BucketEncryption": {
                "ServerSideEncryptionConfiguration": [
                    {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                ]
            }
        },
    }
    bucket = resources.get(name)
    policy = resources.get(name + "Policy", {})
    output = template.get("Outputs", {}).get(name + "Name", {})
    if (
        bucket == expected
        and policy.get("Type") == "AWS::S3::BucketPolicy"
        and policy.get("Properties", {}).get("Bucket") == {"Ref": name}
        and output.get("Value") == {"Ref": name}
        and not any(
            name in json.dumps(item)
            for key, item in resources.items()
            if key not in (name, name + "Policy")
        )
    ):
        bucket.update(DeletionPolicy="Retain", UpdateReplacePolicy="Retain")


def bucket_request(scope):
    return {
        "Bucket": scope["artifact_bucket"],
        "ExpectedBucketOwner": scope["artifact_bucket_owner"],
    }


def verify_bucket(s3, scope):
    request = bucket_request(scope)
    location = s3.get_bucket_location(**request).get("LocationConstraint") or "us-east-1"
    require(location == scope["region"], "Artifact bucket must be in the reviewed Core Region")
    require(
        s3.get_bucket_versioning(**request).get("Status") == "Enabled",
        "Artifact bucket versioning must be enabled",
    )
    policy = json.loads(s3.get_bucket_policy(**request)["Policy"])
    resource = f"arn:{partition(scope['region'])}:s3:::{scope['artifact_bucket']}/{PREFIX}*"
    expected = {
        "Effect": "Deny",
        "Principal": "*",
        "Resource": resource,
    }
    statements = [
        {key: value for key, value in entry.items() if key != "Sid"}
        for entry in policy.get("Statement", [])
        if isinstance(entry, dict)
    ]
    conditional = expected | {
        "Action": "s3:PutObject",
        "Condition": {"Null": {"s3:if-none-match": "true"}},
    }
    deletes = expected | {"Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"]}
    reversed_deletes = deletes | {"Action": list(reversed(deletes["Action"]))}
    require(
        conditional in statements and (deletes in statements or reversed_deletes in statements),
        "Artifact bucket lacks the reviewed write-once prefix policy",
    )
    try:
        rules = s3.get_bucket_lifecycle_configuration(**request).get("Rules", [])
    except ClientError as exc:
        if error_code(exc) != "NoSuchLifecycleConfiguration":
            raise
        rules = []
    for rule in rules:
        if rule.get("Status") != "Enabled":
            continue
        prefix = rule.get("Prefix", rule.get("Filter", {}).get("Prefix", ""))
        if prefix.startswith(PREFIX) or PREFIX.startswith(prefix):
            require(
                not any(
                    key in rule
                    for key in (
                        "Expiration",
                        "NoncurrentVersionExpiration",
                        "Transition",
                        "Transitions",
                        "NoncurrentVersionTransitions",
                    )
                ),
                "An S3 lifecycle rule can expire or archive released StackSet artifacts",
            )
    return policy


def check_runtime_access(s3, scope, artifact, current=None):
    """Check the ZIP readers after release selection and before any rollout mutation."""
    policy = verify_bucket(s3, scope)
    name = (current or {}).get("ExecutionRoleName")
    roles = {}
    if name:
        family = partition(scope["region"])
        roles = {
            account: f"arn:{family}:iam::{account}:role/{name}"
            for account in scope["target_account_id"]
            if account != scope["artifact_bucket_owner"]
        }
    require_runtime_readers(policy, scope, artifact, execution_role=roles)


def check_guided_readers(args):
    """Keep a known bucket access gap from consuming the guided apply attempt."""
    reviewed = read_plan(args.plan, args.plan_sha256, applying=True)
    scope = reviewed["scope"]
    if set(scope["target_account_id"]) == {scope["artifact_bucket_owner"]}:
        return
    artifact, _, _, _ = reviewed_source(args.directory, reviewed)
    session = client_session(args.profile, scope, None)
    check_runtime_access(session.client("s3", config=CONFIG), scope, artifact)


def store_blob(s3, scope, key, data, checksum):
    request = bucket_request(scope) | {"Key": key}
    expected = base64.b64encode(bytes.fromhex(checksum)).decode()
    try:
        uploaded = s3.put_object(
            **request,
            Body=data,
            IfNoneMatch="*",
            ChecksumSHA256=expected,
            ServerSideEncryption="AES256",
        )
        require(
            isinstance(uploaded.get("VersionId"), str)
            and uploaded["VersionId"] not in ("", "null"),
            "AWS did not acknowledge a versioned release artifact",
        )
    except ClientError as exc:
        if error_code(exc) not in (
            "PreconditionFailed",
            "412",
            "ConditionalRequestConflict",
            "409",
        ):
            raise
    head = s3.head_object(**request, ChecksumMode="ENABLED")
    version = head.get("VersionId")
    require(
        isinstance(version, str)
        and version not in ("", "null")
        and head.get("ChecksumSHA256") == expected
        and head.get("ContentLength") == len(data)
        and head.get("ServerSideEncryption") == "AES256",
        "Artifact object does not match the immutable, reviewed bytes",
    )


def template_url(scope, key):
    suffix = "amazonaws.com.cn" if partition(scope["region"]) == "aws-cn" else "amazonaws.com"
    return f"https://s3.{scope['region']}.{suffix}/{scope['artifact_bucket']}/{key}"


def service_managed_roles_match(current, partition, management_account_id):
    """Allow omitted role metadata or the complete StackSets service-managed pair."""
    if current.get("PermissionModel") != "SERVICE_MANAGED":
        return False
    if "AdministrationRoleARN" not in current and "ExecutionRoleName" not in current:
        return True
    admin = (
        f"arn:{partition}:iam::{management_account_id}:role/aws-service-role/"
        "stacksets.cloudformation.amazonaws.com/AWSServiceRoleForCloudFormationStackSetsOrgAdmin"
    )
    return current.get("AdministrationRoleARN") == admin and matches(
        r"stacksets-exec-[0-9a-f]{32}", current.get("ExecutionRoleName")
    )


def describe_set(cfn, scope, *, observe_auto_deploy=False):
    try:
        current = cfn.describe_stack_set(**client_request(scope))["StackSet"]
    except ClientError as exc:
        if error_code(exc) in STACK_SET_NOT_FOUND_CODES:
            return None
        raise
    set_id = current.get("StackSetId")
    require(
        known_set_id(set_id, scope)
        and current.get("StackSetARN") == set_arn_prefix(scope) + set_id
        and current.get("StackSetName") == scope["stack_set_name"]
        and (scope["stack_set_arn"] is None or scope["stack_set_arn"] == current["StackSetARN"])
        and current.get("Status") == "ACTIVE"
        and current.get("PermissionModel") == "SERVICE_MANAGED"
        and (observe_auto_deploy or current.get("AutoDeployment", {}).get("Enabled") is False)
        and current.get("ManagedExecution", {}).get("Active") is False
        and service_managed_roles_match(
            current, partition(scope["region"]), scope["management_account_id"]
        ),
        "StackSet identity, ownership model or execution preferences do not match",
    )
    return current


def current_definition(current):
    template = json.loads(current["TemplateBody"])
    parameters, tags = {}, {}
    for entry in current["Parameters"]:
        key = entry.get("ParameterKey")
        require(
            isinstance(key, str)
            and key not in parameters
            and isinstance(entry.get("ParameterValue"), str),
            "AWS returned ambiguous StackSet parameters",
        )
        parameters[key] = entry["ParameterValue"]
    for entry in current.get("Tags", []):
        key = entry.get("Key")
        require(
            isinstance(key, str) and key not in tags and isinstance(entry.get("Value"), str),
            "AWS returned ambiguous StackSet tags",
        )
        tags[key] = entry["Value"]
    return template, parameters, tags


def owned_tags(artifact, scope, creation, plan_id):
    return {
        "opencdr:manager": "opencdr-deploy-stacksets-v1",
        "opencdr:scope": scope_digest(scope),
        "opencdr:created-by-plan": creation,
        "opencdr:last-plan": plan_id,
        "opencdr:release-sha256": artifact["manifest_sha256"],
        "opencdr:template-sha256": artifact["template_sha256"],
    }


def expected_parameters(template, artifact):
    return {
        name: str(artifact["parameters"].get(name, definition.get("Default", "")))
        for name, definition in template["Parameters"].items()
    }


def operation_state(cfn, scope, current, plan, *, observing=False):
    parameters = client_request(scope, current["StackSetARN"])
    try:
        operation = cfn.describe_stack_set_operation(**parameters, OperationId=plan["plan_id"])[
            "StackSetOperation"
        ]
    except ClientError as exc:
        if error_code(exc) in ("OperationNotFound", "OperationNotFoundException"):
            return None
        raise
    status = operation.get("Status")
    require(
        operation.get("OperationId") == plan["plan_id"]
        and operation.get("StackSetId") == current["StackSetId"]
        and operation.get("Action") == plan["operation"].upper()
        and status in TERMINAL + IN_PROGRESS,
        "AWS operation identity or state does not match the reviewed deployment",
    )
    if "operation_preferences" in plan:
        actual = operation.get("OperationPreferences")
        expected = plan["operation_preferences"]
        # CloudFormation can omit ConcurrencyMode in readback, even after success.
        # Only observation tolerates its absence. Apply and replay require the full mode.
        if observing and isinstance(actual, dict) and "ConcurrencyMode" not in actual:
            expected = {k: v for k, v in expected.items() if k != "ConcurrencyMode"}
        require(
            isinstance(actual, dict)
            and actual.get("RegionOrder") in (None, [], [scope["region"]])
            and type(actual.get("FailureToleranceCount")) is int
            and type(actual.get("MaxConcurrentCount")) is int
            and {k: v for k, v in actual.items() if k != "RegionOrder"} == expected,
            "AWS did not confirm the original reviewed StackSet concurrency settings",
        )
    return status


def stack_state(cfn, scope, current):
    request = client_request(scope, current["StackSetARN"]) | {"MaxResults": 100}
    operations = pages(cfn.list_stack_set_operations, "Summaries", **request)
    operation_ids = {}
    for operation in operations:
        key, status = operation.get("OperationId"), operation.get("Status")
        require(
            matches(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", key)
            and key not in operation_ids
            and status in TERMINAL,
            "The StackSet has running or uncertain operations",
        )
        operation_ids[key] = status
    instances = pages(cfn.list_stack_instances, "Summaries", **request)
    return operation_ids, instances


def inspect_upgrade(cfn, s3, scope, current, deployed, artifact, parents, *, member_guard=False):
    require(current is not None, "The existing reviewed StackSet is unavailable")
    old, parameters, tags = current_definition(current)
    require(
        tags.get("opencdr:manager") == "opencdr-deploy-stacksets-v1"
        and tags.get("opencdr:scope") == scope_digest(scope)
        and matches(r"[0-9a-f]{32}", tags.get("opencdr:created-by-plan"))
        and matches(HASH, tags.get("opencdr:release-sha256"))
        and tags.get("opencdr:template-sha256") == digest(old),
        "Only an intact StackSet previously created by OpenCDR Deploy can be upgraded",
    )
    from .detection_activation import guarded, runtime_functions
    from .ownership_contract import require_compatible

    feed_present = ["DetectionFeedTable" in template["Resources"] for template in (old, deployed)]
    if member_guard:
        require(
            all(feed_present) and all(guarded(template) for template in (old, deployed)),
            "A guarded upgrade requires guarded detection feeds on both releases",
        )
    else:
        require(
            not any(feed_present),
            "Guarded Core feed updates require a cross-account pause and activation barrier",
        )
    require_compatible(old, deployed)
    for template in (old, deployed):
        require(
            not any(
                function.get("DurableConfig") or function.get("CapacityProviderConfig")
                for function in runtime_functions(template).values()
            ),
            "Managed Lambda execution needs a draining protocol before upgrade",
        )
    wanted = expected_parameters(deployed, artifact)
    require(
        set(parameters) == set(wanted)
        and all(key == "ArtifactKey" or parameters[key] == value for key, value in wanted.items())
        and matches(
            rf"{PREFIX}opencdr/[0-9A-Za-z.-]+/{tags['opencdr:release-sha256']}/runtime\.zip",
            parameters.get("ArtifactKey"),
        )
        and wanted["ArtifactKey"] != parameters["ArtifactKey"]
        and runtime_only(old, deployed, member_guard=member_guard),
        "A runtime-only upgrade cannot change deployment parameters or persistent resources",
    )
    operations, instances = stack_state(cfn, scope, current)
    previous = tags.get("opencdr:last-plan")
    require(operations.get(previous) == "SUCCEEDED", "The last reviewed operation did not succeed")
    rows = {}
    for item in instances:
        account = item.get("Account")
        require(
            account in parents
            and account not in rows
            and item.get("Region") == scope["region"]
            and item.get("OrganizationalUnitId") == parents[account]
            and item.get("Status") == "CURRENT"
            and item.get("StackSetId") == current["StackSetId"]
            and item.get("LastOperationId") == previous
            and isinstance(item.get("StackId"), str)
            and item["StackId"].startswith(
                f"arn:{partition(scope['region'])}:cloudformation:{scope['region']}:{account}:stack/"
            ),
            "Live stack instances do not match the exact current, owned target inventory",
        )
        detail = cfn.describe_stack_instance(
            **client_request(scope, current["StackSetARN"]),
            StackInstanceAccount=account,
            StackInstanceRegion=scope["region"],
        )["StackInstance"]
        require(
            detail.get("StackId") == item["StackId"]
            and detail.get("StackSetId") == current["StackSetId"]
            and detail.get("Status") == "CURRENT"
            and detail.get("ParameterOverrides", []) == [],
            "A target has unproven ownership, status or parameter overrides",
        )
        rows[account] = item["StackId"]
        require_unlocked(s3, scope, item["StackId"])
    require(set(rows) == set(parents), "The exact approved instance scope is incomplete")
    baseline = digest(
        {
            "stack_set": current["StackSetARN"],
            "template": digest(old),
            "parameters": parameters,
            "tags": tags,
            "operations": operations,
            "stacks": rows,
        }
    )
    return baseline, tags


def require_unlocked(s3, scope, stack_id):
    try:
        result = s3.get_object(
            **bucket_request(scope),
            Key="opencdr-recovery/locks/" + sha256(stack_id.encode()) + ".json",
        )
    except ClientError as exc:
        if error_code(exc) in ("NoSuchKey", "404"):
            return
        raise
    with closing(result["Body"]) as body:
        raw = body.read(4097)
    require(len(raw) <= 4096, "Invalid recovery lock metadata")
    lock = json.loads(raw)
    require(
        isinstance(lock, dict)
        and set(lock) == {"released_plan_sha256"}
        and matches(HASH, lock["released_plan_sha256"]),
        "A storage recovery owns this stack; finish the original recovery first",
    )


def runtime_only(old, new, *, member_guard=False):
    """Permit only materializer-renamed API deployments and the verified runtime marker."""

    def normalized(template):
        def replace(value):
            if isinstance(value, dict):
                return {names.get(key, key): replace(item) for key, item in value.items()}
            if isinstance(value, list):
                return [replace(item) for item in value]
            if isinstance(value, str):
                return re.sub(
                    r"OpencdrApiDeployment[0-9a-f]{40}", lambda m: names.get(m[0], m[0]), value
                )
            return value

        deployments = sorted(
            (digest(item), name)
            for name, item in template["Resources"].items()
            if item.get("Type") == "AWS::ApiGateway::Deployment"
        )
        names = {
            name: f"@stackset-api-deployment-{number}"
            for number, (_, name) in enumerate(deployments)
            if matches(r"OpencdrApiDeployment[0-9a-f]{40}", name)
        }
        result = replace(template)
        ownership = result.get("Metadata", {}).get("OpenCDROwnership")
        if ownership:
            ownership.pop("runtime_sha256", None)
        if member_guard:
            from .detection_activation import runtime_functions

            for function in runtime_functions(result).values():
                function["Environment"]["Variables"].pop("DETECTION_RUNTIME_ID", None)
        return result

    return normalized(old) == normalized(new)


def unique_fields(items):
    result = dict(items)
    require(len(items) == len(result), "Duplicate fields in reviewed deployment plan")
    return result


def read_plan(path, expected, *, applying=False):
    require(matches(HASH, expected), "Use the SHA-256 of the exact approved plan file")
    path = Path(path)
    require(not path.is_symlink() and path.is_file(), "Use the regular reviewed plan file")
    with path.open("rb") as stream:
        raw = stream.read(256_001)
    require(
        len(raw) <= 256_000 and sha256(raw) == expected, "Reviewed deployment plan digest mismatch"
    )
    value = json.loads(raw, object_pairs_hook=unique_fields)
    require(
        isinstance(value, dict)
        and set(value).difference({"member_barrier", "operation_preferences"})
        == {
            "schema",
            "created_at",
            "plan_id",
            "operation",
            "scope",
            "artifact",
            "organizational_parents",
            "baseline",
        }
        and value["schema"] == SCHEMA
        and matches(r"[0-9a-f]{32}", value["plan_id"])
        and value["operation"] in ("create", "update")
        and matches(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value["created_at"]),
        "Invalid reviewed deployment plan",
    )
    scope = scope_from(value["scope"])
    require(scope == value["scope"], "Reviewed AWS scope is not in its canonical form")
    if "operation_preferences" in value:
        # The entire policy is pinned in the native plan. Do not infer parallel
        # execution from the target count of a previously approved serial plan.
        require(
            value["operation"] == "create"
            and len(scope["target_account_id"]) > 1
            and digest(value["operation_preferences"]) == digest(_parallel_preferences(scope)),
            "Invalid reviewed StackSet concurrency settings",
        )
    require(
        isinstance(value["artifact"], dict)
        and (
            "archive_naming" not in value["artifact"]
            or value["artifact"]["archive_naming"] == _ARCHIVE_RENDERER
        )
        and matches(HASH, value["artifact"].get("manifest_sha256"))
        and matches(HASH, value["artifact"].get("template_sha256"))
        and isinstance(value["organizational_parents"], dict)
        and set(value["organizational_parents"]) == set(scope["target_account_id"])
        and all(
            ou in scope["organizational_unit_id"] for ou in value["organizational_parents"].values()
        ),
        "Reviewed plan lacks exact release and target identities",
    )
    if value["operation"] == "create":
        require(
            scope["stack_set_arn"] is None and value["baseline"] is None, "Invalid greenfield plan"
        )
    else:
        require(
            scope["stack_set_arn"] is not None and matches(HASH, value["baseline"]),
            "An upgrade plan requires the original StackSet and baseline",
        )
    if "member_barrier" in value:
        from .stackset_upgrade import validate_barrier

        validate_barrier(value)
    age = datetime.now(UTC) - datetime.fromisoformat(value["created_at"])
    require(
        age >= timedelta() and (not applying or age <= PLAN_TTL),
        "Reviewed deployment plan has expired",
    )
    return value


def validate_live_plan(cfn, s3, current, plan, deployed):
    scope, artifact = plan["scope"], plan["artifact"]
    if current is None:
        require(plan["operation"] == "create", "The reviewed StackSet is no longer available")
        return False, {}
    live, live_parameters, tags = current_definition(current)
    matching_submission = tags.get("opencdr:last-plan") == plan["plan_id"]
    if matching_submission:
        creation = tags.get("opencdr:created-by-plan")
        require(
            matches(r"[0-9a-f]{32}", creation)
            and (plan["operation"] != "create" or creation == plan["plan_id"])
            and all(
                tags.get(key) == value
                for key, value in owned_tags(artifact, scope, creation, plan["plan_id"]).items()
            )
            and digest(live) == artifact["template_sha256"]
            and live_parameters == expected_parameters(deployed, artifact),
            "Existing StackSet could not be bound to this exact submitted plan",
        )
        if operation_state(cfn, scope, current, plan) is not None:
            return True, tags
        if plan["operation"] == "update":
            raise FleetManagerError("Upgrade outcome is uncertain; observe the exact original plan")
        operations, instances = stack_state(cfn, scope, current)
        require(not operations and not instances, "Greenfield submission has an uncertain outcome")
        return False, tags
    require(plan["operation"] == "update", "A StackSet already exists under the reviewed name")
    baseline, tags = inspect_upgrade(
        cfn,
        s3,
        scope,
        current,
        deployed,
        artifact,
        plan["organizational_parents"],
        member_guard="member_barrier" in plan,
    )
    require(baseline == plan["baseline"], "The reviewed StackSet baseline changed before apply")
    return False, tags


def parameters_from(deployed, artifact):
    return [
        {"ParameterKey": key, "ParameterValue": value}
        for key, value in sorted(expected_parameters(deployed, artifact).items())
    ]


def _parallel_preferences(scope):
    # Strict mode with zero failure tolerance caps effective concurrency at
    # one. Soft mode stops scheduling on failure but queued accounts can finish.
    return {
        **PREFERENCES,
        "ConcurrencyMode": "SOFT_FAILURE_TOLERANCE",
        "MaxConcurrentCount": len(scope["target_account_id"]),
    }


def deployment_targets(scope, *, preferences=None):
    return {
        "DeploymentTargets": {
            "Accounts": scope["target_account_id"],
            "OrganizationalUnitIds": scope["organizational_unit_id"],
            "AccountFilterType": "INTERSECTION",
        },
        "Regions": [scope["region"]],
        "OperationPreferences": dict(PREFERENCES if preferences is None else preferences),
    }


def plan(args, session=None, *, member_profiles=None):
    """Read the exact deployment scope and return a digest-reviewable JSON plan."""
    inputs = {name: getattr(args, name) for name in SCOPE_FIELDS}
    inputs["principal_arn"] = inputs["principal_arn"] or []
    scope = scope_from(inputs)
    require(
        member_profiles is None or scope["stack_set_arn"] is not None,
        "The guarded upgrade requires the exact existing StackSet ARN",
    )
    # guided_install.prepare sets parallel_create even for one account. Never
    # infer the naming contract from persisted operation preferences.
    guided_create = (
        scope["stack_set_arn"] is None and getattr(args, "parallel_create", False) is True
    )
    artifact, deployed, _, _ = source_template(
        args.directory,
        args.sha256,
        scope,
        regional_archive=guided_create,
        configuration=getattr(args, "core_configuration", None),
    )
    try:
        session = client_session(args.profile, scope, session)
        org = session.client("organizations", config=CONFIG)
        parents = verify_organization(org, scope)
        cfn = session.client("cloudformation", config=CONFIG)
        s3 = session.client("s3", config=CONFIG)
        current = describe_set(cfn, scope)
        if scope["stack_set_arn"] is None:
            require(
                current is None, "Greenfield name already exists; automatic adoption is prohibited"
            )
            from . import cohort_scope

            cohort_scope.recheck(cfn, scope)
            baseline = None
        else:
            # Preserve an existing regional bucket on runtime-only upgrades. The
            # full template digest, ownership and resource equality are checked below.
            if current is not None:
                from . import core_config

                live, parameters, _ = current_definition(current)
                bucket = live["Resources"].get("ArchiveBucket", {})
                regional = bucket.get("Properties", {}).get("BucketName") == {
                    "Fn::Sub": _REGIONAL_NAME
                }
                # Upgrades preserve non-default settings only. The baseline and member
                # checks below still require equality for every parameter except the ZIP.
                defaults = expected_parameters(deployed, artifact)
                retained = {
                    key: value
                    for key, value in parameters.items()
                    if key in core_config.PARAMETER_NAMES and defaults.get(key) != value
                }
                if regional or retained:
                    artifact, deployed, _, _ = source_template(
                        args.directory,
                        args.sha256,
                        scope,
                        regional_archive=regional,
                        retained=retained or None,
                    )
            baseline, _ = inspect_upgrade(
                cfn,
                s3,
                scope,
                current,
                deployed,
                artifact,
                parents,
                member_guard=member_profiles is not None,
            )
        verify_bucket(s3, scope)
    except (BotoCoreError, ClientError):
        raise FleetManagerError(
            "AWS could not verify the reviewed StackSet deployment scope"
        ) from None
    result = {
        "schema": SCHEMA,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "plan_id": uuid.uuid4().hex,
        "operation": "create" if baseline is None else "update",
        "scope": scope,
        "artifact": artifact,
        "organizational_parents": parents,
        "baseline": baseline,
    }
    if guided_create and result["operation"] == "create" and len(scope["target_account_id"]) > 1:
        result["operation_preferences"] = _parallel_preferences(scope)
    if member_profiles is not None:
        from .stackset_upgrade import prepare_barrier

        result["member_barrier"] = prepare_barrier(
            result, args.profile, session, current, member_profiles
        )
    return result


def apply(args, session=None, *, member_profiles=None, before_instances=None):
    """Apply only the exact approved plan, using its stable AWS idempotency token."""
    reviewed = read_plan(args.plan, args.plan_sha256, applying=True)
    require(
        ("member_barrier" in reviewed) == (member_profiles is not None),
        "A guarded upgrade uses upgrade-apply with the approved member profiles",
    )
    artifact, deployed, runtime, body = reviewed_source(args.directory, reviewed)
    try:
        return submit(
            args.profile,
            session,
            reviewed,
            deployed,
            runtime,
            body,
            member_profiles=member_profiles,
            plan_sha256=args.plan_sha256,
            before_instances=before_instances,
        )
    except (BotoCoreError, ClientError):
        raise FleetManagerError(
            "AWS did not confirm the exact review; observe this same plan before retrying"
        ) from None


def submit(
    profile,
    session,
    reviewed,
    deployed,
    runtime,
    body,
    *,
    member_profiles=None,
    plan_sha256=None,
    before_instances=None,
):
    scope, artifact, op = reviewed["scope"], reviewed["artifact"], reviewed["plan_id"]
    session = client_session(profile, scope, session)
    cfn = session.client("cloudformation", config=CONFIG)
    s3 = session.client("s3", config=CONFIG)
    current = describe_set(cfn, scope)
    submitted, _ = validate_live_plan(cfn, s3, current, reviewed, deployed)
    if submitted:
        return {"stack_set_arn": current["StackSetARN"], "operation_id": op, "state": "submitted"}
    from . import cohort_scope

    if reviewed["operation"] == "create":
        require(
            not cohort_scope.separate(scope) or callable(before_instances),
            "Use the original guided Core installation to verify members before deployment.",
        )
        cohort_scope.recheck(cfn, scope, own_id=current["StackSetId"] if current else None)
    org = session.client("organizations", config=CONFIG)
    check_runtime_access(s3, scope, artifact, current)
    require(
        verify_organization(org, scope) == reviewed["organizational_parents"],
        "AWS Organizations membership changed after review",
    )
    if "member_barrier" in reviewed:
        from .stackset_upgrade import pause_barrier

        draining = pause_barrier(reviewed, plan_sha256, profile, session, current, member_profiles)
        if draining:
            return draining
    store_blob(s3, scope, artifact["runtime_key"], runtime, artifact["runtime_sha256"])
    store_blob(s3, scope, artifact["template_key"], body, artifact["template_sha256"])
    require(
        verify_organization(org, scope) == reviewed["organizational_parents"],
        "AWS Organizations membership changed while preparing artifacts",
    )
    current = describe_set(cfn, scope)
    submitted, tags = validate_live_plan(cfn, s3, current, reviewed, deployed)
    if submitted:
        return {"stack_set_arn": current["StackSetARN"], "operation_id": op, "state": "submitted"}

    configuration = {
        "TemplateURL": template_url(scope, artifact["template_key"]),
        "Parameters": parameters_from(deployed, artifact),
        "Capabilities": ["CAPABILITY_NAMED_IAM"],
    }
    if reviewed["operation"] == "create":
        if current is None:
            cohort_scope.recheck(cfn, scope)
            result = cfn.create_stack_set(
                **client_request(scope),
                **configuration,
                PermissionModel="SERVICE_MANAGED",
                AutoDeployment={"Enabled": False},
                ManagedExecution={"Active": False},
                ClientRequestToken=op,
                Tags=[
                    {"Key": key, "Value": value}
                    for key, value in sorted(owned_tags(artifact, scope, op, op).items())
                ],
            )
            require(
                known_set_id(result.get("StackSetId"), scope),
                "AWS did not confirm the StackSet identity",
            )
            current = describe_set(cfn, scope)
            require(
                current is not None and current["StackSetId"] == result["StackSetId"],
                "AWS could not read back the created StackSet",
            )
            submitted, _ = validate_live_plan(cfn, s3, current, reviewed, deployed)
            if submitted:
                return {
                    "stack_set_arn": current["StackSetARN"],
                    "operation_id": op,
                    "state": "submitted",
                }
        # A previous attempt may have stopped after creating an empty StackSet.
        # Never repeat greenfield member checks on an already submitted operation.
        if before_instances is not None:
            before_instances(reviewed)
            require(
                verify_organization(org, scope) == reviewed["organizational_parents"],
                "AWS Organizations membership changed during the final member checks",
            )
        cohort_scope.recheck(cfn, scope, own_id=current["StackSetId"])
        if before_instances is not None:
            # Member reads can take time. Re-read the exact empty set before
            # dispatch, including its template, tags and any concurrent submission.
            current = describe_set(cfn, scope | {"stack_set_arn": current["StackSetARN"]})
            require(current is not None, "The reviewed StackSet disappeared during member checks")
            submitted, _ = validate_live_plan(cfn, s3, current, reviewed, deployed)
            if submitted:
                return {
                    "stack_set_arn": current["StackSetARN"],
                    "operation_id": op,
                    "state": "submitted",
                }
        # AWS may only expose the generated execution role after creating the set.
        check_runtime_access(s3, scope, artifact, current)
        result = cfn.create_stack_instances(
            **client_request(scope, current["StackSetARN"]),
            **deployment_targets(scope, preferences=reviewed.get("operation_preferences")),
            OperationId=op,
        )
    else:
        tags.update(owned_tags(artifact, scope, tags["opencdr:created-by-plan"], op))
        if "member_barrier" in reviewed:
            from .stackset_upgrade import claim_submission, verify_paused

            verify_paused(reviewed, plan_sha256, profile, session, current, member_profiles)
            require(
                verify_organization(org, scope) == reviewed["organizational_parents"],
                "AWS Organizations membership changed while checking the paused members",
            )
            claim_submission(s3, reviewed, plan_sha256)
        result = cfn.update_stack_set(
            **client_request(scope, current["StackSetARN"]),
            **configuration,
            **deployment_targets(scope),
            OperationId=op,
            Tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
        )
    require(result.get("OperationId") == op, "AWS did not confirm the reviewed operation ID")
    return {"stack_set_arn": current["StackSetARN"], "operation_id": op, "state": "submitted"}


def observe(args, session=None, *, include_auto_deploy=False):
    """Report the original reviewed AWS operation and its per-target results."""
    reviewed = read_plan(args.plan, args.plan_sha256)
    scope = reviewed["scope"]
    with stackset_read.checking(args.profile, scope, "sts:GetCallerIdentity"):
        session = client_session(args.profile, scope, session)
    with stackset_read.checking(args.profile, scope, "cloudformation:DescribeStackSet"):
        cfn = session.client("cloudformation", config=CONFIG)
        current = describe_set(cfn, scope, observe_auto_deploy=include_auto_deploy)
        require(current is not None, "The reviewed StackSet operation is not yet available")
        live, parameters, tags = current_definition(current)
        require(
            tags.get("opencdr:scope") == scope_digest(scope)
            and tags.get("opencdr:manager") == "opencdr-deploy-stacksets-v1"
            and (
                reviewed["operation"] == "update"
                or tags.get("opencdr:created-by-plan") == reviewed["plan_id"]
            ),
            "The StackSet is not bound to the reviewed scope",
        )
    with stackset_read.checking(args.profile, scope, "cloudformation:DescribeStackSetOperation"):
        status = operation_state(cfn, scope, current, reviewed, observing=True)
        require(status is not None, "The original AWS operation is not yet available")
    with stackset_read.checking(args.profile, scope, "cloudformation:ListStackSetOperationResults"):
        rows = pages(
            cfn.list_stack_set_operation_results,
            "Summaries",
            **client_request(scope, current["StackSetARN"]),
            OperationId=reviewed["plan_id"],
            MaxResults=100,
        )
    targets, failed_reads = {}, set()
    for row in rows:
        account, state = row.get("Account"), row.get("Status")
        require(
            account in scope["target_account_id"]
            and account not in targets
            and row.get("Region") == scope["region"]
            and state in INSTANCE_STATES,
            "AWS reported an unexpected target outcome",
        )
        targets[account] = state
        # Never echo CloudFormation's free-form reason, which can include credentials.
        reason = row.get("StatusReason")
        if state == "FAILED" and isinstance(reason, str):
            message = reason[:4096].lower()
            if "getobject" in message and "s3" in message and "accessdenied" in message:
                failed_reads.add(account)
    verified = (
        status == "SUCCEEDED"
        and len(targets) == len(scope["target_account_id"])
        and set(targets.values()) == {"SUCCEEDED"}
        and digest(live) == reviewed["artifact"]["template_sha256"]
        and tags.get("opencdr:template-sha256") == reviewed["artifact"]["template_sha256"]
        and tags.get("opencdr:release-sha256") == reviewed["artifact"]["manifest_sha256"]
        and tags.get("opencdr:last-plan") == reviewed["plan_id"]
        and parameters == expected_parameters(live, reviewed["artifact"])
    )
    result = {
        "stack_set_arn": current["StackSetARN"],
        "operation_id": reviewed["plan_id"],
        "state": status.lower(),
        "deployment_verified": verified,
        "runtime_verified": False,
        "targets": [
            {
                "account_id": account,
                "region": scope["region"],
                "state": targets.get(account, "UNKNOWN").lower(),
                **({"failure": "s3-get-object-denied"} if account in failed_reads else {}),
            }
            for account in scope["target_account_id"]
        ],
    }
    if include_auto_deploy:
        auto = current.get("AutoDeployment")
        enabled = auto.get("Enabled") if isinstance(auto, dict) else None
        if verified and type(enabled) is bool:
            result["stackset_auto_deploy"] = enabled
            result["stackset_auto_deploy_observed_at"] = datetime.now(UTC).isoformat()
    return result
