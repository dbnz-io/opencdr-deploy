"""Review-driven onboarding using the native release and StackSet workflows."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import time
import uuid
from collections import Counter
from contextlib import suppress
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import artifacts, deployment_template, stackset_deploy
from .fleet_api import FleetManagerError, aws_client, verify_account
from .sso_access import open_session

PLAN_SCHEMA = "opencdr.install-plan/v1"
REVIEW_SCHEMA = "opencdr.install-review/v1"
TARGET_FIELDS = {
    "profile",
    "account_id",
    "region",
    "stage",
    "release_directory",
    "release_sha256",
    "artifact_bucket",
    "principal_arns",
}
ORG_FIELDS = {
    "organization_id",
    "management_account_id",
    "call_as",
    "stack_set_name",
    "organizational_unit_ids",
    "target_account_ids",
    "enrollment_mode",
}
PRODUCTS = {"core": "opencdr", "fleet": "opencdr-fleet-manager"}
ENROLLMENT_MODES = ("review-first", "automatic")
FLEET_READ_ROLES = ("PollRoleArn", "DetectionPollRoleArn", "ManagementObserverRoleArn")
PROFILE = r"[A-Za-z0-9_.@+/-][ A-Za-z0-9_.@+/-]{0,127}"
SHA = r"[a-f0-9]{64}"
REGION = r"(?:af|ap|ca|eu|il|me|mx|sa|us)(?:-[a-z]+)+-\d+"
STAGE = r"[a-z][a-z0-9-]{0,17}"
BUCKET = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
ROLE = r"arn:aws:iam::\d{12}:role/[A-Za-z0-9_+=,.@/-]+"
CONSOLE_ROLE = r"arn:aws:iam::\d{12}:role/[A-Za-z0-9_+=,.@/-]{1,512}"
CONSOLE_EXTERNAL_ID = r"opencdr-v1-[a-f0-9]{64}"
CONSOLE_REGION = r"[a-z]{2}-[a-z]+-[1-9][0-9]*"
CONSOLE_STAGE = r"[a-z][a-z0-9-]{0,31}"
PLATFORM_FIELDS = {"platform_connection_file", "platform_connection_sha256"}
DIRECT_KEY_OPTION = "enable_direct_console_api_key"


def require(condition, message):
    if not condition:
        raise FleetManagerError(message)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def private_write(path, value):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(encode(value))
        file.flush()
        os.fsync(file.fileno())
    return path


def read_pinned_json(path, expected=None, *, private=False):
    def private_opener(file_path, flags):
        return os.open(file_path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(path, "rb", opener=private_opener if private else None) as file:
        if private:
            state = os.fstat(file.fileno())
            require(
                stat.S_ISREG(state.st_mode)
                and state.st_uid == os.geteuid()
                and not state.st_mode & 0o077,
                "Use a regular bootstrap file readable only by its owner. Save it in a "
                "private folder and protect the file with chmod 600",
            )
        raw = file.read(4_000_001)
    require(len(raw) <= 4_000_000, "The installation file exceeds the local size limit")
    pin = artifacts.sha256(raw)
    if expected is not None:
        require(matches(SHA, expected) and pin == expected, "Installation file digest mismatch")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        raise FleetManagerError("The installation file is not JSON") from None
    require(isinstance(value, dict), "Use a JSON object")
    return value, pin


def read_json(path, expected=None, *, private=False):
    return read_pinned_json(path, expected, private=private)[0]


def part_scope(target):
    return {key: target[key] for key in ("profile", "account_id", "region", "stage")}


def is_reused_fleet(config):
    target = config.get("fleet")
    return isinstance(target, dict) and target.get("source") == "existing"


def reuse_fleet(registry_path, name, profile):
    from . import guided_fleet_reuse

    return guided_fleet_reuse.named(registry_path, name, profile)


def reuse_fleet_target(saved_connection, profile):
    from . import guided_fleet_reuse

    return guided_fleet_reuse.resolve_target(saved_connection, profile)


def reuse_fleet_from_install(args, config):
    """Pin a verified Fleet installed by a prior child in the same regional installation."""
    from . import guided_fleet_reuse

    target = selected_target(config, "fleet")
    if is_reused_fleet(config):
        guided_fleet_reuse.verify(target)
        return target
    record = read_review(args, "fleet", config)
    _, _, verified = verify_stack(record, target)
    require(verified, "Finish the original Fleet installation before reusing it")
    binding, _, _, _ = guided_fleet_reuse.observe(
        part_scope(target), None, expected_stack_id=record["stack_id"]
    )
    return binding


def scope_arguments(config, fleet_roles=()):
    target, org = config["core"], config["organization"]
    return {
        "account_id": target["account_id"],
        "region": target["region"],
        "stage": target["stage"],
        "artifact_bucket": target["artifact_bucket"],
        "artifact_bucket_owner": target["account_id"],
        "principal_arn": sorted(set(target["principal_arns"]) | set(fleet_roles)),
        "organization_id": org["organization_id"],
        "management_account_id": org["management_account_id"],
        "stack_set_name": org["stack_set_name"],
        "stack_set_arn": None,
        "call_as": org["call_as"],
        "organizational_unit_id": org["organizational_unit_ids"],
        "target_account_id": org["target_account_ids"],
    }


def validate_config(config, base):
    mode = config.get("mode")
    require(
        mode in ("fleet", "standalone", "organization"),
        "Choose Fleet, standalone Core or Organization mode",
    )
    expected = {"mode", "fleet"} if mode == "fleet" else {"mode", "core"}
    reused = is_reused_fleet(config)
    require(
        mode != "fleet" or not reused,
        "A Fleet-only installation plan must deploy a new Fleet Manager. "
        "Select an existing Fleet during Core setup.",
    )
    if mode == "organization":
        expected.update(("fleet", "organization"))
    elif reused:
        expected.add("fleet")
    require(
        set(config) == expected, "Use the exact installation config fields for the selected mode"
    )
    result = {"mode": mode}
    for part in (key for key in PRODUCTS if key in config):
        fields = config[part]
        if part == "fleet" and reused:
            from . import guided_fleet_reuse

            result[part] = guided_fleet_reuse.normalize(fields)
            continue
        allowed_fields = [TARGET_FIELDS]
        if part == "fleet":
            allowed_fields.append(TARGET_FIELDS | PLATFORM_FIELDS)
        if mode == "standalone":
            allowed_fields.append(TARGET_FIELDS | {DIRECT_KEY_OPTION})
            allowed_fields.append(TARGET_FIELDS | PLATFORM_FIELDS)
            allowed_fields.append(TARGET_FIELDS | PLATFORM_FIELDS | {DIRECT_KEY_OPTION})
        if part == "core":
            allowed_fields += [keys | {"configuration"} for keys in allowed_fields]
        require(
            isinstance(fields, dict) and set(fields) in allowed_fields,
            f"Missing or unexpected {part} fields",
        )
        for key, pattern in {
            "profile": PROFILE,
            "account_id": r"\d{12}",
            "region": REGION,
            "stage": STAGE,
            "release_sha256": SHA,
            "artifact_bucket": BUCKET,
        }.items():
            require(matches(pattern, fields[key]), f"Invalid {part} {key}")
        require(
            not fields["region"].startswith("us-gov-"),
            "Guided release installation currently supports commercial AWS Regions",
        )
        directory = fields["release_directory"]
        require(
            isinstance(directory, str) and 0 < len(directory) <= 4096,
            "Use a local release directory",
        )
        roles = stackset_deploy.sorted_strings(fields["principal_arns"], ROLE, 0, 25)
        result[part] = {
            **fields,
            "principal_arns": roles,
            "release_directory": str((Path(base) / directory).resolve()),
        }
        if "configuration" in fields:
            from . import core_config

            result[part]["configuration"] = core_config.validate(
                fields["configuration"], stackset=mode == "organization"
            )
        if DIRECT_KEY_OPTION in fields:
            require(
                type(fields[DIRECT_KEY_OPTION]) is bool,
                "Direct Console API-key access requires an explicit boolean choice",
            )
        if "platform_connection_file" in fields:
            private_path = fields["platform_connection_file"]
            require(
                isinstance(private_path, str)
                and 0 < len(private_path) <= 4096
                and matches(SHA, fields["platform_connection_sha256"]),
                "Use a private platform input file and its exact SHA-256",
            )
            require(
                not fields.get(DIRECT_KEY_OPTION, False),
                "The standalone Core IAM connection requires legacy API-key access disabled",
            )
            result[part]["platform_connection_file"] = str((Path(base) / private_path).absolute())
    if reused:
        roles = set(result["core"]["principal_arns"]) | set(result["fleet"]["read_roles"].values())
        require(len(roles) <= 25, "Too many trusted Core role principals including existing Fleet")
        require(
            not result["core"].get(DIRECT_KEY_OPTION, False),
            "Use native Core IAM access when reusing Fleet",
        )
    if mode == "organization":
        org = config["organization"]
        require(
            isinstance(org, dict) and set(org) in (ORG_FIELDS, ORG_FIELDS | {"management_profile"}),
            "Missing or unexpected Organizations fields",
        )
        require(
            org["enrollment_mode"] in ENROLLMENT_MODES,
            "Choose automatic or review-first enrollment",
        )
        if "management_profile" in org:
            require(
                org["call_as"] == "delegated-admin" and matches(PROFILE, org["management_profile"]),
                "Select an explicit management-account profile only for the delegated setup",
            )
        result["organization"] = dict(org)
        scope = stackset_deploy.scope_from(scope_arguments(result))
        result["organization"].update(
            {
                "organizational_unit_ids": scope["organizational_unit_id"],
                "target_account_ids": scope["target_account_id"],
            }
        )
    return result


def platform_input_file(path, expected=None):
    value, pin = read_pinned_json(path, expected, private=True)
    require(
        set(value) == {"bootstrap_role_arn", "external_id"}
        and matches(CONSOLE_ROLE, value["bootstrap_role_arn"])
        and matches(CONSOLE_EXTERNAL_ID, value["external_id"]),
        "Use the private bootstrap JSON downloaded from this Control Plane workspace",
    )
    return value, pin


def platform_input(target):
    if "platform_connection_file" not in target:
        return None
    return platform_input_file(
        target["platform_connection_file"],
        target["platform_connection_sha256"],
    )[0]


def stack_name(config, part):
    return f"{PRODUCTS[part]}-{config[part]['stage']}"


def plan(config, output):
    reviewed = {"schema": PLAN_SCHEMA, "config": config, "releases": {}}
    for part, product in PRODUCTS.items():
        if part not in config:
            continue
        target = config[part]
        if part == "fleet" and is_reused_fleet(config):
            reviewed["existing_fleet"] = {
                "physical_stack": target["stack_id"],
                "scope": part_scope(target),
                "api_url": target["api_url"],
                "read_roles": target["read_roles"],
                "effects": "Add individually reviewed Core registrations to this Fleet stack.",
            }
            continue
        manifest, template = artifacts.load_release(
            target["release_directory"], target["release_sha256"]
        )
        require(manifest["product"] == product, f"The pinned release is not for {part}")
        if part == "fleet" and (connection := platform_input(target)):
            require(
                "PlatformBootstrapRoleArn" in template["Parameters"]
                and template["Parameters"].get("PlatformExternalId", {}).get("NoEcho") is True,
                "Fleet release lacks reviewed private platform parameters",
            )
            reviewed["platform_observer_bootstrap_role_arn"] = connection["bootstrap_role_arn"]
        if part == "core":
            artifacts.configuration_parameters(
                template, target.get("configuration"), stackset=config["mode"] == "organization"
            )
            if connection := platform_input(target):
                from .core_console_observer import materialize_native_observer

                require(
                    config["mode"] == "standalone" and not target.get(DIRECT_KEY_OPTION, False),
                    "Use the IAM observer for a new standalone Core with legacy API keys disabled",
                )
                require(
                    stackset_deploy.partition(target["region"]) == "aws",
                    "Hosted Core IAM setup requires a commercial AWS Region",
                )
                template, _ = materialize_native_observer(template, connection)
                reviewed["core_console_iam_observer"] = {
                    "bootstrap_role_arn": connection["bootstrap_role_arn"],
                    "bootstrap_required_action": "sts:AssumeRole",
                    "observer_role_arn": (
                        f"arn:aws:iam::{target['account_id']}:"
                        f"role/opencdr-{target['stage']}-{target['region']}-console-observer"
                    ),
                    "method": "GET",
                    "path": "/management/observer/status",
                    "effect": (
                        "Adds the workspace-scoped Core health observer role and disables API keys."
                    ),
                }
            direct = target.get(DIRECT_KEY_OPTION, False)
            reviewed["direct_console_api_key"] = {
                "enabled": direct,
                "effect": (
                    "Enables the pinned release's complete legacy API-key surface, "
                    "including the read and write scopes assigned by that release. "
                    "This setting does not restrict the key to Console reads. Review "
                    "native API Gateway methods and key usage plans before approving."
                    if direct
                    else "Keeps the legacy API-key surface disabled. Use native IAM access "
                    "for this installation."
                ),
                "api_gateway_methods": [
                    {
                        "logical_id": name,
                        **{
                            key: resource["Properties"].get(key)
                            for key in ("HttpMethod", "ApiKeyRequired", "AuthorizationType")
                        },
                    }
                    for name, resource in sorted(template["Resources"].items())
                    if direct and resource["Type"] == "AWS::ApiGateway::Method"
                ],
            }
        reviewed["releases"][part] = {
            "product": product,
            "version": manifest["version"],
            "manifest_sha256": target["release_sha256"],
            "resource_types": dict(
                Counter(item["Type"] for item in template["Resources"].values())
            ),
            "stack": (
                config["organization"]["stack_set_name"]
                if part == "core" and config["mode"] == "organization"
                else stack_name(config, part)
            ),
        }
    reviewed["effects"] = {
        "prepare": (
            "Fleet and standalone Core upload the pinned release to the selected bucket "
            "and ask CloudFormation to create an unexecuted CREATE change set. "
            "Organization Core preparation reads Organizations, CloudFormation and S3 "
            "scope."
        ),
        "apply": (
            "Fleet and standalone Core require the exact reviewed CREATE change set. "
            "Organization Core uses CloudFormation service-managed StackSets for the "
            "reviewed account and OU intersection in one Region."
        ),
        "operating_costs": (
            "AWS bills the resources listed by type above, plus storage, requests, logs, "
            "data transfer and activity. Review AWS pricing and the actual change set "
            "before approving. No recurring cost estimate has been verified."
        ),
        "permissions": (
            "The selected profiles require exact AWS account access, S3 artifact access "
            "and CloudFormation permissions. Review the native named IAM resources and "
            "management role ARNs before approval."
        ),
        "core_trust": (
            "For Organization Core, the read-only native preparation adds the exact Fleet "
            "polling and observer role ARNs verified on the Fleet stack to the Core trust "
            "review. Any explicit administrator ARN is separately listed in the plan."
        ),
        "organizations": (
            "The Organization needs approved StackSets trusted access and, if selected, "
            "the exact delegated administrator. Review them separately. AWS StackSet "
            "automatic deployment stays disabled. The future "
            "enrollment choice can be handed off to Fleet after connection. Resources are "
            "retained for review when leaving future enrollment scope."
        ),
        "completion": (
            "CloudFormation success verifies infrastructure only. Core runtime activation "
            "and Fleet registration are separately verified."
        ),
    }
    if config["mode"] == "fleet":
        # The plan digest determines the CREATE change-set name. A fresh attempt
        # must have its own identity even with identical release and target inputs.
        # Resuming reads the original pinned bytes, including pre-attempt-ID plans.
        reviewed["attempt_id"] = uuid.uuid4().hex
        effects = reviewed["effects"]
        effects.pop("core_trust")
        effects.pop("organizations")
        effects.update(
            prepare=(
                "Upload the pinned release to the selected bucket and prepare a "
                "CloudFormation CREATE change set."
            ),
            apply="Apply only the exact reviewed Fleet Manager CREATE change set.",
            completion=(
                "Verify the installed Fleet Manager in AWS. Export its private "
                "Control Plane connection when configured. Core deployment is a separate step."
            ),
        )
    if is_reused_fleet(config):
        reviewed["effects"].update(
            prepare=(
                "Read and verify the selected Fleet. Prepare only the Core installation, "
                "using its native scoped rollout or reviewed CloudFormation change set."
            ),
            apply=(
                "Apply only the original Core review. Core activation and read-only Core "
                "registration with the existing Fleet receive separate reviews."
            ),
            core_trust=(
                "Core trusts the existing Fleet's exact read roles and any separately "
                "listed operator principals."
            ),
        )
    private_write(output, reviewed)
    return {
        "plan": str(output),
        "plan_sha256": artifacts.sha256(encode(reviewed)),
        "cloud_writes": False,
    }


def read_plan(path, expected):
    value = read_json(path, expected)
    require(
        value.get("schema") == PLAN_SCHEMA and isinstance(value.get("config"), dict),
        "Unsupported installation plan",
    )
    config = validate_config(value["config"], Path(path).parent)
    require(config == value["config"], "Installation config must use normalized paths and scope")
    return config


def own_session(target):
    session = open_session(profile_name=target["profile"], region_name=target["region"])
    verify_account(session, target["account_id"])
    return session


def described_stack(cfn, name):
    try:
        stacks = cfn.describe_stacks(StackName=name)["Stacks"]
    except ClientError as error:
        if (
            error.response["Error"].get("Code") == "ValidationError"
            and error.response["Error"].get("Message") == f"Stack with id {name} does not exist"
        ):
            return None
        raise
    require(len(stacks) == 1, "CloudFormation did not return a single matching stack")
    return stacks[0]


def companion(plan_path, part, suffix):
    return Path(f"{plan_path}.{part}.{suffix}")


def selected_target(config, part):
    require(
        part in PRODUCTS and part in config,
        "The selected installation part is outside the reviewed plan",
    )
    return config[part]


def changeset_details(cfn, arn):
    base = cfn.describe_change_set(ChangeSetName=arn)
    page = base
    changes = []
    seen = set()
    while True:
        for item in page.get("Changes", []):
            resource = item.get("ResourceChange", {})
            require(
                resource.get("Action") == "Add" and item.get("Type") == "Resource",
                "A new install may only add resources",
            )
            require(
                isinstance(resource.get("LogicalResourceId"), str)
                and isinstance(resource.get("ResourceType"), str),
                "CloudFormation returned an invalid resource change",
            )
            changes.append(
                {key: resource[key] for key in ("Action", "LogicalResourceId", "ResourceType")}
            )
        next_token = page.get("NextToken")
        if not next_token:
            break
        require(
            next_token not in seen and len(seen) < 100,
            "CloudFormation review pagination was incomplete",
        )
        seen.add(next_token)
        page = cfn.describe_change_set(ChangeSetName=arn, NextToken=next_token)
    require(bool(changes), "CloudFormation did not report any new resources")
    return base, sorted(changes, key=lambda item: item["LogicalResourceId"])


def review_name(plan_sha256, part):
    return "opencdr-" + artifacts.sha256(f"{plan_sha256}:{part}".encode())[:32]


def stack_prefix(target, name):
    return f"arn:aws:cloudformation:{target['region']}:{target['account_id']}:stack/{name}/"


def verify_change(cfn, record, target, name):
    arn = record["change_set_arn"]
    identifier = (
        f"arn:aws:cloudformation:{target['region']}:{target['account_id']}:"
        f"changeSet/{record['change_set_name']}/"
    )
    require(
        isinstance(arn, str) and arn.startswith(identifier),
        "The change set is outside the reviewed scope",
    )
    info, changes = changeset_details(cfn, arn)
    require(
        info.get("ChangeSetId") == arn
        and info.get("StackName") == name
        and isinstance(info.get("StackId"), str)
        and info["StackId"].startswith(stack_prefix(target, name))
        and info.get("Status") == "CREATE_COMPLETE"
        and info.get("ExecutionStatus") == "AVAILABLE",
        "The exact reviewed CREATE change set is not available",
    )
    from .detection_activation import template_body

    template = template_body(cfn, ChangeSetName=arn)
    digest = deployment_template.digest(template)
    require(digest == record["template_sha256"], "The live change-set template differs from review")
    if "configuration" in target:
        artifacts.verify_core_parameters(
            template, target["configuration"], info.get("Parameters", [])
        )
    if "detection_polling_enabled" in record:
        expected = str(record["detection_polling_enabled"]).lower()
        observed = [
            parameter.get("ParameterValue")
            for parameter in info.get("Parameters", [])
            if parameter.get("ParameterKey") == "DetectionPollingEnabled"
        ]
        require(observed == [expected], "Fleet detection polling differs from the saved review.")
    return info["StackId"], changes


def verify_stack(record, target):
    from .detection_activation import template_body

    cfn = aws_client(own_session(target), "cloudformation")
    remote = described_stack(cfn, record["stack_id"])
    require(
        remote is not None and remote.get("StackId") == record["stack_id"],
        "The original installation stack could not be verified",
    )
    state = remote.get("StackStatus", "UNKNOWN")
    verified = False
    if state in ("CREATE_COMPLETE", "UPDATE_COMPLETE"):
        template = template_body(cfn, StackName=record["stack_id"])
        verified = deployment_template.digest(template) == record["template_sha256"]
        if verified and "configuration" in target:
            artifacts.verify_core_parameters(
                template, target["configuration"], remote.get("Parameters", []), stack=remote
            )
    return cfn, remote, verified


def read_review(args, part, config, expected=None):
    require(
        part != "fleet" or not is_reused_fleet(config),
        "The selected existing Fleet has no new deployment review",
    )
    record = read_json(companion(args.plan, part, "review.json"), expected)
    target = selected_target(config, part)
    require(
        record.get("schema") == REVIEW_SCHEMA
        and record.get("plan_sha256") == args.plan_sha256
        and record.get("part") == part
        and record.get("target") == part_scope(target)
        and record.get("release_sha256") == target["release_sha256"]
        and encode(record.get("configuration")) == encode(target.get("configuration")),
        "The prepared review does not belong to this exact installation",
    )
    if part == "core" and config["mode"] == "organization":
        require(
            record.get("kind") == "stackset" and matches(SHA, record.get("native_plan_sha256")),
            "Invalid Core StackSet review",
        )
    else:
        require(
            record.get("kind") == "changeset"
            and isinstance(record.get("stack_id"), str)
            and record["stack_id"].startswith(stack_prefix(target, stack_name(config, part)))
            and record.get("change_set_name") == review_name(args.plan_sha256, part)
            and matches(SHA, record.get("template_sha256")),
            "Invalid CloudFormation CREATE review",
        )
    return record


def fleet_verified(args, config):
    target = config["fleet"]
    if is_reused_fleet(config):
        from . import guided_fleet_reuse

        guided_fleet_reuse.verify(target)
        return target["read_roles"]
    record = read_review(args, "fleet", config)
    _, stack, verified = verify_stack(record, target)
    require(
        verified,
        "Apply and verify the exact reviewed Fleet Manager before preparing or "
        "applying Organization Core",
    )
    outputs = {row["OutputKey"]: row["OutputValue"] for row in stack.get("Outputs", [])}
    roles = {key: outputs.get(key) for key in FLEET_READ_ROLES}
    require(
        all(
            matches(ROLE, arn) and arn.startswith(f"arn:aws:iam::{target['account_id']}:role/")
            for arn in roles.values()
        )
        and len(set(roles.values())) == len(FLEET_READ_ROLES),
        "The reviewed Fleet did not export distinct supported read-only Core role ARNs",
    )
    return roles


def native_args(args, config, record):
    target = config["core"]
    native_path = companion(args.plan, "core", "stackset.json")
    native_pin = record["native_plan_sha256"]
    reviewed = stackset_deploy.read_plan(native_path, native_pin)
    roles = record.get("fleet_core_read_roles", {})
    require(
        isinstance(roles, dict) and set(roles) == set(FLEET_READ_ROLES),
        "The reviewed Core plan is missing Fleet read-only role pins",
    )
    require(
        reviewed["scope"] == stackset_deploy.scope_from(scope_arguments(config, roles.values()))
        and reviewed["operation"] == "create"
        and reviewed["artifact"]["manifest_sha256"] == target["release_sha256"]
        and encode(reviewed["artifact"].get("configuration"))
        == encode(target.get("configuration")),
        "The native StackSet plan differs from the approved installation",
    )
    return argparse.Namespace(
        plan=native_path,
        plan_sha256=native_pin,
        directory=Path(target["release_directory"]),
        profile=target["profile"],
    )


class FleetTableConflict(FleetManagerError):
    def __init__(self, tables):
        self.tables = tables
        super().__init__(
            "Fleet Manager cannot create tables that already exist: "
            + ", ".join(tables)
            + ". Review the existing storage or choose a different environment."
        )


def prepare(args, config):
    part = args.part
    target = selected_target(config, part)
    require(
        part != "fleet" or not is_reused_fleet(config),
        "The reviewed installation reuses Fleet Manager. Prepare Core instead.",
    )
    path = companion(args.plan, part, "review.json")
    require(not path.exists(), "An exact prepared review already exists for this part")
    record = {
        "schema": REVIEW_SCHEMA,
        "part": part,
        "plan_sha256": args.plan_sha256,
        "target": part_scope(target),
        "release_sha256": target["release_sha256"],
    }
    if "configuration" in target:
        # Reject incompatible packages before creating any marker or contacting AWS.
        _, template = artifacts.load_release(target["release_directory"], target["release_sha256"])
        artifacts.configuration_parameters(
            template, target["configuration"], stackset=config["mode"] == "organization"
        )
        record["configuration"] = target["configuration"]
    roles = fleet_verified(args, config) if part == "core" and "fleet" in config else {}
    if roles:
        record["fleet_core_read_roles"] = roles
    if config["mode"] == "organization" and part == "core":
        native = stackset_deploy.plan(
            argparse.Namespace(
                **scope_arguments(config, roles.values()),
                parallel_create=True,
                core_configuration=target.get("configuration"),
                profile=target["profile"],
                directory=Path(target["release_directory"]),
                sha256=target["release_sha256"],
            )
        )
        from . import cohort_scope

        cohort_scope.check_install(args, config, native)
        # Include any required policy change in the same digest-pinned Core approval.
        # Complete read-only discovery before creating either exclusive review file.
        if target["artifact_bucket"] == artifacts._artifact_bucket_name(
            target["account_id"], target["region"]
        ):
            from . import guided_runtime_access

            access = guided_runtime_access.prepare(native, target["profile"])
            if access is not None:
                record["runtime_access"] = access
        private_write(companion(args.plan, part, "stackset.json"), native)
        record.update(
            kind="stackset",
            native_plan_sha256=artifacts.sha256(encode(native)),
        )
    else:
        session = own_session(target)
        cfn = aws_client(session, "cloudformation")
        name = stack_name(config, part)
        require(
            described_stack(cfn, name) is None,
            "Guided installation cannot adopt or upgrade an existing stack",
        )
        identifier = review_name(args.plan_sha256, part)
        manifest, template = artifacts.load_release(
            target["release_directory"], target["release_sha256"]
        )
        require(
            manifest["product"] == PRODUCTS[part],
            "Pinned release does not match the selected installation",
        )
        if part == "fleet":
            from . import fleet_table_check

            tables = fleet_table_check.conflicts(session, target, template)
            if tables:
                raise FleetTableConflict(tables)
        connection = platform_input(target)
        private_write(
            companion(args.plan, part, "prepare-started.json"),
            {
                "plan_sha256": args.plan_sha256,
                "part": part,
                "stack": name,
                "change_set_name": identifier,
            },
        )
        prepared = artifacts.prepare_change(
            argparse.Namespace(
                **part_scope(target),
                directory=Path(target["release_directory"]),
                sha256=target["release_sha256"],
                artifact_bucket=target["artifact_bucket"],
                legacy_api=target.get(DIRECT_KEY_OPTION, False),
                principal_arn=sorted(set(target["principal_arns"]) | set(roles.values())),
                core_configuration=target.get("configuration"),
            ),
            session,
            create_only=True,
            change_set_name=identifier,
            platform_connection=connection,
        )
        record.update(
            kind="changeset",
            change_set_name=identifier,
            change_set_arn=prepared["change_set_arn"],
            template_sha256=prepared["deployment_template_sha256"],
        )
        if "detection_polling_enabled" in prepared:
            record["detection_polling_enabled"] = prepared["detection_polling_enabled"]
        record["stack_id"], record["changes"] = verify_change(cfn, record, target, name)
    private_write(path, record)
    return {
        "review": str(path),
        "review_sha256": artifacts.sha256(encode(record)),
        "native_review": str(companion(args.plan, part, "stackset.json"))
        if record["kind"] == "stackset"
        else None,
        "release_executed": False,
    }


def apply(args, config):
    part = args.part
    target = selected_target(config, part)
    record = read_review(args, part, config, args.review_sha256)
    if part == "core" and "fleet" in config:
        require(
            fleet_verified(args, config) == record.get("fleet_core_read_roles"),
            "Fleet Core trust roles changed after review. Prepare a fresh exact "
            "review before applying",
        )
    if record["kind"] == "stackset":
        native = native_args(args, config, record)
        from . import cohort_scope

        claim = companion(args.plan, part, "apply-started.json")
        separate = cohort_scope.separate(scope_arguments(config))
        if not claim.exists():
            if separate or "configuration" in target:
                reviewed = stackset_deploy.read_plan(native.plan, native.plan_sha256, applying=True)
                if "configuration" in target:
                    # Prove the selected settings before any S3 access policy changes.
                    stackset_deploy.reviewed_source(native.directory, reviewed)
                if separate:
                    cohort_scope.check_install(args, config, reviewed)
            if "runtime_access" in record:
                from . import guided_runtime_access

                guided_runtime_access.ensure(args, native, record["runtime_access"])
            stackset_deploy.check_guided_readers(native)
            with suppress(FileExistsError):
                private_write(claim, {"review_sha256": args.review_sha256, "kind": "stackset"})
        require(
            read_json(claim).get("review_sha256") == args.review_sha256,
            "A different StackSet review was already attempted",
        )
        if separate:
            return stackset_deploy.apply(
                native,
                before_instances=lambda reviewed: cohort_scope.check_install(
                    args, config, reviewed
                ),
            )
        return stackset_deploy.apply(native)
    session = own_session(target)
    cfn = aws_client(session, "cloudformation")
    current_id, changes = verify_change(cfn, record, target, stack_name(config, part))
    require(
        current_id == record["stack_id"] and changes == record.get("changes"),
        "CloudFormation resource changes differ from review",
    )
    placeholder = described_stack(cfn, current_id)
    require(
        placeholder is not None and placeholder.get("StackStatus") == "REVIEW_IN_PROGRESS",
        "The original new-stack placeholder changed",
    )
    expected_target = target
    if part == "core" and "fleet" in config:
        # Preparation adds the verified Fleet read roles even for one linked Core.
        expected_target = {
            **target,
            "principal_arns": sorted(
                set(target["principal_arns"]) | set(record["fleet_core_read_roles"].values())
            ),
        }
    verify_runtime_artifact(session, cfn, expected_target, record["change_set_arn"])
    claim = companion(args.plan, part, "apply-started.json")
    require(
        not claim.exists(),
        "An apply attempt is already recorded. Check the original plan status before "
        "any further action",
    )
    private_write(claim, {"review_sha256": args.review_sha256, "stack_id": current_id})
    result = artifacts.execute_change(
        argparse.Namespace(
            change_set_arn=record["change_set_arn"],
            core_configuration=target.get("configuration"),
            **part_scope(target),
        ),
        session,
        create_only=True,
    )
    return {**result, "installation_verified": False}


def verify_runtime_artifact(session, cfn, target, arn):
    manifest, template = artifacts.load_release(
        target["release_directory"], target["release_sha256"]
    )
    info = cfn.describe_change_set(ChangeSetName=arn)
    if "configuration" in target:
        artifacts.verify_core_parameters(
            template, target["configuration"], info.get("Parameters", [])
        )
    parameters = {
        row["ParameterKey"]: row.get("ParameterValue") for row in info.get("Parameters", [])
    }
    key = (
        f"opencdr-releases/{manifest['product']}/{manifest['version']}/"
        f"{target['release_sha256']}/runtime.zip"
    )
    require(
        parameters.get("ArtifactBucket") == target["artifact_bucket"]
        and parameters.get("ArtifactKey") == key
        and parameters.get("Stage") == target["stage"]
        and parameters.get("LegacyApiEnabled") == str(target.get(DIRECT_KEY_OPTION, False)).lower()
        and (parameters.get("ManagementPrincipalArns") or "") == ",".join(target["principal_arns"]),
        "The live change-set parameters differ from the reviewed release scope",
    )
    if "platform_connection_file" in target and manifest["product"] == "opencdr":
        from .core_console_observer import verify_change_parameters

        verify_change_parameters(parameters, platform_input(target))
    response = aws_client(session, "s3").get_object(
        Bucket=target["artifact_bucket"],
        Key=key,
        ExpectedBucketOwner=target["account_id"],
    )
    body = response["Body"]
    try:
        raw = body.read(250_000_001)
    finally:
        body.close()
    require(
        len(raw) <= 250_000_000 and artifacts.sha256(raw) == manifest["files"]["runtime.zip"],
        "The uploaded runtime bytes differ from the reviewed release",
    )


def historical_activation(args, account, target, *, stack_id=None, member=None):
    from . import detection_activation

    path = companion(args.plan, "member", f"{account}.activation.json")
    receipt_path = companion(args.plan, "member", f"{account}.activation-receipt.json")
    if not receipt_path.is_file():
        return {}
    review = read_json(path, private=True)
    receipt = read_json(receipt_path, private=True)
    snapshot = review.get("snapshot")
    require(
        review.get("schema") == detection_activation.SCHEMA
        and review.get("action") == receipt.get("action") == "activate"
        and review.get("account_id") == account
        and review.get("region") == target["region"]
        and review.get("release_sha256") == target["release_sha256"]
        and "later_stackset" not in review
        and isinstance(snapshot, dict)
        and type(review.get("expected_revision")) is int
        and review["expected_revision"] >= 0
        and type(receipt.get("revision")) is int
        and receipt["revision"] == review["expected_revision"] + 1
        and receipt.get("applied") is True
        and receipt.get("activation_sha256") == detection_activation.digest(review),
        "Stored activation evidence differs from the reviewed Core",
    )
    if member is not None:
        verify_member_evidence(
            member, account, snapshot.get("stack_id"), review.get("stackset"), target
        )
        require(
            review.get("stack") == snapshot["stack_id"],
            "Stored activation evidence differs from the reviewed member stack",
        )
    else:
        require(
            stack_id
            and snapshot.get("stack_id") == stack_id
            and review.get("stack") in (stack_id, f"opencdr-{target['stage']}")
            and "stackset" not in review,
            "Stored activation evidence differs from the reviewed standalone stack",
        )
    return {
        "runtime_activation": "historically-applied",
        "activation_evidence": {
            "source": "private-local-receipt",
            "read_at": datetime.now(UTC).isoformat(),
            "revision": receipt["revision"],
        },
    }


def verify_member_evidence(member, account, stack_id, refs, target):
    from .stackset_activation import STACK_ID, read_receipt

    native, observed, member_stack = member
    prefix = f"arn:aws:cloudformation:{target['region']}:{account}:stack/"
    require(
        isinstance(stack_id, str)
        and stack_id.startswith(prefix)
        and matches(STACK_ID, stack_id.removeprefix(prefix))
        and isinstance(refs, dict)
        and refs.get("deployment_plan") == str(native.plan.absolute())
        and refs.get("deployment_plan_sha256") == native.plan_sha256
        and isinstance(refs.get("receipt"), str)
        and matches(SHA, refs.get("receipt_sha256")),
        "Stored member evidence differs from the reviewed Core deployment",
    )
    receipt = read_receipt(refs["receipt"], refs["receipt_sha256"])
    require(
        all(receipt[key] == observed[key] for key in ("stack_set_arn", "operation_id", "targets"))
        and receipt.get("recovery") == observed.get("recovery")
        and member_stack(account) == stack_id,
        "Stored member receipt differs from the observed AWS operation",
    )


def stackset_member_reader(native, observed):
    reviewed = stackset_deploy.read_plan(native.plan, native.plan_sha256)
    scope = reviewed["scope"]
    stack_set_arn = observed["stack_set_arn"]

    @cache
    def client():
        session = stackset_deploy.client_session(native.profile, scope, None)
        return session.client("cloudformation", config=stackset_deploy.CONFIG)

    @cache
    def member_stack(account):
        region = scope["region"]
        response = client().describe_stack_instance(
            **stackset_deploy.client_request(scope, stack_set_arn),
            StackInstanceAccount=account,
            StackInstanceRegion=region,
        )
        row = response.get("StackInstance", {})
        detail = row.get("StackInstanceStatus") or {}
        require(
            row.get("Account") == account
            and row.get("Region") == region
            and row.get("StackSetId") == stack_set_arn.rsplit("/", 1)[-1]
            and row.get("Status") == "CURRENT"
            and detail.get("DetailedStatus") == "SUCCEEDED"
            and row.get("OrganizationalUnitId") == reviewed["organizational_parents"][account]
            and row.get("ParameterOverrides", []) == [],
            "The physical member stack could not be verified against the original AWS operation",
        )
        return row.get("StackId")

    return member_stack


def registration_evidence(args, config, account, member, fleet_api):
    from . import guided_registration
    from .fleet_api import agent_id

    path = companion(args.plan, "member", f"{account}.registration.json")
    if not path.is_file():
        return {}
    review, pin = read_pinned_json(path, private=True)
    target = config["core"]
    body = review.get("registration")
    identity = agent_id(f"core-{account}-{target['region']}-{target['stage']}")
    require(
        review.get("schema") == guided_registration.SCHEMA
        and review.get("plan_sha256") == args.plan_sha256
        and isinstance(body, dict)
        and set(body)
        == {
            "agent_id",
            "name",
            "account_id",
            "region",
            "stage",
            "api_url",
            "auth_mode",
            "allow_writes",
            "allow_triage",
            "enabled",
        }
        and body["agent_id"] == body["name"] == identity
        and body["account_id"] == account
        and body["region"] == target["region"]
        and body["stage"] == target["stage"]
        and body["auth_mode"] == "iam"
        and body["allow_writes"] is False
        and body["allow_triage"] is False
        and body["enabled"] is True,
        "Stored registration evidence differs from the reviewed Core",
    )
    native, _, _ = member
    verify_member_evidence(
        member,
        account,
        review.get("stack_id"),
        {
            "deployment_plan": str(native.plan.absolute()),
            "deployment_plan_sha256": native.plan_sha256,
            "receipt": review.get("stackset_receipt"),
            "receipt_sha256": review.get("stackset_receipt_sha256"),
        },
        target,
    )
    response = guided_registration.check_agent(fleet_api(), body)
    state = response["state"]
    if state == "absent" and guided_registration.claim_file(args, body).exists():
        claim = read_json(guided_registration.claim_file(args, body), private=True)
        require(
            claim == {"registration_sha256": pin, "agent_id": identity},
            "Stored registration attempt differs from the reviewed Core",
        )
        state = "registration-unconfirmed"
    return {
        "fleet_registration": state,
        "registration_evidence": {
            "source": "fleet-readback",
            "observed_at": datetime.now(UTC).isoformat(),
            **({"revision": response["registration_revision"]} if state == "registered" else {}),
        },
    }


def status(args, config):
    from . import guided_fleet_reuse, guided_registration

    @cache
    def fleet_api():
        return guided_registration.fleet_api(args, config)

    status_value = {"schema": "opencdr.install-status/v1", "mode": config["mode"], "parts": {}}
    auto_deploy = None
    auto_deploy_observed_at = None
    for part in PRODUCTS:
        if part not in config:
            continue
        target = config[part]
        result = {"scope": {k: v for k, v in part_scope(target).items() if k != "profile"}}
        status_value["parts"][part] = result
        if part == "fleet" and is_reused_fleet(config):
            try:
                fleet_verified(args, config)
            except guided_fleet_reuse.FleetRollbackError:
                result.update(state="UPDATE_ROLLBACK_COMPLETE", deployment_verified=False)
            except (FleetManagerError, OSError, BotoCoreError, ClientError):
                result.update(state="reuse-unconfirmed", deployment_verified=False)
            else:
                result.update(state="reused-verified", deployment_verified=True)
            continue
        if part == "core" and config["mode"] == "organization":
            result["targets"] = [
                {
                    "account_id": account,
                    "region": target["region"],
                    "state": "unknown",
                    "runtime_activation": "not-verified",
                    "fleet_registration": "not-verified",
                }
                for account in config["organization"]["target_account_ids"]
            ]
        elif part == "core":
            result["runtime_activation"] = "not-verified"
        if not companion(args.plan, part, "review.json").exists():
            claim = companion(args.plan, part, "prepare-started.json")
            result["state"] = "preparation-unconfirmed" if claim.exists() else "not-prepared"
            if claim.exists():
                result["preparation_record"] = str(claim)
                if part == "fleet":
                    from . import fleet_preparation

                    result.update(fleet_preparation.inspect(args, config, claim))
            continue
        try:
            record = read_review(args, part, config)
            if record["kind"] == "stackset":
                native = native_args(args, config, record)
                recovery_receipt = companion(args.plan, part, "stackset-receipt.json")
                if companion(args.plan, part, "recovery-approved.json").exists() and (
                    recovery_receipt.exists()
                ):
                    from . import stackset_activation

                    _, pin = read_pinned_json(recovery_receipt, private=True)
                    restored = stackset_activation.verify_deployment(
                        deployment_plan=native.plan,
                        deployment_plan_sha256=native.plan_sha256,
                        receipt=recovery_receipt,
                        receipt_sha256=pin,
                        admin_profile=native.profile,
                    )
                    require("recovery" in restored.receipt, "Missing the original recovery receipt")
                    observed = restored.receipt
                else:
                    observed = stackset_deploy.observe(native, include_auto_deploy=True)
                auto_deploy = observed.pop("stackset_auto_deploy", None)
                auto_deploy_observed_at = observed.pop("stackset_auto_deploy_observed_at", None)
                result.update({**observed, "targets": [dict(row) for row in observed["targets"]]})
                member = (
                    (
                        native,
                        observed,
                        restored.member_arn_for_status
                        if "recovery" in observed
                        else stackset_member_reader(native, observed),
                    )
                    if observed["deployment_verified"]
                    else None
                )
                for row in result["targets"]:
                    row.update(runtime_activation="not-verified", fleet_registration="not-verified")
                    if member is None or row["state"] != "succeeded":
                        continue
                    account = row["account_id"]
                    with suppress(FleetManagerError, OSError, BotoCoreError, ClientError):
                        row.update(historical_activation(args, account, target, member=member))
                    with suppress(FleetManagerError, OSError, BotoCoreError, ClientError):
                        row.update(registration_evidence(args, config, account, member, fleet_api))
            else:
                _, remote, verified = verify_stack(record, target)
                state = remote.get("StackStatus", "UNKNOWN")
                if (
                    state == "REVIEW_IN_PROGRESS"
                    and companion(args.plan, part, "apply-started.json").exists()
                ):
                    state = "apply-unconfirmed"
                result.update(state=state, deployment_verified=verified)
                if (
                    config["mode"] == "fleet"
                    and verified
                    and "platform_connection_file" not in target
                ):
                    from . import fleet_control_plane

                    result["control_plane"] = fleet_control_plane.handoff_status(
                        args, config, stack=remote
                    )
                if part == "core" and verified:
                    with suppress(FleetManagerError, OSError):
                        result.update(
                            historical_activation(
                                args, target["account_id"], target, stack_id=record["stack_id"]
                            )
                        )
                    if is_reused_fleet(config):
                        result["fleet_registration"] = "not-verified"
                        registration = companion(
                            args.plan, "member", f"{target['account_id']}.registration.json"
                        )
                        with suppress(FleetManagerError, OSError, BotoCoreError, ClientError):
                            _, pin = read_pinned_json(registration, private=True)
                            registration_status = guided_registration.status(
                                argparse.Namespace(
                                    plan=args.plan,
                                    plan_sha256=args.plan_sha256,
                                    registration_review=registration,
                                    registration_sha256=pin,
                                ),
                                config,
                            )
                            result["fleet_registration"] = registration_status["state"]
                    endpoint = core_endpoint(remote, target)
                    if endpoint:
                        result["control_plane"] = core_connection_status(endpoint, target)
        except (FleetManagerError, OSError, BotoCoreError, ClientError) as error:
            if getattr(args, "interactive_fleet", False) and isinstance(
                error, (BotoCoreError, ClientError)
            ):
                raise
            result.update(state="unconfirmed", deployment_verified=False)
            if part == "core" and config["mode"] == "organization":
                result["local_apply_recorded"] = companion(
                    args.plan, part, "apply-started.json"
                ).exists()
    if "organization" in config:
        status_value["future_enrollment"] = {
            "desired_mode": config["organization"]["enrollment_mode"],
            "effective_mode": "not-verified",
            "stackset_auto_deploy": auto_deploy,
            "stackset_auto_deploy_observed_at": auto_deploy_observed_at,
            "next": "Export enrollment-intent and review it in the connected Fleet Manager.",
        }
    if args.output:
        private_write(args.output, status_value)
    return status_value


def core_endpoint(remote, target):
    from .fleet_api import endpoint

    for row in remote.get("Outputs", []):
        if row.get("OutputKey") in ("CoreApiUrl", "ServiceEndpoint", "ApiGatewayRestApiUrl"):
            try:
                return endpoint(row.get("OutputValue", ""), target["region"], target["stage"])
            except FleetManagerError:
                continue
    return None


def core_connection_status(endpoint, target):
    if "platform_connection_file" in target:
        mode = "direct-core-iam-observer"
        next_step = "Export the private Core IAM bundle after Core activation."
    elif target.get(DIRECT_KEY_OPTION, False):
        mode = "direct-core"
        next_step = "Connect through the existing Core setup with an owner-authorized API key."
    else:
        mode = "native-iam-only"
        next_step = "Use native IAM Core access. This install keeps legacy API-key access disabled."
    return {"connection": mode, "url": endpoint, "next": next_step}


def enrollment_policy(config):
    require(
        config["mode"] == "organization",
        "Future enrollment requires a Fleet Manager and an AWS Organization",
    )
    scope = config["organization"]
    return {
        "mode": scope["enrollment_mode"],
        "scope": {
            "organization_id": scope["organization_id"],
            "target_ids": scope["organizational_unit_ids"],
            "regions": [config["core"]["region"]],
        },
        "retain_stacks_on_account_removal": True,
    }


def enrollment_intent(args, config):
    private_write(
        args.output,
        {
            "schema": "opencdr.enrollment-intent/v1",
            "policy": enrollment_policy(config),
            "plan_sha256": args.plan_sha256,
        },
    )
    return {"enrollment_intent": str(args.output), "cloud_writes": False}


def enrollment_proposal(args, config):
    require(
        type(args.expected_revision) is int and args.expected_revision >= 0,
        "Use the observed Fleet policy revision",
    )
    require(
        1 <= len(args.reason.strip()) <= 512,
        "Enter a Fleet policy review reason of 1–512 characters",
    )
    proposal = {
        "request_id": uuid.uuid4().hex,
        "reason": args.reason.strip(),
        "expires_at": int(time.time()) + 300,
        "operation": {
            "kind": "enrollment.configure",
            "expected_rev": args.expected_revision,
            "policy": enrollment_policy(config),
        },
    }
    private_write(args.output, proposal)
    return {
        "enrollment_proposal": str(args.output),
        "request_id": proposal["request_id"],
        "expires_at": proposal["expires_at"],
        "cloud_writes": False,
        "next": (
            "ocdr fleet request POST /v1/reviews --fleet NAME --file FILE. "
            "Review and submit this file within five minutes. Keep the original request."
        ),
    }


def console_connection_endpoint(value, target):
    require(isinstance(value, str), "Console connection endpoint must be a URL")
    region, stage = target["region"], target["stage"]
    candidate = value.strip().removesuffix("/")
    require(
        len(candidate) <= 350
        and matches(CONSOLE_REGION, region)
        and matches(CONSOLE_STAGE, stage)
        and matches(
            rf"https://[a-z0-9]{{8,20}}\.execute-api\.{re.escape(region)}\.amazonaws\.com/{re.escape(stage)}",
            candidate,
        ),
        "Use the canonical regional API Gateway endpoint for the reviewed Console region and stage",
    )
    return candidate


def connection(args, config):
    part = getattr(args, "part", None) or ("core" if config["mode"] == "standalone" else "fleet")
    if part == "core":
        require(config["mode"] == "standalone", "This plan has no standalone Core connection")
        return core_connection(args, config)

    if config["mode"] == "fleet" and "platform_connection_file" not in config["fleet"]:
        from . import fleet_control_plane

        bundle = fleet_control_plane.verified_bundle(args, config)
    else:
        bundle = fleet_connection_bundle(args, config)
    private_write(args.output, bundle)
    return {
        "connection": str(args.output),
        "scope_verified": True,
        "next": (
            "Import this private Fleet connection bundle in the Console to verify hosted access."
        ),
    }


def fleet_connection_bundle(args, config):
    """Read the original Fleet stack's verified private Console connection."""
    require(
        not getattr(args, "profile", None),
        "Fleet export uses the profile from the approved install",
    )
    target = selected_target(config, "fleet")
    if is_reused_fleet(config):
        from . import guided_fleet_reuse

        cfn, remote, _ = guided_fleet_reuse.verify(target)
    else:
        record = read_review(args, "fleet", config)
        cfn, remote, verified = verify_stack(record, target)
        require(verified, "Verify the reviewed Fleet installation before exporting the connection")
    outputs = {item["OutputKey"]: item["OutputValue"] for item in remote.get("Outputs", [])}
    output_arn = outputs.get("PlatformConnectionSecretArn")
    secret_prefix = f"arn:aws:secretsmanager:{target['region']}:{target['account_id']}:secret:"
    require(
        isinstance(output_arn, str) and output_arn.startswith(secret_prefix),
        "The Fleet stack has no private platform connection. Configure its native observer first.",
    )
    role = cfn.describe_stack_resource(
        StackName=remote["StackId"],
        LogicalResourceId="PlatformConnectionInvokeRole",
    ).get("StackResourceDetail", {})
    require(
        role.get("ResourceType") == "AWS::IAM::Role"
        and matches(r"[A-Za-z0-9+=,.@_-]{1,64}", role.get("PhysicalResourceId")),
        "Could not verify the Fleet platform observer role",
    )
    secret = cfn.describe_stack_resource(
        StackName=remote["StackId"],
        LogicalResourceId="PlatformConnectionSecret",
    ).get("StackResourceDetail", {})
    require(
        secret.get("ResourceType") == "AWS::SecretsManager::Secret"
        and secret.get("PhysicalResourceId") == output_arn,
        "Fleet platform connection does not match its stack resource",
    )
    manager = aws_client(own_session(target), "secretsmanager")
    response = manager.get_secret_value(SecretId=output_arn)
    try:
        value = json.loads(response.get("SecretString", ""))
    except (ValueError, TypeError):
        raise FleetManagerError(
            "Fleet did not return its supported platform connection format"
        ) from None
    require(
        response.get("ARN") == output_arn
        and isinstance(value, dict)
        and set(value)
        == {"version", "endpoint", "accountId", "region", "stage", "roleArn", "externalId"}
        and type(value["version"]) is int
        and value["version"] == 1
        and (value["accountId"], value["region"], value["stage"])
        == (target["account_id"], target["region"], target["stage"])
        and matches(CONSOLE_ROLE, value["roleArn"])
        and value["roleArn"].startswith(f"arn:aws:iam::{target['account_id']}:role/")
        and value["roleArn"].rsplit("/", 1)[-1] == role["PhysicalResourceId"]
        and matches(CONSOLE_EXTERNAL_ID, value["externalId"]),
        "Fleet platform connection differs from the reviewed AWS scope",
    )
    connection_url = console_connection_endpoint(value["endpoint"], target)
    require(
        connection_url == console_connection_endpoint(outputs.get("FleetManagerApiUrl"), target),
        "Fleet connection endpoint differs from the deployed API",
    )
    expected = platform_input(target)
    if expected:
        require(
            value["externalId"] == expected["external_id"],
            "Fleet connection external ID differs from the platform-issued input",
        )
    return {**value, "endpoint": connection_url}


def core_connection(args, config):
    from .guided_members import activation_readback

    target = config["core"]
    observed = activation_readback(
        argparse.Namespace(
            plan=args.plan,
            plan_sha256=args.plan_sha256,
            profile=getattr(args, "profile", None),
            target_account_id=target["account_id"],
            stackset_receipt=None,
            stackset_receipt_sha256=None,
        ),
        config,
    )
    require(
        observed["active"],
        "Verify the reviewed standalone Core activation before exporting its connection",
    )
    if connection := platform_input(target):
        from .core_console_observer import connection_bundle

        require(
            not target.get(DIRECT_KEY_OPTION, False),
            "The reviewed Core IAM observer does not use legacy API-key access",
        )
        record = read_review(args, "core", config)
        cfn, remote, verified = verify_stack(record, target)
        require(
            verified, "Verify the original Core installation before exporting its IAM connection"
        )
        bundle = connection_bundle(
            cfn,
            aws_client(own_session(target), "iam"),
            remote,
            target,
            connection,
            console_connection_endpoint(observed["endpoint"], target),
        )
        private_write(args.output, bundle)
        return {
            "connection": str(args.output),
            "scope_verified": True,
            "core_active": True,
            "console_api_key_route_enabled": False,
            "next": "Import this private IAM bundle in Direct Core setup to verify hosted access.",
        }
    private_write(
        args.output,
        {
            "schema": "opencdr.core-connection/v1",
            "endpoint": console_connection_endpoint(observed["endpoint"], target),
            "accountId": target["account_id"],
            "region": target["region"],
            "stage": target["stage"],
        },
    )
    direct = target.get(DIRECT_KEY_OPTION, False)
    return {
        "connection": str(args.output),
        "scope_verified": True,
        "core_active": True,
        "console_api_key_route_enabled": direct,
        "next": (
            "Import the file in the protected Direct Core setup. "
            "Enter the owner-authorized API key separately."
            if direct
            else "Core uses native IAM. Direct Core setup needs legacy API-key access, "
            "which this install kept disabled."
        ),
    }


def verified_member(args, config, record):
    from . import stackset_activation

    core = config["core"]
    account = args.target_account_id
    require(
        account in config["organization"]["target_account_ids"]
        and args.profile
        and args.stackset_receipt
        and args.stackset_receipt_sha256,
        "Select a reviewed member account, its read profile, and the exact StackSet receipt",
    )
    native = native_args(args, config, record)
    proof = stackset_activation.verify_deployment(
        deployment_plan=native.plan,
        deployment_plan_sha256=native.plan_sha256,
        receipt=args.stackset_receipt,
        receipt_sha256=args.stackset_receipt_sha256,
        admin_profile=core["profile"],
    )
    stack_id = proof.member_arn(account, core["region"])
    if "recovery" in proof.receipt:
        from . import stackset_recovery
        from .detection_activation import template_body

        member = own_session(core | {"account_id": account, "profile": args.profile})
        cfn = member.client("cloudformation", config=stackset_deploy.CONFIG)
        live = described_stack(cfn, stack_id)
        require(live, "The original recovered member is unavailable.")
        template = template_body(cfn, StackName=stack_id)
        _, review = stackset_recovery.load_receipt(args.stackset_receipt, proof.receipt)
        stackset_recovery.verify_runtime(member, live, template, proof, account, stack_id, review)
    return stack_id, {
        "stackset_plan": native.plan,
        "stackset_plan_sha256": native.plan_sha256,
        "stackset_receipt": args.stackset_receipt,
        "stackset_receipt_sha256": args.stackset_receipt_sha256,
        "stackset_admin_profile": core["profile"],
    }


def activation_plan(args, config):
    from . import detection_activation

    core = config["core"]
    record = read_review(args, "core", config)
    refs = {}
    account = args.target_account_id
    if config["mode"] == "organization":
        stack_id, refs = verified_member(args, config, record)
    else:
        require(
            account is None or account == core["account_id"],
            "Member account is outside the standalone plan",
        )
        require(
            not args.stackset_receipt and not args.stackset_receipt_sha256,
            "Standalone activation has no StackSet receipt",
        )
        account = core["account_id"]
        _, _, verified = verify_stack(record, core)
        require(verified, "Verify the reviewed Core stack before planning runtime activation")
        stack_id = stack_name(config, "core")
    profile = args.profile or core["profile"]
    require(matches(PROFILE, profile), "Use an explicit AWS profile for runtime activation")
    session = own_session({**core, "profile": profile, "account_id": account})
    prepared = detection_activation.plan(
        argparse.Namespace(
            stack=stack_id,
            action="activate",
            backfill_id=args.backfill_id,
            reason=args.reason,
            output=args.output,
            directory=Path(core["release_directory"]),
            release_sha256=core["release_sha256"],
            profile=profile,
            account_id=account,
            region=core["region"],
            expected_stack_id=record["stack_id"] if config["mode"] == "standalone" else None,
            core_console_bootstrap=(
                core.get("platform_connection_file") if config["mode"] == "standalone" else None
            ),
            core_console_bootstrap_sha256=(
                core.get("platform_connection_sha256") if config["mode"] == "standalone" else None
            ),
            **refs,
        ),
        session,
    )
    return {
        "activation_plan": prepared["plan"],
        "activation_sha256": prepared["sha256"],
        "applied": False,
        "next": "Review the native activation plan, then run install activate with its digest.",
    }


def activate(args, config):
    from . import detection_activation

    core = config["core"]
    review = read_json(args.activation_review)
    require(
        review.get("schema") == detection_activation.SCHEMA
        and review.get("action") == "activate"
        and detection_activation.digest(review) == args.activation_sha256
        and review.get("release_sha256") == core["release_sha256"]
        and review.get("region") == core["region"],
        "Core activation review differs from the reviewed release or exact approval digest",
    )
    record = read_review(args, "core", config)
    account = review.get("account_id")
    profile = args.profile
    if config["mode"] == "organization":
        native = native_args(args, config, record)
        refs = review.get("stackset", {})
        require(
            isinstance(refs, dict)
            and refs.get("deployment_plan") == str(native.plan.absolute())
            and refs.get("deployment_plan_sha256") == native.plan_sha256
            and isinstance(refs.get("receipt"), str)
            and matches(SHA, refs.get("receipt_sha256")),
            "Native activation review belongs to a different StackSet workflow",
        )
        member = argparse.Namespace(
            plan=args.plan,
            plan_sha256=args.plan_sha256,
            target_account_id=account,
            profile=profile,
            stackset_receipt=Path(refs["receipt"]),
            stackset_receipt_sha256=refs["receipt_sha256"],
        )
        stack_id, _ = verified_member(member, config, record)
    else:
        require(
            account == core["account_id"] and not review.get("stackset"),
            "Activation is outside the standalone Core scope",
        )
        observer = (
            {
                "path": core["platform_connection_file"],
                "sha256": core["platform_connection_sha256"],
            }
            if "platform_connection_file" in core
            else None
        )
        require(
            review.get("core_console_observer") == observer,
            "The activation review differs from the installation's workspace observer",
        )
        profile = profile or core["profile"]
        stack_id = stack_name(config, "core")
        snapshot = review.get("snapshot")
        require(
            isinstance(snapshot, dict) and snapshot.get("stack_id") == record["stack_id"],
            "The activation plan belongs to a different physical Core stack",
        )
        _, _, verified = verify_stack(record, core)
        require(verified, "Verify the exact Core deployment before activation")
    require(
        review.get("stack") == stack_id and matches(PROFILE, profile),
        "Activation target or AWS profile differs from the reviewed scope",
    )
    session = own_session({**core, "account_id": account, "profile": profile})
    return detection_activation.apply(
        argparse.Namespace(
            plan=args.activation_review,
            sha256=args.activation_sha256,
            profile=profile,
            account_id=account,
            region=core["region"],
            stackset_admin_profile=core["profile"] if config["mode"] == "organization" else None,
        ),
        session,
    )


def inspect_local(registry_path):
    from .cli import load_registry

    registry = load_registry(registry_path)
    return {
        "tools": {
            "python": True,
            "aws": bool(shutil.which("aws")),
            "git": bool(shutil.which("git")),
            "pipx": bool(shutil.which("pipx")),
        },
        "profiles": sorted(boto3.Session().available_profiles),
        "registered_core_names": sorted(registry["deployments"]),
        "registered_fleet_names": sorted(registry.get("fleet_managers", {})),
        "aws_called": False,
    }


def discover(args):
    target = vars(args)
    require(
        matches(PROFILE, target["profile"])
        and matches(r"\d{12}", target["account_id"])
        and matches(REGION, target["region"])
        and not target["region"].startswith("us-gov-")
        and matches(STAGE, target["stage"]),
        "Choose an AWS profile, its exact account, commercial Region and stage",
    )
    cfn = aws_client(own_session(target), "cloudformation")
    result = {
        "account_id": args.account_id,
        "region": args.region,
        "stage": args.stage,
        "parts": {},
    }
    for part in PRODUCTS:
        name = stack_name({part: target}, part)
        remote = described_stack(cfn, name)
        result["parts"][part] = {
            "stack": name,
            "state": "absent" if remote is None else remote.get("StackStatus", "UNKNOWN"),
        }
    return result


def configure(commands):
    from . import regional_install

    install = commands.add_parser(
        "install",
        help="install Fleet Manager, OpenCDR Core or the MCP server",
        description=(
            "Run ocdr install to open the wizard or resume saved progress. For multiple accounts, "
            "start with Fleet Manager. For a single independent account, choose OpenCDR Core."
        ),
    )
    install.add_argument(
        "--enrollment-mode",
        choices=ENROLLMENT_MODES,
        help="prefill Console's desired future Organization enrollment mode",
    )
    actions = install.add_subparsers(dest="install_command", metavar="COMMAND")
    actions.add_parser("fleet", help="install Fleet Manager and save its private configuration")
    mcp = actions.add_parser(
        "mcp", help="connect an AI assistant to an existing Fleet Manager or standalone Core"
    )
    mcp.add_argument("--name", help="optional new MCP connection name")
    mcp.add_argument("--dry-run", action="store_true", help="show local choices without changes")
    core = actions.add_parser("core", help="install Core independently or with an existing Fleet")
    core.add_argument(
        "--resume-rollout",
        metavar="REFERENCE",
        help="resume the exact regional Core plan shown by ocdr list core",
    )
    core.add_argument(
        "--enrollment-mode",
        dest="core_enrollment_mode",
        choices=ENROLLMENT_MODES,
        help="prefill Console's desired future Organization enrollment mode",
    )
    actions.add_parser(
        "connect", help="connect verified Fleet Manager to your Control Plane workspace"
    )
    actions.add_parser(
        "delegate",
        help="check or set up StackSets delegation for your saved Fleet Manager",
        description=(
            "Verify your saved Fleet Manager and its StackSets access. If access is missing, "
            "choose an Organizations management profile and review the changes before approval."
        ),
    )
    regional_install.configure(actions)
    actions.add_parser(
        "inspect", help="list local tools, profiles and known deployments without calling AWS"
    )
    discover_parser = actions.add_parser(
        "discover",
        help="verify one explicitly selected AWS profile and look up the expected stack names",
    )
    for field in ("profile", "account-id", "region", "stage"):
        discover_parser.add_argument("--" + field, required=True)
    enrollment = actions.add_parser(
        "discover-enrollment",
        help="list candidate member accounts under reviewed AWS OUs without enrolling them",
    )
    for field in ("profile", "reader-account-id", "organization-id", "management-account-id"):
        enrollment.add_argument("--" + field, required=True)
    enrollment.add_argument("--organizational-unit-id", action="append", required=True)
    enrollment.add_argument("--region", action="append", required=True)
    create = actions.add_parser(
        "plan",
        help="validate pinned local releases and write a private plan without calling AWS",
        description=(
            "Local only. Check your configuration and pinned release files, then write a "
            "private plan to a new file. No AWS calls. Review ocdr install prepare --help "
            "before staging changes in AWS."
        ),
    )
    create.add_argument("--config", type=Path, required=True)
    create.add_argument("--output", type=Path, required=True)
    create.add_argument(
        "--enrollment-mode", dest="config_enrollment_mode", choices=ENROLLMENT_MODES
    )
    choices = {
        "resume": "guide the remaining reviewed steps from an existing installation plan",
        "stackset-admin-inspect": "read Organization trusted access and delegate status",
        "stackset-admin-prepare": "prepare the exact delegated StackSet administration review",
        "stackset-admin-apply": "apply the exact reviewed AWS trusted access or delegation change",
        "stackset-admin-status": "reconcile the original delegated AWS administration request",
        "prepare": "check AWS and stage the selected part for review without deploying",
        "apply": "apply only the exact approved prepared review",
        "status": "observe the original deployment without any writes",
        "connection": "write the verified private Core or Fleet connection JSON for Console",
        "adopt": "save a local IAM operator connection to the original reviewed installation",
        "enrollment-intent": "export desired future enrollment for review in the connected Fleet",
        "enrollment-proposal": "prepare a private native Fleet review proposal without calling AWS",
        "backfill": "read or explicitly advance one reviewed Core backfill job",
        "activation-plan": "verify the installed Core and prepare its native runtime "
        "activation review",
        "activate": "apply the exact approved native Core activation review",
        "stackset-receipt": "save the exact native StackSet outcome for per-Core activation",
        "registration-plan": "verify one active Core and review its read-only Fleet registration",
        "register": "apply the exact approved Fleet registration for one Core",
        "registration-status": "read back the exact reviewed registration and its health",
    }
    descriptions = {
        "prepare": (
            "Checks AWS and saves a private review. For Fleet or standalone Core, this "
            "uploads files to S3 and creates a CloudFormation change set. S3 charges may "
            "apply. For Organization Core, StackSets preparation reads AWS without "
            "uploading files. Neither path deploys until you run ocdr install apply."
        ),
        "apply": (
            "Submits the reviewed changes to AWS for the selected part. "
            "Check the original operation with ocdr install status."
        ),
    }
    for name, help_text in choices.items():
        action = actions.add_parser(name, help=help_text, description=descriptions.get(name))
        action.add_argument("--plan", type=Path, required=True)
        action.add_argument("--plan-sha256", required=True)
        if name in ("prepare", "apply"):
            action.add_argument("--part", choices=tuple(PRODUCTS), required=True)
        if name == "adopt":
            action.add_argument("--part", choices=tuple(PRODUCTS), required=True)
            action.add_argument("--name", required=True, help="local connection name")
            action.add_argument("--operator-profile", required=True, help="named local AWS profile")
            action.add_argument(
                "--access",
                choices=(
                    "observer",
                    "delivery",
                    "triage",
                    "operator",
                    "responder",
                    "administrator",
                    "integration",
                ),
                default="observer",
                help="native IAM API access tier; delivery is Core-only",
            )
            action.add_argument("--target-account-id", help="exact Organization Core member")
            action.add_argument(
                "--profile", help="member profile for reading the original AWS stack"
            )
            action.add_argument("--stackset-receipt", type=Path)
            action.add_argument("--stackset-receipt-sha256")
        if name in ("apply", "stackset-admin-apply", "stackset-admin-status"):
            action.add_argument("--review-sha256", required=True)
        if name in (
            "status",
            "connection",
            "enrollment-intent",
            "activation-plan",
            "stackset-receipt",
        ):
            action.add_argument("--output", type=Path, required=name != "status")
        if name == "activation-plan":
            action.add_argument("--backfill-id", required=True)
            action.add_argument("--reason", required=True)
        if name in ("backfill", "activation-plan", "registration-plan"):
            action.add_argument("--target-account-id")
            action.add_argument(
                "--profile",
                help="explicit member account profile for Organization Core",
            )
            action.add_argument("--stackset-receipt", type=Path)
            action.add_argument("--stackset-receipt-sha256")
        if name in ("registration-plan", "enrollment-proposal"):
            action.add_argument("--output", type=Path, required=True)
        if name == "enrollment-proposal":
            action.add_argument("--expected-revision", type=int, required=True)
            action.add_argument("--reason", required=True)
        if name == "connection":
            action.add_argument("--part", choices=("core", "fleet"))
            action.add_argument("--profile", help="override the standalone Core observer profile")
        if name == "backfill":
            action.add_argument(
                "--apply",
                action="store_true",
                help="approve at most one bounded write to the original job",
            )
        if name == "activate":
            action.add_argument("--activation-review", type=Path, required=True)
            action.add_argument("--activation-sha256", required=True)
            action.add_argument(
                "--profile", help="explicit member account profile for Organization Core"
            )
        if name in ("register", "registration-status"):
            action.add_argument("--registration-review", type=Path, required=True)
            action.add_argument("--registration-sha256", required=True)


def stackset_receipt(args, config):
    require(config["mode"] == "organization", "A standalone installation has no StackSet receipt")
    record = read_review(args, "core", config)
    observed = stackset_deploy.observe(native_args(args, config, record))
    require(
        not getattr(args, "require_complete", False) or observed["deployment_verified"],
        "The original StackSet cohort has not finished successfully",
    )
    private_write(args.output, observed)
    return {
        "receipt": str(args.output),
        "receipt_sha256": artifacts.sha256(encode(observed)),
        "deployment_verified": observed["deployment_verified"],
        "runtime_verified": False,
    }


def run(args, registry_path):
    from . import regional_install

    command = args.install_command
    require(
        not args.enrollment_mode or command in (None, "plan", "core"),
        "Enrollment mode applies only to a new Core installation plan",
    )
    if command == "mcp":
        from . import mcp_setup

        return mcp_setup.run(args, registry_path)
    if command in regional_install.COMMANDS:
        return regional_install.run(args, registry_path)
    if command in {"resume", "status"} and regional_install.is_plan(args.plan, args.plan_sha256):
        return regional_install.run_parent(args, registry_path)
    if command in (None, "fleet", "core", "connect", "delegate"):
        from .guided_wizard import start

        try:
            if command == "core" and getattr(args, "resume_rollout", None) is not None:
                from . import partial_core

                require(
                    not args.enrollment_mode and not args.core_enrollment_mode,
                    "A saved rollout already has an enrollment mode.",
                )
                result = partial_core.resume(registry_path, args.resume_rollout)
            elif command is None:
                result = start(registry_path, args.enrollment_mode)
            else:
                enrollment_mode = getattr(args, "core_enrollment_mode", None)
                require(
                    not args.enrollment_mode or enrollment_mode in (None, args.enrollment_mode),
                    "Enrollment mode flags conflict",
                )
                result = start(
                    registry_path, enrollment_mode or args.enrollment_mode, phase=command
                )
        except EOFError:
            raise FleetManagerError(
                "Input closed. Keep any original reviewed plan or receipt"
            ) from None
    elif command == "inspect":
        result = inspect_local(registry_path)
    elif command == "discover":
        result = discover(args)
    elif command == "discover-enrollment":
        from .enrollment_discovery import discover_enrollment_candidates

        result = discover_enrollment_candidates(
            profile=args.profile,
            reader_account_id=args.reader_account_id,
            organization_id=args.organization_id,
            management_account_id=args.management_account_id,
            organizational_unit_ids=args.organizational_unit_id,
            regions=args.region,
        )
    elif command == "plan":
        config = read_json(args.config)
        requested = [mode for mode in (args.enrollment_mode, args.config_enrollment_mode) if mode]
        require(len(set(requested)) <= 1, "Enrollment mode flags conflict")
        if requested:
            org = config.get("organization")
            require(
                config.get("mode") == "organization" and isinstance(org, dict),
                "Future enrollment only applies to Organization installs",
            )
            require(
                org.get("enrollment_mode", requested[0]) == requested[0],
                "Console enrollment preference conflicts with the installation config",
            )
            org["enrollment_mode"] = requested[0]
        result = plan(validate_config(config, args.config.parent), args.output)
    elif command in {"adopt", "resume"}:
        require(matches(SHA, args.plan_sha256), "Use an exact installation plan SHA-256")
        config = read_plan(args.plan, args.plan_sha256)
        if command == "adopt":
            from . import guided_adoption

            result = guided_adoption.adopt(args, config, registry_path)
        elif config["mode"] == "fleet":
            from . import fleet_wizard, guided_wizard

            result = guided_wizard.offer_core(registry_path, fleet_wizard.resume(args, config))
        else:
            from . import guided_wizard

            result = guided_wizard.resume(args, config, registry_path=registry_path)
    else:
        require(matches(SHA, args.plan_sha256), "Use an exact installation plan SHA-256")
        config = read_plan(args.plan, args.plan_sha256)
        require(
            config["mode"] != "fleet" or command in {"prepare", "apply", "status", "connection"},
            "This is a Fleet Manager plan. Start Core installation with ocdr install core.",
        )
        from . import guided_members, guided_organization, guided_registration

        operations = {
            "stackset-admin-inspect": guided_organization.inspect,
            "stackset-admin-prepare": guided_organization.prepare,
            "stackset-admin-apply": guided_organization.apply,
            "stackset-admin-status": guided_organization.status,
            "backfill": guided_members.backfill,
            "registration-plan": guided_registration.plan,
            "register": guided_registration.apply,
            "registration-status": guided_registration.status,
            "prepare": prepare,
            "apply": apply,
            "status": status,
            "connection": connection,
            "enrollment-intent": enrollment_intent,
            "activation-plan": activation_plan,
            "activate": activate,
            "enrollment-proposal": enrollment_proposal,
            "stackset-receipt": stackset_receipt,
        }
        result = operations[command](args, config)
    if command in (None, "fleet", "core", "connect", "delegate") or (
        command == "resume" and config["mode"] == "fleet"
    ):
        return int(result.get("setup") == "partial")
    print(json.dumps(result, indent=2))
    if command == "discover-enrollment":
        return int(result["state"] == "unavailable")
    if command == "stackset-admin-prepare":
        return int("review" not in result)
    if command in ("stackset-admin-inspect", "stackset-admin-apply", "stackset-admin-status"):
        return int(result.get("state") != "ready")
    return 0
