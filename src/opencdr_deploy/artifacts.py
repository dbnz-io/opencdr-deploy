"""Install reviewed CloudFormation releases without Node, Docker or a source checkout."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request

import boto3
from botocore.exceptions import ClientError

from .fleet_api import FleetManagerError, aws_client, open_request, verify_account
from .fleet_polling import (
    POLLING_PARAMETER,
    detection_polling_setting,
    require_portable_polling_binding,
)

PRODUCTS = {"opencdr", "opencdr-fleet-manager"}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_release(path, expected_digest):
    """A digest obtained from the reviewed release pins the entire dependency graph."""
    root = Path(path).resolve()
    raw = (root / "release.json").read_bytes()
    if not re.fullmatch(r"[a-f0-9]{64}", expected_digest or "") or sha256(raw) != expected_digest:
        raise FleetManagerError("Release manifest digest mismatch")
    manifest = json.loads(raw)
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema") != "opencdr.deployment/1"
        or not isinstance(manifest.get("product"), str)
        or manifest.get("product") not in PRODUCTS
        or not isinstance(manifest.get("version"), str)
        or not re.fullmatch(r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", manifest.get("version", ""))
        or manifest.get("management_contract_major")
        != {"opencdr": 2, "opencdr-fleet-manager": 1}.get(manifest.get("product"))
    ):
        raise FleetManagerError("Unsupported deployment release")
    files = manifest.get("files", {})
    if not isinstance(files, dict) or set(files) != {"template.json", "runtime.zip"}:
        raise FleetManagerError("Release must contain exactly template.json and runtime.zip")
    for name, expected in files.items():
        file = root / name
        if file.is_symlink() or sha256(file.read_bytes()) != expected:
            raise FleetManagerError(f"Release file digest mismatch: {name}")
    if not zipfile.is_zipfile(root / "runtime.zip"):
        raise FleetManagerError("Release runtime must be a Lambda ZIP archive")
    template = json.loads((root / "template.json").read_text())
    if not isinstance(template, dict):
        raise FleetManagerError("Deployment template must be a JSON object")
    if "DetectionFeedTable" in template.get("Resources", {}):
        from .detection_activation import guarded, runtime_functions

        if not guarded(template) or any(
            p["Environment"]["Variables"].get("DETECTION_RUNTIME_ID") != files["runtime.zip"]
            for p in runtime_functions(template).values()
        ):
            raise FleetManagerError("Core feed release lacks a guard bound to its runtime digest")
    required = {
        "Stage",
        "ArtifactBucket",
        "ArtifactKey",
        "LegacyApiEnabled",
        "ManagementPrincipalArns",
        "PreserveRoleNames",
    }
    parameters = template.get("Parameters", {})
    if not isinstance(parameters, dict) or not required <= parameters.keys():
        raise FleetManagerError("Deployment template is missing installation parameters")
    for name, parameter in parameters.items():
        if not isinstance(parameter, dict):
            raise FleetManagerError(f"Deployment template parameter {name} must be an object")
        if not isinstance(parameter.get("AllowedPattern", ""), str):
            raise FleetManagerError(
                f"Deployment template parameter {name} requires a string AllowedPattern"
            )
    from .ownership_contract import verify_template

    verify_template(template, (root / "runtime.zip").read_bytes(), manifest["product"])
    return manifest, template


def download_release(url, expected_digest, destination, *, opener=None):
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or not parsed.path.endswith("/release.json")
    ):
        raise FleetManagerError("Use an HTTPS release.json URL without credentials or query")
    destination = Path(destination)
    if destination.exists():
        raise FleetManagerError("Download destination must be new")
    destination.mkdir(parents=True)
    opener = opener or open_request
    for name, limit in (
        ("release.json", 64_000),
        ("template.json", 1_000_000),
        ("runtime.zip", 250_000_000),
    ):
        request = Request(url.rsplit("/", 1)[0] + "/" + name)
        with opener(request, timeout=60) as response:
            if response.code != 200:
                raise FleetManagerError("Release download failed")
            data = response.read(limit + 1)
        if len(data) > limit:
            raise FleetManagerError("Release file exceeds its size limit")
        (destination / name).write_bytes(data)
        if name == "release.json" and sha256(data) != expected_digest:
            raise FleetManagerError("Release manifest digest mismatch")
    return load_release(destination, expected_digest)


def _hardened_template(template):
    conditions = template.get("Conditions", {})
    enabled = {"Fn::Equals": ["hardened", "hardened"]}
    return any(conditions.get(name) == enabled for name in ("HardenedProfile", "Hardened"))


def _require_upgrade_protection(live_template, template):
    for name, resource in live_template.get("Resources", {}).items():
        if resource.get("Type") == "AWS::Lambda::Version":
            # Published versions have content-derived logical IDs. Retiring
            # one from the stack retains it; a new runtime adds a new version.
            continue
        new = template.get("Resources", {}).get(name, {})
        if any(
            resource.get(policy) == "Retain" and new.get(policy) != "Retain"
            for policy in ("DeletionPolicy", "UpdateReplacePolicy")
        ):
            raise FleetManagerError(f"Release removes protection from retained resource {name}")
        if (
            resource.get("Type") in {"AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable"}
            and resource.get("Properties", {}).get("DeletionProtectionEnabled") is True
            and new.get("Properties", {}).get("DeletionProtectionEnabled") is not True
        ):
            raise FleetManagerError(f"Release removes DynamoDB deletion protection from {name}")
    if _hardened_template(live_template) and not _hardened_template(template):
        raise FleetManagerError("Use a hardened release to preserve existing protection")


def _fleet_workspace_parameters(stack, current, proposed, stage):
    """Keep the native workspace pair together. A masked external ID is never an input."""
    from . import fleet_control_plane as workspace
    from .core_console_observer import BOOTSTRAP_ARN

    role, external = workspace.BOOTSTRAP, workspace.EXTERNAL
    rows = workspace._parameter_rows(stack)
    previous = current.get("Parameters", {})
    incoming = proposed.get("Parameters", {})
    names = {role, external}
    if names.isdisjoint(rows) and names.isdisjoint(previous):
        # Older Fleet stacks have no native connection. Never adopt a workspace by default.
        if not names.isdisjoint(incoming):
            workspace._require_observer_template(proposed, stage)
        return {}

    error = "Fleet upgrade cannot preserve the original workspace connection parameters"
    if not names <= rows.keys() or not names <= previous.keys() or not names <= incoming.keys():
        raise FleetManagerError(error)
    for template in (current, proposed):
        workspace._require_observer_template(template, stage)
    for key in names:
        if previous[key].get("Type") != "String" or previous[key] != incoming[key]:
            raise FleetManagerError(error)
    for section, key in (
        ("Rules", "PlatformConnectionInputPair"),
        ("Conditions", workspace.CONDITION),
    ):
        if current.get(section, {}).get(key) != proposed.get(section, {}).get(key):
            raise FleetManagerError(error)

    arn = rows[role].get("ParameterValue")
    value = rows[external].get("ParameterValue")
    if (
        not isinstance(arn, str)
        or not isinstance(value, str)
        or (arn and not re.fullmatch(BOOTSTRAP_ARN, arn))
        or not (
            re.fullmatch(r"\*{4,1224}", value)
            or (not arn and not value)
            or (arn and re.fullmatch(r"[A-Za-z0-9_+=,.@:/-]{2,1224}", value))
        )
    ):
        raise FleetManagerError(error)
    return {role: arn, external: value}


def _verify_fleet_workspace_review(review, retained):
    from . import fleet_control_plane as workspace

    rows = workspace._parameter_rows(review)
    for key, value in retained.items():
        row = rows.get(key, {})
        observed = row.get("ParameterValue")
        if row.get("UsePreviousValue") is not True or not (
            observed in (None, value)
            or (
                key == workspace.EXTERNAL
                and isinstance(observed, str)
                and re.fullmatch(r"\*{4,1224}", observed)
            )
        ):
            raise FleetManagerError("Fleet change set does not retain the workspace parameters")


_STAGE_CHANGE = (
    "This Core upgrade could replace the API Gateway stage. "
    "Choose a release built with the same stage layout."
)


def _api_stages(template):
    # Deployment IDs change with each release. A separately managed Stage ID cannot.
    stages = []
    for name, resource in sorted(template.get("Resources", {}).items()):
        kind = resource["Type"]
        props = resource.get("Properties", {})
        if kind == "AWS::ApiGateway::Stage":
            owner = name
        elif kind == "AWS::ApiGateway::Deployment" and "StageName" in props:
            owner = None
        else:
            continue
        if "Condition" in resource or not props.get("RestApiId") or not props.get("StageName"):
            raise FleetManagerError(_STAGE_CHANGE)
        stages.append((owner, props["RestApiId"], props["StageName"]))
    return stages


def _legacy_core_settings(live, original):
    """Read the last fixed-template Core contract before introducing its parameters."""
    resources = original["Resources"]
    outputs = {row["OutputKey"]: row["OutputValue"] for row in live.get("Outputs", [])}
    message = (
        "Cannot verify the original Core configuration. "
        "Review the existing settings before migrating to a configurable release."
    )
    values = {}
    for key in ("ArchiveEnabled", "XRayEnabled"):
        value = outputs.get(key)
        if value not in ("true", "false") or value != original["Outputs"][key]["Value"]:
            raise FleetManagerError(message)
        values[key] = value
    retention = {
        str(row["Properties"].get("RetentionInDays"))
        for row in resources.values()
        if row["Type"] == "AWS::Logs::LogGroup"
    }
    if len(retention) != 1:
        raise FleetManagerError(message)
    values["LogRetentionDays"] = retention.pop()
    values["MonthlyBudgetUsd"] = str(
        resources["CostBudget"]["Properties"]["Budget"]["BudgetLimit"]["Amount"]
    )
    values["OpsAlarmEmail"] = resources["AlarmsEmailSubscription"]["Properties"]["Endpoint"]
    # Do not replace a custom pre-contract switch with an assumed release default.
    processor = {"Fn::GetAtt": ["ProcessorLambdaFunction", "Arn"]}
    states = []
    for item in resources.values():
        props = item.get("Properties", {})
        if item["Type"] == "AWS::Events::Rule" and any(
            target.get("Arn") == processor for target in props.get("Targets", [])
        ):
            states.append(props.get("State", "ENABLED"))
        if (
            item["Type"] == "AWS::CloudWatch::Alarm"
            and {"Ref": "AlarmsSnsTopic"} in props.get("AlarmActions", [])
            and props.get("ActionsEnabled", True) is not True
        ):
            raise FleetManagerError(message)
        env = props.get("Environment", {}).get("Variables", {})
        if (
            env.get("OPENCDR_CUSTOM_METRICS_ENABLED", "true") != "true"
            or env.get("OPENCDR_DISABLED_CLOUDTRAIL_SOURCES", "") != ""
        ):
            raise FleetManagerError(message)
    if sorted(states) != ["ENABLED", "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"]:
        raise FleetManagerError(message)
    # Fixed behavior in the legacy Core release. Never inherit a different build default.
    return values | {
        "CloudTrailEnabled": "true",
        "GuardDutyFindingsEnabled": "true",
        "DisabledCloudTrailSources": "",
        "CustomMetricsEnabled": "true",
        "OpsAlarmActionsEnabled": "true",
        "AdditionalPointInTimeRecoveryEnabled": "false",
    }


def _upgrade_settings(live, previous, target):
    """Bind configuration-preserving upgrades to the installed stack and new release."""
    from . import core_config

    old = core_config.output(previous, "CoreConfigurationVersion")
    new = core_config.output(target, "CoreConfigurationVersion")
    if old is None and new is None:
        return None
    if old not in (None, "1") or new != "1":
        raise FleetManagerError("Choose a release that preserves this Core configuration.")
    stages = _api_stages(previous)
    if not stages or stages != _api_stages(target):
        raise FleetManagerError(_STAGE_CHANGE)
    for name, resource in previous["Resources"].items():
        if resource["Type"] == "AWS::DynamoDB::Table":
            key = "PointInTimeRecoverySpecification"
            before = resource.get("Properties", {}).get(key)
            after = target["Resources"].get(name, {}).get("Properties", {}).get(key)
            if before is not None and before != after:
                raise FleetManagerError("Cannot preserve the current Core table recovery policy.")
    rows = live.get("Parameters", [])
    existing = {row["ParameterKey"]: row["ParameterValue"] for row in rows}
    # Replay has its own explicit --detection-replay-days control on release plan.
    names = core_config.PARAMETER_NAMES - {"DetectionReplayDays"}
    required = names & target["Parameters"].keys()
    if old is None:
        try:
            saved = _legacy_core_settings(live, previous)
        except (TypeError, KeyError, AttributeError):
            raise FleetManagerError(
                "Cannot verify the legacy Core settings. Review the existing deployment."
            ) from None
    else:
        saved = {key: value for key, value in existing.items() if key in names}
    if (
        len(existing) != len(rows)
        or saved.keys() != required
        or (old and previous["Parameters"].keys() & names != required)
    ):
        raise FleetManagerError("Cannot preserve every installed Core setting. Check the release.")
    core_config.validate_parameters(saved, target, stackset=False)
    if "Stage" in existing:
        saved["Stage"] = existing["Stage"]
    return saved


def _check_core_upgrade(review, changes, expected):
    if expected is None:
        return
    rows = review.get("Parameters", [])
    proposed = {row["ParameterKey"]: row.get("ParameterValue") for row in rows}
    if len(proposed) != len(rows) or any(proposed.get(k) != v for k, v in expected.items()):
        raise FleetManagerError("The upgrade would change the installed Core configuration.")
    for item in changes:
        change = item.get("ResourceChange", {})
        if change.get("ResourceType") in {
            "AWS::ApiGateway::Stage",
            "AWS::ApiGateway::RestApi",
        } and (change.get("Action") != "Modify" or change.get("Replacement") != "False"):
            raise FleetManagerError(_STAGE_CHANGE)


def _change_pages(cfn, arn, review):
    changes = list(review.get("Changes", []))
    page, seen = review, set()
    while token := page.get("NextToken"):
        if token in seen or len(seen) >= 100:
            raise FleetManagerError("CloudFormation change review is incomplete.")
        seen.add(token)
        page = cfn.describe_change_set(ChangeSetName=arn, NextToken=token)
        changes.extend(page.get("Changes", []))
    return changes


def configuration_parameters(template, configuration, *, stackset):
    """Only the release settings contract can add reviewed Core parameters."""
    if configuration is None:
        return {}
    from . import core_config

    options = core_config.parameters(configuration, template, stackset=stackset)
    definition = template["Parameters"]
    if not isinstance(options, dict) or any(
        name not in core_config.PARAMETER_NAMES
        or name not in definition
        or str(definition[name].get("NoEcho", "false")).lower() == "true"
        or not isinstance(value, str)
        for name, value in options.items()
    ):
        raise FleetManagerError("Core configuration must use supported release settings.")
    core_config.validate_parameters(options, template, stackset=stackset)
    return options


def _single_core_parameters(template, configuration):
    """Pin supported defaults too so the change set can be checked without guessing."""
    if configuration is None:
        return {}
    from . import core_config

    chosen = configuration_parameters(template, configuration, stackset=False)
    defaults = {
        core_config.FIELDS[key].parameter: str(spec["Default"])
        for key, spec in core_config.supported(template).items()
    }
    return defaults | chosen


def verify_core_parameters(template, configuration, rows, *, stack=None):
    """Only an independently verified config update can supersede the install review."""
    expected = _single_core_parameters(template, configuration)
    if not isinstance(rows, list):
        raise FleetManagerError("AWS did not return the Core parameters.")
    observed = {}
    for row in rows:
        name = row.get("ParameterKey") if isinstance(row, dict) else None
        if not isinstance(name, str) or name in observed:
            raise FleetManagerError("Duplicate or invalid Core parameters in the AWS response.")
        observed[name] = row.get("ParameterValue")
        if not isinstance(observed[name], str):
            raise FleetManagerError("AWS returned an unreadable Core parameter.")
    if (
        stack is not None
        and stack.get("StackStatus") == "UPDATE_COMPLETE"
        and (stack.get("LastUpdatedTime") or stack.get("CreationTime"))
        and any(observed.get(key) != value for key, value in expected.items())
    ):
        from . import core_config_update

        observed = core_config_update.activation_basis(stack, template, observed)
    if any(observed.get(key) != value for key, value in expected.items()):
        raise FleetManagerError("Core settings differ from the reviewed configuration.")


def _fleet_polling_upgrade(previous, candidate, parameter_rows):
    saved = detection_polling_setting(previous, parameter_rows)
    if saved is not None and POLLING_PARAMETER not in candidate.get("Parameters", {}):
        raise FleetManagerError("Release cannot preserve the Fleet detection polling setting")
    return saved is True


def _verify_fleet_polling_review(review, previous, candidate, parameter_rows):
    enabled = _fleet_polling_upgrade(previous, candidate, parameter_rows)
    if POLLING_PARAMETER not in candidate.get("Parameters", {}):
        return
    requests = [
        row for row in review.get("Parameters", []) if row.get("ParameterKey") == POLLING_PARAMETER
    ]
    error = "Reviewed upgrade does not preserve Fleet detection polling. Prepare a fresh plan."
    if len(requests) != 1:
        raise FleetManagerError(error)
    request = requests[0]
    current = str(enabled).lower()
    explicit = re.fullmatch(
        r"Reviewed opencdr-fleet-manager \S+ [a-f0-9]{64}"
        r" with explicit detection polling (true|false)",
        review.get("Description") or "",
    )
    if request.get("UsePreviousValue") is True:
        if (
            explicit
            or not any(row.get("ParameterKey") == POLLING_PARAMETER for row in parameter_rows)
            or request.get("ParameterValue") not in (None, current)
        ):
            raise FleetManagerError(error)
    elif request.get("ParameterValue") != (explicit[1] if explicit else current):
        raise FleetManagerError(error)


def prepare_change(
    args, session=None, *, create_only=False, change_set_name=None, platform_connection=None
):
    from . import core_console_observer as observer

    manifest, template = load_release(args.directory, args.sha256)
    if manifest["product"] == "opencdr-fleet-manager":
        require_portable_polling_binding(template)
    upgrade_connection = observer.upgrade_input(args)
    if upgrade_connection is not None and (
        manifest["product"] != "opencdr"
        or create_only
        or platform_connection is not None
        or args.legacy_api
    ):
        raise FleetManagerError("Observer-preserving upgrades require an existing IAM-only Core")
    evidence_object = getattr(args, "stackset_evidence_object", None)
    if evidence_object is not None and (
        manifest["product"] != "opencdr-fleet-manager"
        or "StackSetEvidenceObject" not in template["Parameters"]
        or not isinstance(evidence_object, str)
        or len(evidence_object) > 1024
        or (
            evidence_object
            and not re.fullmatch(
                r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/"
                r"(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*[A-Za-z0-9][A-Za-z0-9._-]*\.json",
                evidence_object,
            )
        )
    ):
        raise FleetManagerError(
            "StackSet reporting requires a compatible Fleet release and exact bucket/key.json"
        )
    replay_days = getattr(args, "detection_replay_days", None)
    configuration = getattr(args, "core_configuration", None)
    if configuration is not None and (
        manifest["product"] != "opencdr" or not create_only or replay_days is not None
    ):
        raise FleetManagerError("Use one reviewed configuration for a new Core installation.")
    custom = _single_core_parameters(template, configuration)
    if replay_days is not None and (
        manifest["product"] != "opencdr"
        or "DetectionReplayDays" not in template["Parameters"]
        or type(replay_days) is not int
        or not 7 <= replay_days <= 30
    ):
        raise FleetManagerError(
            "Detection replay requires a compatible Core artifact and 7–30 days"
        )
    polling = {
        key: getattr(args, flag, None)
        for key, flag in (
            ("PollIntervalMinutes", "poll_interval_minutes"),
            ("FullRefreshMinutes", "full_refresh_minutes"),
        )
    }
    for key, value in polling.items():
        if value is not None and (
            manifest["product"] != "opencdr-fleet-manager"
            or key not in template["Parameters"]
            or not isinstance(value, int)
            or isinstance(value, bool)
            or not 1 <= value <= (60 if key == "PollIntervalMinutes" else 1440)
        ):
            raise FleetManagerError(
                "Polling options require a compatible Fleet artifact and valid intervals"
            )
    detection_options = {}
    for key, flag, low, high in (
        ("DetectionPollIntervalMinutes", "detection_poll_interval_minutes", 1, 60),
        ("DetectionRetentionDays", "detection_retention_days", 7, 365),
        ("DetectionPollConcurrency", "detection_poll_concurrency", 2, 1000),
    ):
        value = getattr(args, flag, None)
        if value is not None:
            if (
                manifest["product"] != "opencdr-fleet-manager"
                or key not in template["Parameters"]
                or type(value) is not int
                or not low <= value <= high
            ):
                raise FleetManagerError(
                    f"{flag} requires a compatible Fleet artifact and {low}–{high}"
                )
            detection_options[key] = str(value)
    enabled = getattr(args, "detection_polling_enabled", None)
    if enabled is not None:
        if (
            manifest["product"] != "opencdr-fleet-manager"
            or "DetectionPollingEnabled" not in template["Parameters"]
            or type(enabled) is not bool
        ):
            raise FleetManagerError("Detection polling requires a compatible Fleet artifact")
        detection_options["DetectionPollingEnabled"] = str(enabled).lower()
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,17}", args.stage):
        raise FleetManagerError("Stage must contain 1–18 lowercase letters, digits and hyphens")
    for arn in args.principal_arn or []:
        if not re.fullmatch(r"arn:aws(?:-us-gov|-cn)?:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+", arn):
            raise FleetManagerError("Management principals must be exact IAM role ARNs")
    session = session or boto3.Session(profile_name=args.profile, region_name=args.region)
    verify_account(session, args.account_id)
    cfn, s3 = aws_client(session, "cloudformation"), aws_client(session, "s3")
    stack = manifest["product"] + "-" + args.stage
    bucket = args.artifact_bucket
    # Bucket ownership is checked before uploading any code or template.
    s3.head_bucket(Bucket=bucket, ExpectedBucketOwner=args.account_id)
    root = Path(args.directory)
    key = f"opencdr-releases/{manifest['product']}/{manifest['version']}/{args.sha256}"
    parameters = {
        "Stage": args.stage,
        "ArtifactBucket": bucket,
        "ArtifactKey": key + "/runtime.zip",
    }
    retained_observer_values = {}
    retain_polling_parameter = False
    if platform_connection is not None:
        if manifest["product"] == "opencdr":
            from .stackset_deploy import partition

            if not create_only or args.legacy_api:
                raise FleetManagerError(
                    "Use a new standalone Core install with legacy API disabled"
                )
            if partition(args.region) != "aws":
                raise FleetManagerError("Hosted Core IAM setup requires a commercial AWS Region")
            template, observer_parameters = observer.materialize_native_observer(
                template, platform_connection
            )
            parameters.update(observer_parameters)
        else:
            properties = template["Parameters"]
            if (
                not create_only
                or "PlatformBootstrapRoleArn" not in properties
                or properties.get("PlatformExternalId", {}).get("NoEcho") is not True
            ):
                raise FleetManagerError("Fleet release lacks reviewed private platform parameters")
            parameters.update(
                PlatformBootstrapRoleArn=platform_connection["bootstrap_role_arn"],
                PlatformExternalId=platform_connection["external_id"],
            )
    existing, source_named_roles = {}, False
    preserved = None
    try:
        live = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if create_only:
            raise FleetManagerError("This installation requires an unused stack name")
        from .storage_quarantine import require_unlocked

        require_unlocked(session, live)
        change_type = "UPDATE"
        # Keeping protected resources is a release gate, not an interactive prompt.
        live_template = cfn.get_template(StackName=stack)["TemplateBody"]
        if isinstance(live_template, str):
            live_template = json.loads(live_template)
        if manifest["product"] == "opencdr":
            if observer.has_observer(live_template):
                observer.verify_upgrade_target(
                    session,
                    cfn,
                    live,
                    live_template,
                    {"account_id": args.account_id, "region": args.region, "stage": args.stage},
                    upgrade_connection,
                )
                template, _ = observer.materialize_native_observer(template, upgrade_connection)
                retained_observer_values = {
                    observer.BOOTSTRAP: upgrade_connection["bootstrap_role_arn"],
                    observer.EXTERNAL: upgrade_connection["external_id"],
                }
            elif upgrade_connection is not None:
                raise FleetManagerError(
                    "The existing Core has no reviewed workspace observer to retain"
                )
        else:
            retained_observer_values = _fleet_workspace_parameters(
                live, live_template, template, args.stage
            )
        from .ownership_contract import require_compatible

        require_compatible(live_template, template)
        from .storage_bindings import apply_binding, current_binding, verify_physical

        binding = current_binding(live_template)
        if binding:
            if (binding["account_id"], binding["region"], binding["stage"]) != (
                args.account_id,
                args.region,
                args.stage,
            ):
                raise FleetManagerError("Recovered storage belongs to another deployment")
            verify_physical(session, binding)
            template = apply_binding(
                template,
                binding,
                parameters={
                    **{p["ParameterKey"]: p["ParameterValue"] for p in live.get("Parameters", [])},
                    **parameters,
                },
            )
            for logical in binding["resources"]:
                if (
                    template["Resources"][logical]["Properties"]
                    != live_template["Resources"][logical]["Properties"]
                ):
                    raise FleetManagerError(
                        "Recovered storage schema changes need a separate migration"
                    )
        if manifest["product"] == "opencdr":
            from .detection_activation import require_paused

            require_paused(session, stack, live_template)
        source_named_roles = any(
            resource.get("Type") == "AWS::IAM::Role"
            and "RoleName" in resource.get("Properties", {})
            for resource in live_template.get("Resources", {}).values()
        )
        _require_upgrade_protection(live_template, template)
        existing = {p["ParameterKey"]: p["ParameterValue"] for p in live.get("Parameters", [])}
        if manifest["product"] == "opencdr":
            from . import core_config

            preserved = _upgrade_settings(live, live_template, template)
            if preserved and preserved.get("Stage", args.stage) != args.stage:
                raise FleetManagerError(_STAGE_CHANGE)
            parameters.update(preserved or {})
            recorded = core_config.PARAMETER_NAMES & existing.keys()
            declared = core_config.PARAMETER_NAMES & live_template.get("Parameters", {}).keys()
            if not declared <= recorded or len(existing) != len(live.get("Parameters", [])):
                raise FleetManagerError("Cannot confirm the original Core settings before upgrade.")
            if not recorded <= template["Parameters"].keys():
                raise FleetManagerError("Core upgrade would drop a recorded configuration option.")
        if manifest["product"] == "opencdr-fleet-manager":
            saved_polling = _fleet_polling_upgrade(
                live_template, template, live.get("Parameters", [])
            )
            if enabled is None and POLLING_PARAMETER in template["Parameters"]:
                parameters[POLLING_PARAMETER] = str(saved_polling).lower()
                retain_polling_parameter = POLLING_PARAMETER in existing
            if (
                existing.get("StackSetEvidenceObject")
                and "StackSetEvidenceObject" not in template["Parameters"]
            ):
                raise FleetManagerError(
                    "Release cannot preserve the StackSet evidence object binding"
                )
            from .fleet_recovery import IMPORT_DESCRIPTION, pinned_bucket_name

            if live_template.get("Description") == IMPORT_DESCRIPTION:
                raise FleetManagerError(
                    "First recovery runtime must use a reviewed 'fleet package' and "
                    "'fleet deploy' to preserve all retained properties"
                )
            pinned = pinned_bucket_name(live_template, existing)
            if pinned:
                if "DetectionEvidenceBucketName" not in template["Parameters"]:
                    raise FleetManagerError(
                        "Release cannot preserve the recovered evidence bucket; "
                        "use a compatible artifact"
                    )
                parameters["DetectionEvidenceBucketName"] = pinned
                if pinned_bucket_name(template, {**existing, **parameters}) != pinned:
                    raise FleetManagerError("Release changes the retained evidence bucket binding")
        # Existing optional infrastructure values survive upgrades.
        parameters = {
            **{k: v for k, v in existing.items() if k in template["Parameters"]},
            **parameters,
        }
    except ClientError as error:
        if error.response["Error"]["Code"] != "ValidationError" or "does not exist" not in str(
            error
        ):
            raise
        if (
            create_only
            and error.response["Error"].get("Message") != f"Stack with id {stack} does not exist"
        ):
            raise
        if upgrade_connection is not None:
            raise FleetManagerError("The existing Core to upgrade was not found") from None
        change_type = "CREATE"
    parameters["LegacyApiEnabled"] = (
        existing.get("LegacyApiEnabled", "false")
        if args.legacy_api is None
        else "true"
        if args.legacy_api
        else "false"
    )
    parameters["ManagementPrincipalArns"] = (
        existing.get("ManagementPrincipalArns", "")
        if args.principal_arn is None
        else ",".join(args.principal_arn)
    )
    parameters["PreserveRoleNames"] = existing.get(
        "PreserveRoleNames", "true" if source_named_roles else "false"
    )
    parameters.update({key: str(value) for key, value in polling.items() if value is not None})
    parameters.update(detection_options)
    detection_polling_on_create = (
        change_type == "CREATE"
        and manifest["product"] == "opencdr-fleet-manager"
        and "DetectionPollingEnabled" in template["Parameters"]
    )
    if detection_polling_on_create:
        parameters.setdefault("DetectionPollingEnabled", "true")
    parameters.update(custom)
    if evidence_object is not None:
        parameters["StackSetEvidenceObject"] = evidence_object
    if replay_days is not None:
        parameters["DetectionReplayDays"] = str(replay_days)
    if "DetectionReplayDays" in template["Parameters"]:
        retained_replay = str(
            parameters.get(
                "DetectionReplayDays",
                template["Parameters"]["DetectionReplayDays"].get("Default", 7),
            )
        )
        if not retained_replay.isdigit() or not 7 <= int(retained_replay) <= 30:
            raise FleetManagerError("Detection replay retention must remain between 7 and 30 days")
    if set(polling) <= template["Parameters"].keys():
        resolved = {
            key: int(parameters.get(key, template["Parameters"][key]["Default"])) for key in polling
        }
        if not 1 <= resolved["PollIntervalMinutes"] <= 60 or not (
            resolved["PollIntervalMinutes"] <= resolved["FullRefreshMinutes"] <= 1440
        ):
            raise FleetManagerError(
                "Full refresh must be at least the poll interval and at most 1440 minutes"
            )
    for name in ("runtime.zip", "template.json", "release.json"):
        s3.put_object(
            Bucket=bucket,
            Key=key + "/" + name,
            Body=(root / name).read_bytes(),
            ExpectedBucketOwner=args.account_id,
            ServerSideEncryption="AES256",
        )
    from .deployment_template import digest, materialize

    deployed_template = materialize(template, {**parameters, **retained_observer_values})
    deployed_digest = digest(deployed_template)
    deployed_key = key + "/deployments/" + deployed_digest + ".json"
    s3.put_object(
        Bucket=bucket,
        Key=deployed_key,
        Body=json.dumps(deployed_template, sort_keys=True, separators=(",", ":")).encode(),
        ExpectedBucketOwner=args.account_id,
        ServerSideEncryption="AES256",
    )
    name = change_set_name or ("opencdr-" + uuid.uuid4().hex)
    suffix = "amazonaws.com.cn" if args.region.startswith("cn-") else "amazonaws.com"
    description = f"Reviewed {manifest['product']} {manifest['version']} {args.sha256}"
    if change_type == "UPDATE" and enabled is not None:
        description += f" with explicit detection polling {str(enabled).lower()}"
    result = cfn.create_change_set(
        StackName=stack,
        ChangeSetName=name,
        ChangeSetType=change_type,
        TemplateURL=f"https://{bucket}.s3.{args.region}.{suffix}/{deployed_key}",
        Parameters=[
            (
                {"ParameterKey": k, "UsePreviousValue": True}
                if k in retained_observer_values
                or (k == POLLING_PARAMETER and retain_polling_parameter)
                else {"ParameterKey": k, "ParameterValue": v}
            )
            for k, v in parameters.items()
        ],
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Description=description,
    )
    cfn.get_waiter("change_set_create_complete").wait(
        ChangeSetName=result["Id"], WaiterConfig={"Delay": 5, "MaxAttempts": 60}
    )
    review = cfn.describe_change_set(ChangeSetName=result["Id"])
    changes = _change_pages(cfn, result["Id"], review)
    _check_core_upgrade(review, changes, preserved)
    if configuration is not None:
        verify_core_parameters(template, configuration, review.get("Parameters", []))
    if upgrade_connection is not None:
        observer.verify_upgrade_review(deployed_template, review, changes, upgrade_connection)
    elif retained_observer_values:
        _verify_fleet_workspace_review(review, retained_observer_values)
    return {
        "change_set_arn": result["Id"],
        "stack": stack,
        "changes": changes,
        "release_sha256": args.sha256,
        "deployment_template_sha256": deployed_digest,
        **(
            {"detection_polling_enabled": parameters["DetectionPollingEnabled"] == "true"}
            if detection_polling_on_create
            else {}
        ),
        "executed": False,
    }


def _artifact_bucket_name(account_id, region):
    if not re.fullmatch(r"\d{12}", account_id) or not re.fullmatch(
        r"[a-z]{2}(?:-[a-z]+)+-\d+", region
    ):
        raise FleetManagerError("Use a valid AWS account ID and region")
    return f"opencdr-artifacts-{account_id}-{region}"


def artifact_bucket_template(account_id, region, *, write_once=True):
    """Return the exact CloudFormation template used for OpenCDR artifact buckets."""
    bucket = _artifact_bucket_name(account_id, region)
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Customer-owned OpenCDR release artifacts",
        "Resources": {
            "ArtifactBucket": {
                "Type": "AWS::S3::Bucket",
                "DeletionPolicy": "Retain",
                "UpdateReplacePolicy": "Retain",
                "Properties": {
                    "BucketName": bucket,
                    "BucketEncryption": {
                        "ServerSideEncryptionConfiguration": [
                            {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                        ]
                    },
                    "VersioningConfiguration": {"Status": "Enabled"},
                    "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                },
            },
            "ArtifactBucketPolicy": {
                "Type": "AWS::S3::BucketPolicy",
                "Properties": {
                    "Bucket": {"Ref": "ArtifactBucket"},
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": [
                                    {"Fn::GetAtt": ["ArtifactBucket", "Arn"]},
                                    {"Fn::Sub": "${ArtifactBucket.Arn}/*"},
                                ],
                                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                            }
                        ],
                    },
                },
            },
        },
        "Outputs": {"ArtifactBucketName": {"Value": {"Ref": "ArtifactBucket"}}},
    }
    if write_once:
        from .stackset_deploy import PREFIX

        statements = template["Resources"]["ArtifactBucketPolicy"]["Properties"]["PolicyDocument"][
            "Statement"
        ]
        artifact_objects = {"Fn::Sub": "${ArtifactBucket.Arn}/" + PREFIX + "*"}
        protection = {"Effect": "Deny", "Principal": "*", "Resource": artifact_objects}
        safeguards = [
            protection
            | {"Action": "s3:PutObject", "Condition": {"Null": {"s3:if-none-match": "true"}}},
            protection | {"Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"]},
        ]
        statements.extend(safeguards)
    return template


def bootstrap_upgrade_status(session, account_id, region):
    """Classify a managed bucket upgrade without changing its stack or policy."""
    from .stackset_deploy import partition, verify_bucket

    bucket = _artifact_bucket_name(account_id, region)
    verify_account(session, account_id)
    cfn = aws_client(session, "cloudformation")
    stack = "opencdr-artifacts-" + region
    original = cfn.get_template(StackName=stack, TemplateStage="Original")["TemplateBody"]
    if isinstance(original, str):
        original = json.loads(original)

    original_bootstrap = artifact_bucket_template(account_id, region, write_once=False)
    if original == original_bootstrap:
        policy = json.loads(
            aws_client(session, "s3").get_bucket_policy(
                Bucket=bucket, ExpectedBucketOwner=account_id
            )["Policy"]
        )
        bucket_arn = f"arn:{partition(region)}:s3:::{bucket}"
        statement = original_bootstrap["Resources"]["ArtifactBucketPolicy"]["Properties"][
            "PolicyDocument"
        ]["Statement"][0]
        expected = statement | {"Resource": [bucket_arn, bucket_arn + "/*"]}
        if policy != {"Version": "2012-10-17", "Statement": [expected]}:
            raise FleetManagerError(
                "The live bucket policy differs from the original OpenCDR policy. "
                "Ask the bucket owner to review the StackSet artifact policy."
            )
        return "upgrade"
    if original == artifact_bucket_template(account_id, region):
        verify_bucket(
            aws_client(session, "s3"),
            {
                "artifact_bucket": bucket,
                "artifact_bucket_owner": account_id,
                "region": region,
            },
        )
        return "already-protected"
    raise FleetManagerError(
        "The existing bucket stack is not the original OpenCDR bootstrap template. "
        "Ask the bucket owner to review the StackSet artifact policy."
    )


def prepare_bootstrap(args, session=None, *, request_token=None, wait=True):
    """Prepare the customer-owned artifact bucket through the same review flow."""
    bucket = _artifact_bucket_name(args.account_id, args.region)
    if request_token is not None and not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9-]{0,109}", request_token
    ):
        raise FleetManagerError("Use a valid artifact bucket request token")
    session = session or boto3.Session(profile_name=args.profile, region_name=args.region)
    stack = "opencdr-artifacts-" + args.region
    change_type = "CREATE"
    if getattr(args, "upgrade_existing", False):
        status = bootstrap_upgrade_status(session, args.account_id, args.region)
        if status == "already-protected":
            return {"stack": stack, "artifact_bucket": bucket, "state": status}
        change_type = "UPDATE"
    else:
        verify_account(session, args.account_id)

    cfn = aws_client(session, "cloudformation")
    template = artifact_bucket_template(args.account_id, args.region)
    result = cfn.create_change_set(
        StackName=stack,
        ChangeSetName="opencdr-bootstrap-" + (request_token or uuid.uuid4().hex),
        ChangeSetType=change_type,
        TemplateBody=json.dumps(template),
        Description="Create a private, encrypted, retained OpenCDR artifact bucket",
        **({"ClientToken": request_token} if request_token is not None else {}),
    )
    receipt = {
        "change_set_arn": result["Id"],
        "stack": stack,
        "artifact_bucket": bucket,
        "executed": False,
    }
    if not wait:
        return {**receipt, "stack_id": result["StackId"]}
    cfn.get_waiter("change_set_create_complete").wait(
        ChangeSetName=result["Id"], WaiterConfig={"Delay": 5, "MaxAttempts": 60}
    )
    review = cfn.describe_change_set(ChangeSetName=result["Id"])
    return {**receipt, "changes": review.get("Changes", [])}


def configure_parser(commands):
    release = commands.add_parser("release", help="install prebuilt CloudFormation releases")
    actions = release.add_subparsers(dest="release_command", required=True)
    from .detection_activation import configure_parser as activation_parser
    from .storage_recovery import configure_parser as recovery_parser

    activation_parser(actions)
    recovery_parser(actions)
    bootstrap = actions.add_parser("bootstrap", help="prepare a private artifact bucket once")
    bootstrap.add_argument("--profile", required=True)
    bootstrap.add_argument("--account-id", required=True)
    bootstrap.add_argument("--region", default="us-east-1")
    bootstrap.add_argument(
        "--upgrade-existing",
        action="store_true",
        help="review adding StackSet artifact protections to the original OpenCDR bucket stack",
    )
    sync = actions.add_parser("sync", help="verify and cache approved deployment artifacts")
    source = sync.add_mutually_exclusive_group(required=True)
    source.add_argument("url", nargs="?", help="HTTPS URL for your signed approved-releases.json")
    source.add_argument(
        "--official",
        action="store_true",
        help="refresh the signed official catalogue and fetch its latest compatible packages",
    )
    sync.add_argument(
        "--component",
        choices=("core", "fleet"),
        action="append",
        help="with --official, fetch only selected components (default: both)",
    )
    export = actions.add_parser(
        "export", help="maintainer: export an audited compiled template and ZIP"
    )
    export.add_argument("template", type=Path)
    export.add_argument("runtime", type=Path)
    export.add_argument("directory", type=Path)
    export.add_argument("--product", choices=sorted(PRODUCTS), required=True)
    export.add_argument("--version", required=True)
    export.add_argument("--stage", required=True)
    export.add_argument("--region", required=True)
    export.add_argument("--account-id", required=True)
    connect = actions.add_parser("connection", help="write a secret-free Core CLI/MCP connection")
    connect.add_argument("file", type=Path)
    connect.add_argument("--url", required=True)
    connect.add_argument("--profile", required=True)
    connect.add_argument("--account-id", required=True)
    connect.add_argument("--region", default="us-east-1")
    connect.add_argument("--stage", required=True)
    for field in ("issuer", "tenant", "subject"):
        connect.add_argument("--identity-" + field)
    connect.add_argument(
        "--access",
        choices=[
            "observer",
            "delivery",
            "triage",
            "operator",
            "responder",
            "administrator",
            "integration",
        ],
        default="operator",
    )
    flags = actions.add_parser(
        "flags", help="inspect typed infrastructure parameters in a pinned release; no AWS calls"
    )
    flags.add_argument("directory", type=Path)
    flags.add_argument("--sha256", required=True)
    verify = actions.add_parser("verify")
    verify.add_argument("directory", type=Path)
    verify.add_argument("--sha256", required=True)
    download = actions.add_parser("download")
    download.add_argument("url")
    download.add_argument("directory", type=Path)
    download.add_argument("--sha256", required=True)
    plan = actions.add_parser(
        "plan",
        help="prepare an AWS change set or read the proposed StackSet scope",
        usage=(
            "%(prog)s DIRECTORY\n"
            "       --sha256 SHA --profile PROFILE --account-id ID\n"
            "       --stage STAGE --artifact-bucket BUCKET [options]"
        ),
        description=(
            "For a single stack, this uploads files to S3 and creates a CloudFormation "
            "change set in AWS. S3 charges may apply. Review it before running ocdr "
            "release execute. With StackSet targets, this reads AWS and returns a rollout "
            "plan without uploading files or deploying. Use ocdr install plan for a "
            "local installation plan with no AWS calls."
        ),
    )
    plan.add_argument("directory", type=Path)
    plan.add_argument("--sha256", required=True)
    plan.add_argument("--profile", required=True)
    plan.add_argument("--account-id", required=True)
    plan.add_argument("--region", default="us-east-1")
    plan.add_argument("--stage", required=True)
    plan.add_argument("--artifact-bucket", required=True)
    plan.add_argument("--principal-arn", action="append")
    from .core_console_observer import add_upgrade_arguments
    from .stacksets import add_rollout_scope

    add_upgrade_arguments(plan)
    add_rollout_scope(plan, common=True)
    plan.add_argument(
        "--poll-interval-minutes", type=int, help="Fleet health/configuration polling"
    )
    plan.add_argument("--full-refresh-minutes", type=int, help="Fleet full configuration refresh")
    plan.add_argument("--detection-poll-interval-minutes", type=int)
    plan.add_argument("--detection-retention-days", type=int)
    plan.add_argument("--detection-poll-concurrency", type=int)
    evidence = plan.add_mutually_exclusive_group()
    evidence.add_argument(
        "--stackset-evidence-object", help="Exact bucket/key.json for Fleet StackSet reporting"
    )
    evidence.add_argument(
        "--disable-stackset-evidence",
        dest="stackset_evidence_object",
        action="store_const",
        const="",
    )
    detection_polling = plan.add_mutually_exclusive_group()
    detection_polling.add_argument(
        "--enable-detection-polling", dest="detection_polling_enabled", action="store_true"
    )
    detection_polling.add_argument(
        "--pause-detection-polling", dest="detection_polling_enabled", action="store_false"
    )
    plan.set_defaults(detection_polling_enabled=None)
    plan.add_argument(
        "--detection-replay-days",
        type=int,
        help="Core durable detection replay retention (7–30 days)",
    )
    legacy = plan.add_mutually_exclusive_group()
    legacy.add_argument("--legacy-api", action="store_true", default=None)
    legacy.add_argument("--disable-legacy-api", dest="legacy_api", action="store_false")
    execute = actions.add_parser("execute", help="execute an exact reviewed change set")
    execute.add_argument("change_set_arn")
    execute.add_argument("--profile", required=True)
    execute.add_argument("--account-id", required=True)
    execute.add_argument("--region", default="us-east-1")
    add_upgrade_arguments(execute)


def flag_catalog(directory, manifest_sha256):
    manifest, template = load_release(directory, manifest_sha256)
    parameters = []
    for name, spec in sorted(template["Parameters"].items()):
        sensitive = str(spec.get("NoEcho", "false")).lower() == "true"
        allowed = spec.get("AllowedValues")
        kind = (
            "boolean"
            if isinstance(allowed, list) and set(map(str, allowed)) == {"true", "false"}
            else spec["Type"]
        )
        item = {
            "id": name,
            "type": kind,
            "sensitive": sensitive,
            "description": spec.get("Description", ""),
            "constraints": {
                k: v
                for k, v in spec.items()
                if k
                in {
                    "AllowedValues",
                    "AllowedPattern",
                    "MinValue",
                    "MaxValue",
                    "MinLength",
                    "MaxLength",
                }
            },
        }
        if not sensitive and "Default" in spec:
            item["default"] = spec["Default"]
        parameters.append(item)
    return {
        "schema_version": "1.0.0",
        "product": manifest["product"],
        "release_version": manifest["version"],
        "release_sha256": manifest_sha256,
        "application": "reviewed_deploy_plan",
        "authority": "deployment_iam",
        "parameters": parameters,
        "changes_aws": False,
        "workflow": [
            "release plan",
            "independent plan review",
            "release execute",
            "independent runtime and installation verification",
        ],
        "runtime_flags": (
            "Read /configuration/flags at the management owner; use reviewed API mutations."
        ),
    }


def run(args):
    if args.release_command == "sync":
        if args.official:
            from .official_releases import sync_official

            print(json.dumps(sync_official(args.component), indent=2))
            return 0
        if args.component:
            raise FleetManagerError("--component requires --official")
        from .guided_release_index import sync

        print(json.dumps(sync(args.url), indent=2))
        return 0
    if args.release_command == "flags":
        print(json.dumps(flag_catalog(args.directory, args.sha256), indent=2))
        return 0
    if args.release_command == "storage-recovery":
        from .storage_recovery import run as recovery_run

        return recovery_run(args)
    if args.release_command == "detection-activation":
        from .detection_activation import run as activation_run

        return activation_run(args)
    if args.release_command == "export":
        from .release_builder import export_release

        result = export_release(
            args.template,
            args.runtime,
            args.directory,
            product=args.product,
            version=args.version,
            stage=args.stage,
            region=args.region,
            account_id=args.account_id,
        )
    elif args.release_command == "connection":
        from .core_api import CoreAPI

        config = {
            "mode": "core",
            "auth_mode": "iam",
            "url": args.url,
            "aws_profile": args.profile,
            "access": args.access,
            "deployment": {
                "account_id": args.account_id,
                "home_region": args.region,
                "stage": args.stage,
            },
        }
        identity = {
            k: getattr(args, "identity_" + k, None) for k in ("issuer", "tenant", "subject")
        }
        if any(identity.values()):
            from .delegation import delegated_request

            try:
                delegated_request("GET", "/status", None, identity, config["deployment"])
            except ValueError as error:
                raise FleetManagerError(str(error)) from error
            config["identity"] = identity
        client = CoreAPI(config)
        report = client.verify()
        if "identity" in config:
            if report.get("capabilities", {}).get("trusted_identity") != "1.0.0":
                raise FleetManagerError("Core does not support trusted identity delegation")
            # Verify the subject grant too, using a bounded read with no side effect.
            code, _ = client.request("GET", "/case-access")
            if code != 200:
                raise FleetManagerError("The owner has not granted this delegated identity access")
        args.file.parent.mkdir(parents=True, exist_ok=True)
        with args.file.open("x") as destination:
            destination.write(json.dumps(config, indent=2) + "\n")
        args.file.chmod(0o600)
        result = {"connection": str(args.file), "verified": True}
    elif args.release_command == "verify":
        result = load_release(args.directory, args.sha256)[0]
    elif args.release_command == "download":
        result = download_release(args.url, args.sha256, args.directory)[0]
    elif args.release_command == "plan":
        from .stacksets import plan_release, release_uses_stacksets

        if release_uses_stacksets(args):
            if (
                getattr(args, "core_console_bootstrap", None) is not None
                or getattr(args, "core_console_bootstrap_sha256", None) is not None
            ):
                raise FleetManagerError("Workspace observer upgrades require a standalone Core")
            return plan_release(args)
        result = prepare_change(args)
    elif args.release_command == "bootstrap":
        result = prepare_bootstrap(args)
    else:
        result = execute_change(args)
    print(json.dumps(result, indent=2, default=str))
    return 0


def execute_change(args, session=None, *, create_only=False, request_token=None):
    from . import core_console_observer as observer

    upgrade_connection = observer.upgrade_input(args)
    session = session or boto3.Session(profile_name=args.profile, region_name=args.region)
    verify_account(session, args.account_id)
    if not args.change_set_arn.startswith(
        f"arn:aws:cloudformation:{args.region}:{args.account_id}:changeSet/opencdr-"
    ):
        raise FleetManagerError("Use a reviewed change-set ARN in the selected account and region")
    cfn = aws_client(session, "cloudformation")
    review = cfn.describe_change_set(ChangeSetName=args.change_set_arn)
    if review["Status"] != "CREATE_COMPLETE" or review["ExecutionStatus"] != "AVAILABLE":
        raise FleetManagerError("Change set is not available for execution")
    from .detection_activation import template_body
    from .ownership_contract import require_compatible, verify_change_runtime
    from .storage_bindings import current_binding, verify_physical
    from .storage_quarantine import require_unlocked

    state = cfn.describe_stacks(StackName=review["StackId"])["Stacks"][0]
    require_unlocked(session, state)
    if create_only and state["StackStatus"] != "REVIEW_IN_PROGRESS":
        raise FleetManagerError("Guided installation cannot modify an existing stack")
    proposed_template = template_body(cfn, ChangeSetName=args.change_set_arn)
    fleet_change = review.get("StackName", "").startswith("opencdr-fleet-manager-")
    if fleet_change:
        require_portable_polling_binding(proposed_template)
    configuration = getattr(args, "core_configuration", None)
    if configuration is not None:
        verify_core_parameters(proposed_template, configuration, review.get("Parameters", []))
    previous_template = (
        None
        if state["StackStatus"] == "REVIEW_IN_PROGRESS"
        else template_body(cfn, StackName=review["StackId"])
    )
    if previous_template is not None:
        require_compatible(previous_template, proposed_template)
        _require_upgrade_protection(previous_template, proposed_template)
        if fleet_change:
            _verify_fleet_polling_review(
                review, previous_template, proposed_template, state.get("Parameters", [])
            )
            retained = _fleet_workspace_parameters(
                state,
                previous_template,
                proposed_template,
                review["StackName"].removeprefix("opencdr-fleet-manager-"),
            )
            if retained:
                _verify_fleet_workspace_review(review, retained)
    if previous_template is not None and observer.has_observer(previous_template):
        stack_name = review.get("StackName", "")
        stage = stack_name.removeprefix("opencdr-")
        target = {"account_id": args.account_id, "region": args.region, "stage": stage}
        observer.verify_upgrade_target(
            session,
            cfn,
            state,
            previous_template,
            target,
            upgrade_connection,
        )
        changes = _change_pages(cfn, args.change_set_arn, review)
        observer.verify_upgrade_review(proposed_template, review, changes, upgrade_connection)
    elif upgrade_connection is not None or (
        previous_template is not None and observer.has_observer(proposed_template)
    ):
        raise FleetManagerError(
            "Observer-preserving upgrades require an existing workspace observer"
        )
    verify_change_runtime(session, review, proposed_template)
    if previous_template is not None:
        original = current_binding(previous_template)
        proposed = current_binding(proposed_template)
        if proposed != original:
            raise FleetManagerError("Storage binding changes require the recovery controller")
        if original:
            verify_physical(session, original)
    if review.get("StackName", "").startswith("opencdr-") and not review["StackName"].startswith(
        "opencdr-fleet-manager-"
    ):
        from .detection_activation import claim_deployment, guarded

        # A reviewed change set can sit pending while reads are reactivated.
        # Never rely on the planning-time check to authorize execution.
        live = cfn.describe_stacks(StackName=review["StackId"])["Stacks"][0]
        target = template_body(cfn, StackName=review["StackId"], ChangeSetName=args.change_set_arn)
        if "DetectionFeedTable" in target.get("Resources", {}) and not guarded(target):
            raise FleetManagerError(
                "Reviewed change set would remove the Core read activation guard"
            )
        if live["StackStatus"] != "REVIEW_IN_PROGRESS":
            previous = template_body(cfn, StackName=review["StackId"])
            _require_upgrade_protection(previous, target)
            preserved = _upgrade_settings(live, previous, target)
            if preserved is not None:
                _check_core_upgrade(
                    review, _change_pages(cfn, args.change_set_arn, review), preserved
                )
            if "DetectionFeedTable" in previous.get(
                "Resources", {}
            ) and "DetectionFeedTable" not in target.get("Resources", {}):
                raise FleetManagerError("Reviewed change set would remove Core detection storage")
            claim_deployment(
                session,
                review["StackId"],
                previous,
                args.change_set_arn,
            )
    cfn.execute_change_set(
        ChangeSetName=args.change_set_arn,
        **({"ClientRequestToken": request_token} if request_token is not None else {}),
    )
    return {
        "change_set_arn": args.change_set_arn,
        "stack_id": review["StackId"],
        "status": "started",
    }
