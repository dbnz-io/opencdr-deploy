"""The same narrow, versioned Core settings contract for plans, updates and presets."""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass

from .guided_install import require

SOURCES = {
    "aws.signin": "Console sign-in",
    "aws.iam": "IAM",
    "aws.sts": "STS",
    "aws.lambda": "Lambda",
    "aws.ec2": "EC2",
    "aws.cloudtrail": "CloudTrail configuration",
    "aws.config": "AWS Config",
    "aws.securityhub": "Security Hub",
    "aws.secretsmanager": "Secrets Manager",
    "aws.ssm": "Systems Manager",
    "aws.s3": "S3",
    "aws.rds": "RDS",
    "aws.guardduty": "GuardDuty configuration",
    "aws.dynamodb": "DynamoDB",
}
PACKAGES = {
    "aws-essential": "Essential",
    "aws-standard": "Standard",
    "aws-extended": "Extended visibility",
}
LOG_DAYS = (
    1,
    3,
    5,
    7,
    14,
    30,
    60,
    90,
    120,
    150,
    180,
    365,
    400,
    545,
    731,
    1096,
    1827,
    2192,
    2557,
    2922,
    3288,
    3653,
)


@dataclass(frozen=True)
class Setting:
    parameter: str
    title: str
    kind: type = bool
    bounds: tuple[int, int] | None = None


FIELDS = {
    "cloudtrail": Setting("CloudTrailEnabled", "CloudTrail events"),
    "guardduty": Setting("GuardDutyFindingsEnabled", "GuardDuty findings"),
    "disabled_sources": Setting("DisabledCloudTrailSources", "Excluded CloudTrail services", list),
    "xray": Setting("XRayEnabled", "X-Ray tracing"),
    "recovery": Setting("AdditionalPointInTimeRecoveryEnabled", "Extend point-in-time recovery"),
    "custom_metrics": Setting("CustomMetricsEnabled", "Core metrics in CloudWatch"),
    "alarm_actions": Setting("OpsAlarmActionsEnabled", "Operational alarm actions"),
    "alarm_email": Setting("OpsAlarmEmail", "Operational alarm email", str),
    "log_days": Setting("LogRetentionDays", "Log retention", int, (1, 3653)),
    "archive": Setting("ArchiveEnabled", "Deliver new records to the S3 archive"),
    "replay_days": Setting("DetectionReplayDays", "Detection replay window", int, (7, 30)),
    "budget_usd": Setting("MonthlyBudgetUsd", "Monthly budget alert", int, (1, 1000000)),
}
BY_PARAMETER = {field.parameter: name for name, field in FIELDS.items()}
PARAMETER_NAMES = frozenset(BY_PARAMETER)
EXTRA = {"package", "require_hardened"}


def _value(key, value):
    field = FIELDS[key]
    message = f"Check the value for {field.title}."
    require(type(value) is field.kind, message)
    if field.kind is int:
        lo, hi = field.bounds
        require(lo <= value <= hi, f"{field.title} must be between {lo} and {hi}.")
        if key == "log_days":
            require(value in LOG_DAYS, "Use a supported CloudWatch log retention period.")
    elif field.kind is list:
        require(
            len(value) <= len(SOURCES)
            and all(type(x) is str and x in SOURCES for x in value)
            and len(set(value)) == len(value),
            message,
        )
        return sorted(value)
    elif field.kind is str:
        require(
            not value
            or len(value) <= 254
            and ".." not in value
            and re.fullmatch(
                r"[a-zA-Z0-9_+%-]+(?:\.[a-zA-Z0-9_+%-]+)*@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+",
                value,
            ),
            "Enter a single operational alarm email address.",
        )
    return value


def validate(configuration, *, stackset):
    require(
        type(configuration) is dict
        and configuration
        and set(configuration) <= FIELDS.keys() | EXTRA,
        "Use the supported Core settings only. Check your preset or plan.",
    )
    result = {}
    for key, value in configuration.items():
        if key == "package":
            require(
                type(value) is str and value in PACKAGES, "Select a supported detection package."
            )
            result[key] = value
        elif key == "require_hardened":
            require(value is True, "Storage protection cannot be downgraded by a preset.")
            result[key] = value
        else:
            result[key] = _value(key, value)
    return result


def disabled(configuration):
    if not configuration:
        return ()
    result = list(configuration.get("disabled_sources", ()))
    if configuration.get("cloudtrail") is False:
        result = [
            *SOURCES,
            "cloudtrail-signin-events",
            "cloudtrail-data-events",
            "cloudtrail-read-management-events",
            "cloudtrail-management-events",
        ]
    if configuration.get("guardduty") is False:
        result.append("guardduty-findings")
    return tuple(result)


def output(template, key):
    return template.get("Outputs", {}).get(key, {}).get("Value")


def _encode(value):
    if type(value) is list:
        return ",".join(value)
    if type(value) is bool:
        return "true" if value else "false"
    return str(value)


def _decode(key, raw):
    kind = FIELDS[key].kind
    if kind is bool:
        require(raw in ("true", "false"), "Expected a boolean Core parameter.")
        value = raw == "true"
    elif kind is list:
        require(isinstance(raw, str), "Expected a list of excluded CloudTrail services.")
        value = raw.split(",") if raw else []
    elif kind is int:
        require(
            type(raw) in (int, str) and re.fullmatch(r"[0-9]{1,8}", str(raw)),
            "Expected an integer Core parameter.",
        )
        value = int(raw)
    else:
        value = raw
    return _value(key, value)


def supported(template):
    """No generic template passthrough. Old releases expose replay days only."""
    version = output(template, "CoreConfigurationVersion")
    params = template.get("Parameters", {})
    result = {}
    for key, field in FIELDS.items():
        if key != "replay_days" and version != "1":
            continue
        spec = params.get(field.parameter)
        if not spec:
            continue
        require(
            isinstance(spec, dict)
            and spec.get("Type") == ("Number" if field.kind is int else "String")
            and "Default" in spec
            and str(spec.get("NoEcho", "false")).lower() == "false",
            f"Unsupported release declaration for {field.title}.",
        )
        result[key] = spec
    return result


def current(template, parameters):
    return {
        key: _decode(key, parameters.get(FIELDS[key].parameter, spec["Default"]))
        for key, spec in supported(template).items()
    }


def parameters(configuration, template, *, stackset):
    settings = validate(configuration, stackset=stackset)
    contract = supported(template)
    if settings.get("require_hardened"):
        require(
            output(template, "CoreSecurityProfile") == "hardened",
            "Choose a Core release built with hardened storage protection.",
        )
        from .stackset_deploy import require_core_retention

        require_core_retention(deepcopy(template))
    result = {}
    for key, value in settings.items():
        if key in EXTRA:
            continue
        field = FIELDS[key]
        require(
            key in contract,
            f"This Core release cannot change {field.title}. Choose a compatible release.",
        )
        spec = contract[key]
        encoded = _encode(value)
        message = f"{field.title} is outside this Core release's supported values."
        if field.kind is int:
            require(
                int(spec.get("MinValue", field.bounds[0]))
                <= value
                <= int(spec.get("MaxValue", field.bounds[1])),
                message,
            )
        if "AllowedValues" in spec:
            require(any(str(x) == encoded for x in spec["AllowedValues"]), message)
        if field.kind in (str, list):
            require(
                int(spec.get("MinLength", 0)) <= len(encoded) <= int(spec.get("MaxLength", 4096)),
                message,
            )
        result[field.parameter] = encoded
    return result


def validate_parameters(changes, template, *, stackset):
    require(
        isinstance(changes, dict)
        and changes.keys() <= PARAMETER_NAMES
        and all(type(v) is str for v in changes.values()),
        "Unrecognized Core parameters.",
    )
    if changes:
        decoded = {BY_PARAMETER[k]: _decode(BY_PARAMETER[k], v) for k, v in changes.items()}
        require(
            parameters(decoded, template, stackset=stackset) == changes,
            "Core parameter overrides do not match the reviewed configuration.",
        )


def display(key, value):
    if key == "package":
        return PACKAGES[value]
    if type(value) is bool:
        return "On" if value else "Off"
    if key == "disabled_sources":
        return ", ".join(SOURCES[k] for k in value) or "None"
    if key == "budget_usd":
        return f"USD {value}"
    if key in ("log_days", "replay_days"):
        return "1 day" if value == 1 else f"{value} days"
    return value or "None"


def describe(configuration):
    result = []
    for key, setting in FIELDS.items():
        if key in configuration:
            result.append(f"{setting.title} · {display(key, configuration[key])}")
    if configuration.get("require_hardened"):
        result.append("Storage protection · Require hardened")
    if package := configuration.get("package"):
        result.append(f"Detection package · {PACKAGES[package]} · review after activation")
    return result
