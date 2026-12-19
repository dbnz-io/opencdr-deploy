"""Read the saved detection polling setting across Fleet deployment formats."""

from .fleet_api import FleetManagerError

POLLING_PARAMETER = "DetectionPollingEnabled"
_POLLING_RULE = "DetectionScheduleEventsRuleSchedule1"
_POLLING_FUNCTIONS = ("DetectionScheduleLambdaFunction", "DetectionPollLambdaFunction")
_UNKNOWN_POLLING = "Cannot verify the existing Fleet detection polling setting."
_PORTABLE_BINDING_ERROR = (
    "Release cannot preserve the Fleet detection polling setting without matching "
    "schedule and worker bindings."
)


def detection_polling_setting(template, parameter_rows=()):
    values = [
        row.get("ParameterValue")
        for row in parameter_rows
        if row.get("ParameterKey") == POLLING_PARAMETER
    ]
    declared = POLLING_PARAMETER in template.get("Parameters", {})
    if values or declared:
        if not declared or values not in (["true"], ["false"]):
            raise FleetManagerError(_UNKNOWN_POLLING)
        require_portable_polling_binding(template)
        return values == ["true"]

    resources = template.get("Resources", {})
    rule = resources.get(_POLLING_RULE)
    if rule is None and not any(name in resources for name in _POLLING_FUNCTIONS):
        return None
    state = (rule or {}).get("Properties", {}).get("State")
    if (rule or {}).get("Type") != "AWS::Events::Rule" or state not in ("ENABLED", "DISABLED"):
        raise FleetManagerError(_UNKNOWN_POLLING)
    enabled = state == "ENABLED"
    if not _workers_match(resources, str(enabled).lower()):
        raise FleetManagerError(_UNKNOWN_POLLING)
    return enabled


def _workers_match(resources, expected):
    for name in _POLLING_FUNCTIONS:
        worker = resources.get(name, {})
        environment = worker.get("Properties", {}).get("Environment", {}).get("Variables", {})
        if (
            worker.get("Type") != "AWS::Lambda::Function"
            or "Condition" in worker
            or environment.get("DETECTION_POLLING_ENABLED") != expected
        ):
            return False
    return True


def require_portable_polling_binding(template):
    """Require the portable switch to control the schedule and both workers."""
    resources = template.get("Resources", {})
    if POLLING_PARAMETER not in template.get("Parameters", {}):
        if {_POLLING_RULE, *_POLLING_FUNCTIONS}.intersection(resources):
            raise FleetManagerError(_PORTABLE_BINDING_ERROR)
        return
    reference = {"Ref": POLLING_PARAMETER}
    rule = resources.get(_POLLING_RULE, {})
    if (
        template.get("Conditions", {}).get(POLLING_PARAMETER) != {"Fn::Equals": [reference, "true"]}
        or rule.get("Type") != "AWS::Events::Rule"
        or "Condition" in rule
        or rule.get("Properties", {}).get("State")
        != {"Fn::If": [POLLING_PARAMETER, "ENABLED", "DISABLED"]}
        or not _workers_match(resources, reference)
    ):
        raise FleetManagerError(_PORTABLE_BINDING_ERROR)
