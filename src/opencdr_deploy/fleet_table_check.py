"""Check fixed Fleet table names before preparing a new CloudFormation stack."""

from botocore.exceptions import BotoCoreError, ClientError

from . import guided_install as guide
from .fleet_api import FleetManagerError
from .regional_preflight import AWS_CONFIG

_FLEET_NAMES = {
    "opencdr-fleet-manager-${Stage}-" + suffix
    for suffix in (
        "agents",
        "status",
        "configuration",
        "rollouts",
        "detections",
        "cases",
        "library",
        "notifications",
    )
}
_UNVERIFIED = (
    "Could not verify Fleet table names. Check the selected AWS account, Region and "
    "dynamodb:DescribeTable access, then retry."
)


def _names(template, stage):
    resources = template.get("Resources") if isinstance(template, dict) else None
    guide.require(isinstance(resources, dict), _UNVERIFIED)
    for logical, resource in resources.items():
        guide.require(isinstance(resource, dict), _UNVERIFIED)
        if resource.get("Type") != "AWS::DynamoDB::Table" or "Condition" in resource:
            continue
        properties = resource.get("Properties", {})
        guide.require(isinstance(properties, dict), _UNVERIFIED)
        name = properties.get("TableName")
        if not isinstance(name, dict) or set(name) != {"Fn::Sub"}:
            continue
        pattern = name["Fn::Sub"]
        if isinstance(pattern, str) and pattern in _FLEET_NAMES:
            guide.require(guide.matches(r"[A-Za-z0-9]{1,255}", logical), _UNVERIFIED)
            yield logical, pattern.replace("${Stage}", stage)


def conflicts(session, target, template) -> tuple[str, ...]:
    """Use an account-verified session. A name collision alone never proves ownership."""
    account, region, stage = target["account_id"], target["region"], target["stage"]
    guide.require(
        guide.matches(r"[0-9]{12}", account)
        and guide.matches(guide.REGION, region)
        and guide.matches(guide.STAGE, stage),
        _UNVERIFIED,
    )
    tables = sorted(_names(template, stage))
    if not tables:
        return ()

    found = []
    try:
        client = session.client("dynamodb", region_name=region, config=AWS_CONFIG)
        for logical, name in tables:
            try:
                response = client.describe_table(TableName=name)
            except ClientError as error:
                if (
                    error.operation_name == "DescribeTable"
                    and error.response.get("Error", {}).get("Code") == "ResourceNotFoundException"
                ):
                    continue
                raise
            table = response.get("Table") if isinstance(response, dict) else None
            guide.require(
                isinstance(table, dict)
                and table.get("TableName") == name
                and table.get("TableArn") == f"arn:aws:dynamodb:{region}:{account}:table/{name}",
                _UNVERIFIED,
            )
            found.append(logical)
    except (BotoCoreError, ClientError):
        raise FleetManagerError(_UNVERIFIED) from None
    return tuple(found)
