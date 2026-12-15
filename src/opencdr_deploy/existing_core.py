"""Read-only discovery and IAM registration evidence for an existing Core stack."""

from itertools import islice
from urllib.parse import urlsplit

from . import guided_install as guide
from . import guided_members, guided_registration, sso_access
from . import stackset_deploy as deploy
from .core_api import CoreAPI
from .fleet_api import FleetManagerError, aws_client, endpoint
from .guided_install import matches, require

_SETTLED = {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
_ENDPOINTS = {"CoreApiUrl", "ServiceEndpoint", "ApiGatewayRestApiUrl"}
_IDENTITY = {"CoreProduct", "CoreAccountId", "CoreHomeRegion"}
_STACK = rf"{deploy.STACK_NAME}/[0-9a-f]{{8}}-(?:[0-9a-f]{{4}}-){{3}}[0-9a-f]{{12}}"
_INVALID = "Could not verify this Core stack's account, Region, stage and API endpoint."
_CHANGED = "The selected Core stack changed. Check its current deployment and select it again."


def _open(profile, region):
    require(
        matches(guide.PROFILE, profile)
        and matches(guide.REGION, region)
        and len(region) <= 32
        and deploy.partition(region) == "aws",
        "Select an AWS profile and a supported commercial Core Region.",
    )
    session = sso_access.open_session(profile_name=profile, region_name=region)
    require(session.region_name == region, "AWS did not confirm the selected Core Region.")
    identity = aws_client(session, "sts").get_caller_identity()
    account = identity.get("Account")
    require(
        matches(deploy.ACCOUNT, account)
        and matches(rf"arn:aws:(?:sts|iam)::{account}:.+", identity.get("Arn"))
        and (not sso_access.is_managed(profile) or profile.startswith(f"ocdr-sso-{account}-")),
        "AWS did not confirm the selected Core account. Check the profile and sign in again.",
    )
    return session, aws_client(session, "cloudformation"), account


def _stack_name(stack_id, account, region):
    prefix = f"arn:aws:cloudformation:{region}:{account}:stack/"
    require(
        isinstance(stack_id, str)
        and stack_id.startswith(prefix)
        and matches(_STACK, stack_id[len(prefix) :]),
        "Use the physical Core stack ARN for this AWS account and Region.",
    )
    return stack_id.split("/")[1]


def _fields(stack, kind, wanted):
    rows = stack.get(kind + "s", [])
    require(isinstance(rows, list), _INVALID)
    fields = {}
    for row in rows:
        require(isinstance(row, dict), _INVALID)
        key = row.get(kind + "Key")
        require(isinstance(key, str), _INVALID)
        if key in wanted:
            value = row.get(kind + "Value")
            require(key not in fields and isinstance(value, str), _INVALID)
            fields[key] = value
    return fields


def _describe(stack, account, region):
    stack_id = stack.get("StackId")
    name = _stack_name(stack_id, account, region)
    require(
        stack.get("StackName") == name and stack.get("StackStatus") in _SETTLED,
        "Select a Core stack that has completed creation or update.",
    )
    outputs = _fields(stack, "Output", _IDENTITY | _ENDPOINTS)
    require(
        outputs.get("CoreProduct") == "OpenCDR Core"
        and outputs.get("CoreAccountId") == account
        and outputs.get("CoreHomeRegion") == region,
        _INVALID,
    )
    # Older Serverless stacks may have compiled the stage into the endpoint.
    # Never infer it from the stack name, especially for StackSet members.
    urls = {outputs[key].removesuffix("/") for key in _ENDPOINTS & outputs.keys()}
    require(len(urls) == 1, _INVALID)
    url = urls.pop()
    stage = _fields(stack, "Parameter", {"Stage"}).get("Stage", url.rsplit("/", 1)[-1])
    require(
        matches(guide.STAGE, stage)
        and matches(rf"https://[a-z0-9]+\.execute-api\.{region}\.amazonaws\.com/{stage}", url),
        _INVALID,
    )
    return {
        "stack_id": stack_id,
        "stack_name": name,
        "account_id": account,
        "region": region,
        "stage": stage,
        "api_url": endpoint(url, region, stage),
    }


def discover(profile, region):
    """Find settled Core candidates in one Region, without invoking any Core."""
    _, cfn, account = _open(profile, region)
    found = {}
    for stack in deploy.pages(cfn.describe_stacks, "Stacks"):
        require(isinstance(stack, dict), _INVALID)
        if stack.get("StackStatus") not in _SETTLED:
            continue
        if _fields(stack, "Output", {"CoreProduct"}).get("CoreProduct") != "OpenCDR Core":
            continue
        item = _describe(stack, account, region)
        require(item["stack_name"] not in found, _CHANGED)
        found[item["stack_name"]] = item
    return [found[name] for name in sorted(found)]


def _exact(cfn, account, region, stack_id):
    _stack_name(stack_id, account, region)
    result = cfn.describe_stacks(StackName=stack_id)
    rows = result.get("Stacks")
    require(
        isinstance(rows, list)
        and len(rows) == 1
        and not result.get("NextToken")
        and isinstance(rows[0], dict)
        and rows[0].get("StackId") == stack_id,
        _CHANGED,
    )
    return rows[0]


def candidate(profile, region, stack_id):
    """Read a known physical stack directly, without enumerating the account."""
    _, cfn, account = _open(profile, region)
    return _describe(_exact(cfn, account, region, stack_id), account, region)


def _roles(read_roles):
    if read_roles is None:
        return None
    try:
        roles = tuple(islice(read_roles, 4))
    except TypeError:
        roles = ()
    require(
        len(roles) == 3
        and all(matches(guide.ROLE, role) and not role.endswith("/") for role in roles)
        and len(set(roles)) == 3,
        "Select the three distinct read roles verified for this Fleet Manager.",
    )
    return set(roles)


def _check_binding(cfn, selected, account, region, roles):
    stack_id = selected.get("stack_id")
    stack = _exact(cfn, account, region, stack_id)
    require(_describe(stack, account, region) == selected, _CHANGED)
    if roles is not None:
        values = _fields(stack, "Parameter", {"ManagementPrincipalArns"})
        require(
            roles.issubset(values.get("ManagementPrincipalArns", "").split(",")),
            "Core does not list all three selected Fleet read roles. Have the Core owner "
            "review ManagementPrincipalArns before registering this agent.",
        )
    # Do not send a signed request to an API based on an output string alone.
    api_id = urlsplit(selected["api_url"]).hostname.split(".")[0]
    detail = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="ApiGatewayRestApi"
    ).get("StackResourceDetail")
    require(
        isinstance(detail, dict)
        and detail.get("StackId") == stack_id
        and detail.get("LogicalResourceId") == "ApiGatewayRestApi"
        and detail.get("ResourceType") == "AWS::ApiGateway::RestApi"
        and detail.get("ResourceStatus") in _SETTLED
        and detail.get("PhysicalResourceId") == api_id,
        "The selected Core stack did not confirm ownership of this API Gateway endpoint.",
    )


def verify(profile, candidate, *, read_roles=None):
    """Return an agent.json body. Optional role presence does not prove effective access."""
    require(isinstance(candidate, dict), _INVALID)
    selected = candidate.copy()
    roles = _roles(read_roles)
    region = selected.get("region")
    session, cfn, account = _open(profile, region)
    require(account == selected.get("account_id"), _CHANGED)
    _check_binding(cfn, selected, account, region, roles)
    stage, url = selected["stage"], selected["api_url"]
    deployment = {"account_id": account, "home_region": region, "stage": stage}
    api = CoreAPI({"url": url, "access": "observer", "deployment": deployment}, session)
    try:
        status = api.verify()
        require(status["capabilities"]["iam_management"] is True, _INVALID)
    except (KeyError, TypeError, AttributeError) as error:
        raise FleetManagerError("Core returned an invalid IAM management status.") from error
    require(
        guided_members.active_feed(api),
        "Core feed activation could not be verified. Check Core observer access "
        "and complete detection feed activation before registering.",
    )
    _check_binding(cfn, selected, account, region, roles)
    return guided_registration.registration_body(account, region, stage, url)
