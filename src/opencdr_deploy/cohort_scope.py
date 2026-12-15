"""Plan a separate StackSet for new accounts while preserving existing approvals."""

from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError
from .stackset_deploy import require

_UNVERIFIED = (
    "Could not verify the existing OpenCDR StackSets and their members. "
    "Check CloudFormation inventory access and the original deployment."
)
_CHANGED = "The existing StackSet or selected accounts changed. Review the regional plan again."


def _base(scope):
    return "opencdr-" + scope["stage"]


def separate(scope):
    return deploy.matches(_base(scope) + r"-cohort-[0-9a-f]{16}", scope["stack_set_name"])


def _name(scope, original_id):
    # Bind the proposal to the incumbent's immutable ID. A replacement with the
    # same name cannot be substituted after approval.
    key = [
        original_id,
        scope["organization_id"],
        scope["management_account_id"],
        scope["account_id"],
        scope["region"],
        scope["stage"],
        sorted(scope["target_account_id"]),
    ]
    return _base(scope) + "-cohort-" + deploy.digest(key)[:16]


def _inspect(cfn, scope, identity):
    name = identity.split(":", 1)[0]
    source = scope | {
        "stack_set_name": name,
        "stack_set_arn": deploy.set_arn_prefix(scope) + identity,
    }
    current = deploy.describe_set(cfn, source)
    require(current is not None, _UNVERIFIED)
    template, params, tags = deploy.current_definition(current)
    require(
        tags.get("opencdr:manager") == "opencdr-deploy-stacksets-v1"
        and deploy.matches(deploy.HASH, tags.get("opencdr:scope"))
        and deploy.matches(deploy.HASH, tags.get("opencdr:release-sha256"))
        and tags.get("opencdr:template-sha256") == deploy.digest(template)
        and all(
            deploy.matches(r"[0-9a-f]{32}", tags.get(k))
            for k in ("opencdr:created-by-plan", "opencdr:last-plan")
        )
        and params.get("Stage") == scope["stage"],
        _UNVERIFIED,
    )
    operations, rows = deploy.stack_state(cfn, source, current)
    require(operations and rows and tags["opencdr:last-plan"] in operations, _UNVERIFIED)
    seen = set()
    for row in rows:
        account, region = row["Account"], row["Region"]
        require(
            row["StackSetId"] == identity
            and deploy.matches(deploy.ACCOUNT, account)
            and deploy.matches(deploy.REGION, region)
            and (account, region) not in seen
            and row.get("LastOperationId") in operations
            and row.get("Status") in {"CURRENT", "OUTDATED", "INOPERABLE"},
            _UNVERIFIED,
        )
        seen.add((account, region))
    overlap = sorted(
        a for a, region in seen if region == scope["region"] and a in scope["target_account_id"]
    )
    if overlap:
        raise FleetManagerError(
            f"{name} already includes {', '.join(overlap)} in {scope['region']}. "
            "Select only new accounts or use ocdr list core to find the original rollout."
        )


def _inventory(cfn, scope, own_id=None):
    """Read every page and use immutable IDs for the membership checks."""
    base = _base(scope)
    rows = deploy.pages(
        cfn.list_stack_sets,
        "Summaries",
        Status="ACTIVE",
        MaxResults=100,
        CallAs=deploy.client_request(scope)["CallAs"],
    )
    sets = {}
    for row in rows:
        name = row["StackSetName"]
        require(deploy.matches(deploy.STACK_NAME, name), _UNVERIFIED)
        if name != base and not deploy.matches(base + r"-cohort-[0-9a-f]{16}", name):
            continue
        identity = row["StackSetId"]
        require(
            row["Status"] == "ACTIVE"
            and name not in sets
            and deploy.known_set_id(identity, {"stack_set_name": name}),
            _UNVERIFIED,
        )
        sets[name] = identity
    require(base in sets, _UNVERIFIED)
    proposal = _name(scope, sets[base])
    if proposal in sets:
        require(
            sets[proposal] == own_id,
            f"{proposal} already exists. Use ocdr list core to find the original installation.",
        )
    for name, identity in sorted(sets.items()):
        if name != proposal:
            _inspect(cfn, scope, identity)
    return proposal


def _read(cfn, scope, own_id=None):
    try:
        return _inventory(cfn, scope, own_id)
    except (BotoCoreError, ClientError, KeyError, TypeError, ValueError, AttributeError) as error:
        raise FleetManagerError(_UNVERIFIED) from error


def select(core, org, profiles):
    """Streamlined preflight. Never replace, update or adopt a previous StackSet."""
    from . import cohort_members

    scope = {k: core[k] for k in ("account_id", "region", "stage")}
    scope.update(
        {
            k: org[k]
            for k in ("management_account_id", "organization_id", "stack_set_name", "call_as")
        }
    )
    scope["stack_set_arn"] = None
    scope["target_account_id"] = sorted(org["target_account_ids"])
    require(
        org["enrollment_mode"] == "review-first"
        and scope["stack_set_name"] == _base(scope)
        and scope["target_account_id"] == sorted(profiles)
        and profiles,
        _UNVERIFIED,
    )
    # Until delegation is ready the management profile may be the only reader.
    # Keep the actual deployment administrator in the deterministic name.
    if management := org.get("management_profile"):
        reader = scope | {"call_as": "self", "account_id": scope["management_account_id"]}
        admin = deploy.client_session(management, reader, None)
        scope["call_as"] = "self"
    else:
        admin = deploy.client_session(core["profile"], scope, None)
    proposal = _read(admin.client("cloudformation", config=deploy.CONFIG), scope)
    cohort_members.check(profiles, scope["region"], scope["stage"], scope["target_account_id"])
    return proposal


def recheck(cfn, scope, *, own_id=None):
    if separate(scope):
        require(_read(cfn, scope, own_id) == scope["stack_set_name"], _CHANGED)


def check_install(args, config, native):
    """Recheck original member bindings, fixed storage and Fleet before approval or a write."""
    from . import cohort_members, guided_install, guided_registration

    expected = guided_install.scope_arguments(config)
    if not separate(expected):
        return
    scope = native["scope"]
    require(
        config["organization"]["enrollment_mode"] == "review-first"
        and all(value == scope[key] for key, value in expected.items() if key != "principal_arn"),
        _CHANGED,
    )
    profiles = {}
    for account in scope["target_account_id"]:
        record = guided_install.read_json(
            guided_install.companion(args.plan, "member", account + ".profile.json"), private=True
        )
        require(
            record.get("account_id") == account
            and record.get("plan_sha256") == args.plan_sha256
            and deploy.matches(guided_install.PROFILE, record.get("profile")),
            _CHANGED,
        )
        profiles[account] = record["profile"]
    _, template, _, _ = deploy.reviewed_source(Path(config["core"]["release_directory"]), native)
    cohort_members.check(
        profiles, scope["region"], scope["stage"], scope["target_account_id"], template=template
    )
    if "fleet" in config:
        inventory = guided_registration.fleet_api(args, config).agents()
        _check_fleet(inventory, scope)


def _check_fleet(inventory, scope):
    error = "Could not verify existing Core registrations in Fleet. Check Fleet access."
    require(
        isinstance(inventory, dict)
        and isinstance(inventory.get("items"), list)
        and inventory.get("next_token") is None,
        error,
    )
    for item in inventory["items"]:
        agent = item.get("agent") if isinstance(item, dict) else None
        require(
            isinstance(agent, dict)
            and deploy.matches(deploy.ACCOUNT, agent.get("account_id"))
            and deploy.matches(deploy.REGION, agent.get("region"))
            and isinstance(agent.get("stage"), str)
            and agent["stage"],
            error,
        )
        if (
            agent["account_id"] in scope["target_account_id"]
            and agent["region"] == scope["region"]
            and agent["stage"] == scope["stage"]
        ):
            raise FleetManagerError(
                f"{agent['account_id']} is already registered in Fleet for this Region and stage. "
                "Review that registration before installing Core again."
            )
