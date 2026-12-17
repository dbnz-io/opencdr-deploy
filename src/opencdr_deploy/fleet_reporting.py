"""Derive reporting scope from verified Core installations. No AWS or local writes."""

from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ConnectionError, ReadTimeoutError

from . import guided_install as guide
from . import stackset_activation, stackset_read
from . import stackset_deploy as deploy
from .fleet_api import FleetManagerError
from .guided_install import matches, require
from .stacksets import STACK_SET_ARN

_SET_FIELDS = {"arn", "accounts", "region", "version", "release_sha256", "template_sha256"}
_STAGE = r"[a-z][a-z0-9-]{0,31}"
_REVIEW = "Use the original private Core deployment plan, approval and successful StackSet receipt."
_CHANGED = "The live Core StackSet no longer matches its approved deployment."
_TARGETS = "The live StackSet must contain exactly the reviewed accounts and Region."
_PREFIX = "_OCDR_MANIFEST_JSON = "
_INVALID = "Could not verify the Fleet reporting template's StackSet manifest."


def _region(value):
    return matches(deploy.REGION, value) and len(value) <= 32


def _canonical(manifest):
    require(
        isinstance(manifest, dict) and manifest.keys() == {"deployment", "sets"},
        "Use a Fleet reporting manifest with a deployment and StackSets.",
    )
    owner, sets = manifest["deployment"], manifest["sets"]
    require(
        isinstance(owner, dict)
        and owner.keys() == {"account_id", "home_region", "stage"}
        and matches(deploy.ACCOUNT, owner["account_id"])
        and _region(owner["home_region"])
        and matches(_STAGE, owner["stage"])
        and isinstance(sets, list)
        and 1 <= len(sets) <= 50,
        "Check the Fleet account, home Region, stage and number of StackSets.",
    )
    administrators, targets, bindings = set(), set(), {}
    for spec in sets:
        require(
            isinstance(spec, dict)
            and spec.keys() - {"stage"} == _SET_FIELDS
            and (
                "stage" not in spec
                or (matches(_STAGE, spec["stage"]) and spec["stage"] != owner["stage"])
            ),
            "Use the exact StackSet reporting fields and only specify a different Core stage.",
        )
        arn, region, accounts = spec["arn"], spec["region"], spec["accounts"]
        match = STACK_SET_ARN.fullmatch(arn) if isinstance(arn, str) else None
        require(
            match
            and match["partition"] == "aws"
            and len(arn) <= 256
            and _region(match["region"])
            and _region(region)
            and arn not in bindings
            and isinstance(accounts, list)
            and accounts
            and matches(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", spec["version"])
            and matches(guide.SHA, spec["release_sha256"])
            and matches(guide.SHA, spec["template_sha256"]),
            "Check the unique StackSet ARN, target Region and release information.",
        )
        administrators.add(match["account"])
        for account in accounts:
            require(
                matches(deploy.ACCOUNT, account)
                and (account, region) not in targets
                and len(targets) < 1000,
                "Use distinct reporting targets. An account and Region may appear only once.",
            )
            targets.add((account, region))
        bindings[arn] = {**spec, "accounts": sorted(accounts)}
    require(len(administrators) == 1, "Use one StackSet administration account per Fleet.")
    return {"deployment": dict(owner), "sets": [bindings[key] for key in sorted(bindings)]}


def _mode(manifest):
    account = manifest["deployment"]["account_id"]
    return "SELF" if manifest["sets"][0]["arn"].split(":")[4] == account else "DELEGATED_ADMIN"


def reporting_call_as(manifest):
    """Derive the collector's CallAs from Fleet and the ARN owner, never a saved profile."""
    return _mode(_canonical(manifest))


def manifest_json(manifest):
    """Return the canonical collector input with no local paths, profiles or trust values."""
    return json.dumps(_canonical(manifest), sort_keys=True, separators=(",", ":"))


def manifest_line(manifest):
    """Quote the validated manifest as a single, deterministic Python string literal."""
    return _PREFIX + json.dumps(manifest_json(manifest)) + "\n"


def from_template(template):
    """Read the declaration as data. The caller must verify the complete template digest."""
    try:
        properties = template["Resources"]["Collector"]["Properties"]
        variables = properties["Environment"]["Variables"]
        source = properties["Code"]["ZipFile"]
        require(
            isinstance(variables, dict)
            and "MANIFEST_JSON" not in variables
            and isinstance(source, str)
            and len(source) <= 51_200
            and source.startswith(_PREFIX),
            _INVALID,
        )
        line, _, body = source.partition("\n")
        require(body.strip() and _PREFIX not in body, _INVALID)
        raw = json.loads(line[len(_PREFIX) :])
        require(isinstance(raw, str), _INVALID)
        manifest = json.loads(raw, object_pairs_hook=deploy.unique_fields)
        require(manifest_line(manifest) == line + "\n", _INVALID)
        return manifest
    except (KeyError, TypeError, ValueError, RecursionError):
        raise FleetManagerError(_INVALID) from None


def merge_manifest(existing, incoming):
    """Combine already verified inputs. This structural check does not authorize an update."""
    incoming = _canonical(incoming)
    if existing is None:
        return incoming
    existing = _canonical(existing)
    require(
        existing["deployment"] == incoming["deployment"],
        "The existing report belongs to a different Fleet account, Region or stage.",
    )
    bindings = {item["arn"]: item for item in existing["sets"]}
    for item in incoming["sets"]:
        prior = bindings.get(item["arn"])
        require(
            prior is None
            or all(prior.get(k) == item.get(k) for k in ("accounts", "region", "stage")),
            "Changing the accounts, Region or stage of a reported StackSet needs separate review.",
        )
        bindings[item["arn"]] = item
    # Revalidate the union to catch overlaps across separate installation plans.
    return _canonical({"deployment": existing["deployment"], "sets": list(bindings.values())})


def _installation(child, config):
    require(
        config.get("mode") == "organization"
        and matches(guide.SHA, child.plan_sha256)
        and guide.read_json(child.plan, child.plan_sha256, private=True).get("config") == config
        and guide.read_plan(child.plan, child.plan_sha256) == config,
        _REVIEW,
    )
    claim = guide.read_json(guide.companion(child.plan, "core", "apply-started.json"), private=True)
    require(
        claim.get("kind") == "stackset" and matches(guide.SHA, claim.get("review_sha256")),
        _REVIEW,
    )
    pin = claim["review_sha256"]
    guide.read_json(guide.companion(child.plan, "core", "review.json"), pin, private=True)
    record = guide.read_review(child, "core", config, pin)
    native = guide.native_args(child, config, record)
    guide.read_json(native.plan, native.plan_sha256, private=True)
    plan = deploy.read_plan(native.plan, native.plan_sha256)
    path = guide.companion(child.plan, "core", "stackset-receipt.json")
    _, receipt_pin = guide.read_pinned_json(path, private=True)
    receipt = stackset_activation.read_receipt(path, receipt_pin)
    scope = plan["scope"]
    arn = receipt["stack_set_arn"]
    require(
        receipt["operation_id"] == plan["plan_id"]
        and matches(STACK_SET_ARN, arn)
        and arn.startswith(deploy.set_arn_prefix(scope))
        and deploy.known_set_id(arn.rsplit("/", 1)[1], scope)
        and receipt["targets"]
        == [
            {"account_id": account, "region": scope["region"], "state": "succeeded"}
            for account in scope["target_account_id"]
        ],
        _REVIEW,
    )
    require(
        guide.fleet_verified(child, config) == record["fleet_core_read_roles"],
        "The Fleet read roles changed after Core deployment. Check the original Fleet.",
    )
    return (
        plan,
        arn,
        {
            "deployment_plan": native.plan,
            "deployment_plan_sha256": native.plan_sha256,
            "receipt": path,
            "receipt_sha256": receipt_pin,
        },
    )


class _ReportReads:
    """Separate clients for evidence reads. Deployment and drift writes keep their own policy."""

    def __init__(self, target):
        # own_session also performs a single STS identity check before returning.
        for attempt in range(3):
            try:
                self.session = guide.own_session(target)
                break
            except (ConnectionError, ReadTimeoutError):
                if attempt == 2:
                    raise
                time.sleep(attempt + 1)

    def client(self, service, *, config):
        policy = Config(retries={"mode": "standard", "total_max_attempts": 3})
        return self.session.client(service, config=config.merge(policy))


def _check_members(proof, fleet, mode):
    """Check every approved physical stack and rule out any unreviewed live sibling."""
    scope = proof.scope
    region, arn = scope["region"], proof.receipt["stack_set_arn"]
    expected = {a: proof.member_arn(a, region) for a in scope["target_account_id"]}
    if "member_barrier" in proof.plan:
        approved = proof.plan["member_barrier"]["members"]
        require(expected == {a: row["stack_id"] for a, row in approved.items()}, _TARGETS)
    # When management performed the rollout, confirm the Fleet account itself
    # can see the same StackSet before using it for delegated reporting.
    reader = {**fleet, "region": region}
    with stackset_read.checking(fleet["profile"], reader, "cloudformation:DescribeStackSet"):
        session = _ReportReads(reader)
        cfn = session.client("cloudformation", config=deploy.CONFIG)
        bound = {**scope, "stack_set_arn": arn, "call_as": mode.lower().replace("_", "-")}
        current = deploy.describe_set(cfn, bound)
        require(
            current is not None
            and deploy.current_definition(current) == deploy.current_definition(proof.current),
            _CHANGED,
        )
    with stackset_read.checking(fleet["profile"], reader, "cloudformation:ListStackInstances"):
        rows = deploy.pages(
            cfn.list_stack_instances, "Summaries", **deploy.client_request(bound), MaxResults=100
        )
    require(
        len(rows) == len(expected)
        and all(
            row.get("StackSetId") == current["StackSetId"]
            and row.get("Region") == region
            and row.get("Status") == "CURRENT"
            and row.get("StackInstanceStatus", {}).get("DetailedStatus") == "SUCCEEDED"
            and row.get("OrganizationalUnitId")
            == proof.plan["organizational_parents"].get(row.get("Account"))
            and row.get("StackId") == expected.get(row.get("Account"))
            for row in rows
        )
        and {row.get("Account") for row in rows} == expected.keys(),
        _TARGETS,
    )


def _verified(child, config, existing, call_as, upgrade):
    original, arn, pins = _installation(child, config)
    if upgrade is not None:
        # Only the same physical StackSet, original creation and exact scope can
        # use a successor's approved release. Never reinterpret the CREATE receipt.
        plan = deploy.read_plan(upgrade["deployment_plan"], upgrade["deployment_plan_sha256"])
        require(
            plan["operation"] == "update"
            and "member_barrier" in plan
            and plan["scope"] == {**original["scope"], "stack_set_arn": arn}
            and plan["organizational_parents"] == original["organizational_parents"],
            _CHANGED,
        )
        pins = upgrade
    proof = stackset_activation.verify_deployment(
        **pins,
        admin_profile=config["core"]["profile"],
        admin_session=_ReportReads(config["core"]),
    )
    artifact, scope = proof.plan["artifact"], proof.scope
    fleet = config["fleet"]
    _, params, tags = deploy.current_definition(proof.current)
    version, release = artifact["version"], artifact["manifest_sha256"]
    require(
        proof.receipt["stack_set_arn"] == proof.current["StackSetARN"] == arn
        and tags.get("opencdr:created-by-plan") == original["plan_id"]
        and tags.get("opencdr:last-plan") == proof.plan["plan_id"]
        and params.get("Stage") == scope["stage"]
        and params.get("ArtifactKey") == f"{deploy.PREFIX}opencdr/{version}/{release}/runtime.zip",
        _CHANGED,
    )
    spec = {
        "arn": arn,
        "accounts": scope["target_account_id"],
        "region": scope["region"],
        "version": version,
        "release_sha256": release,
        "template_sha256": artifact["template_sha256"],
    }
    if scope["stage"] != fleet["stage"]:
        spec["stage"] = scope["stage"]
    owner = {
        "account_id": fleet["account_id"],
        "home_region": fleet["region"],
        "stage": fleet["stage"],
    }
    merged = merge_manifest(existing, {"deployment": owner, "sets": [spec]})
    mode = _mode(merged)
    require(call_as is None or call_as == mode, "The Fleet StackSet administration mode changed.")
    _check_members(proof, fleet, mode)
    return merged


def verified_manifest(
    child,
    config,
    existing=None,
    *,
    call_as=None,
    deployment_plan,
    deployment_plan_sha256,
    receipt,
    receipt_sha256,
):
    """Refresh an existing guided cohort after a guarded native StackSet upgrade."""
    return _checked(
        child,
        config,
        existing,
        call_as,
        {
            "deployment_plan": deployment_plan,
            "deployment_plan_sha256": deployment_plan_sha256,
            "receipt": receipt,
            "receipt_sha256": receipt_sha256,
        },
    )


def guided_manifest(child, config, existing=None, *, call_as=None):
    """Read the original regional child, its approval, and live AWS evidence, without writes."""
    return _checked(child, config, existing, call_as, None)


def _checked(child, config, existing, call_as, upgrade):
    try:
        return _verified(child, config, existing, call_as, upgrade)
    except (BotoCoreError, ClientError):
        raise FleetManagerError("AWS could not verify Fleet and its Core StackSet.") from None
    except (KeyError, AttributeError, OSError, TypeError, ValueError, RecursionError):
        raise FleetManagerError(_REVIEW) from None
