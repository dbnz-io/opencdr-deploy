"""Save a verified local IAM connection to an installation we deployed."""

from argparse import Namespace

from . import guided_install as guide
from . import stackset_deploy
from .cli import (
    load_registry,
    prebuilt_core_connection,
    require_name,
    save_registry,
    validate_prebuilt_core,
)
from .core_api import CoreAPI
from .fleet_api import FleetAPI, endpoint


def original_review(args, config):
    review_path = guide.companion(args.plan, args.part, "review.json")
    apply_path = guide.companion(args.plan, args.part, "apply-started.json")
    guide.require(
        review_path.is_file() and apply_path.is_file(),
        "Adoption requires the original deployment review and recorded application",
    )
    _, review_sha256 = guide.read_pinned_json(review_path, private=True)
    record = guide.read_review(args, args.part, config, review_sha256)
    expected = {"review_sha256": review_sha256}
    if record["kind"] == "stackset":
        expected["kind"] = "stackset"
    else:
        expected["stack_id"] = record["stack_id"]
    guide.require(
        guide.read_json(apply_path, private=True) == expected,
        "The original application record differs from the reviewed installation",
    )
    return record


def reviewed_stack(args, config, target, record):
    if record["kind"] != "stackset":
        guide.require(
            not any(
                (
                    args.target_account_id,
                    args.profile,
                    args.stackset_receipt,
                    args.stackset_receipt_sha256,
                )
            ),
            "Member account, stack-read profile and receipt apply only to Organization Core",
        )
        return target, record

    guide.require(
        args.target_account_id in config["organization"]["target_account_ids"]
        and guide.matches(guide.PROFILE, args.profile),
        "Choose one reviewed member account and a named member stack-read profile",
    )
    receipt = args.stackset_receipt
    receipt_sha256 = args.stackset_receipt_sha256
    guide.require(
        bool(receipt) == bool(receipt_sha256),
        "Provide the original StackSet receipt path and its digest together",
    )
    if receipt is None:
        receipt = guide.companion(args.plan, "core", "stackset-receipt.json")
        guide.require(receipt.is_file(), "Save the original verified StackSet receipt first")
        _, receipt_sha256 = guide.read_pinned_json(receipt, private=True)
    member = Namespace(
        **{**vars(args), "stackset_receipt": receipt, "stackset_receipt_sha256": receipt_sha256}
    )
    stack_id, proof = guide.verified_member(member, config, record)
    plan = stackset_deploy.read_plan(proof["stackset_plan"], proof["stackset_plan_sha256"])
    return (
        {**target, "account_id": args.target_account_id, "profile": args.profile},
        {"stack_id": stack_id, "template_sha256": plan["artifact"]["template_sha256"]},
    )


def adopt(args, config, registry_path):
    name = require_name(args.name)
    guide.require(
        guide.matches(guide.PROFILE, args.operator_profile),
        "Choose a named local AWS operator profile",
    )
    target = guide.selected_target(config, args.part)
    if args.part == "fleet" and guide.is_reused_fleet(config):
        from .guided_fleet_reuse import verify

        guide.require(
            not any(
                (
                    args.target_account_id,
                    args.profile,
                    args.stackset_receipt,
                    args.stackset_receipt_sha256,
                )
            ),
            "Member options apply only to Organization Core",
        )
        verify(target)
        configuration = {
            "name": name,
            "aws_profile": args.operator_profile,
            "security_account_id": target["account_id"],
            "region": target["region"],
            "stage": target["stage"],
            "access": args.access,
            "api_url": target["api_url"],
        }
        FleetAPI(configuration).verify()
        return save_connection(
            args, registry_path, "fleet_managers", configuration, target["stack_id"]
        )
    record = original_review(args, config)
    target, stack = reviewed_stack(args, config, target, record)
    _, observed, verified = guide.verify_stack(stack, target)
    guide.require(verified, "The original physical installation and template could not be verified")

    account, region, stage = (target[key] for key in ("account_id", "region", "stage"))
    configuration = {
        "aws_profile": args.operator_profile,
        "access": args.access,
        "region": region,
        "stage": stage,
        "prebuilt": {
            "stack_id": stack["stack_id"],
            "template_sha256": stack["template_sha256"],
            "release_sha256": target["release_sha256"],
            "plan_sha256": args.plan_sha256,
        },
    }
    if args.part == "fleet":
        outputs = [
            row.get("OutputValue")
            for row in observed.get("Outputs", [])
            if row.get("OutputKey") == "FleetManagerApiUrl"
        ]
        guide.require(
            len(outputs) == 1 and isinstance(outputs[0], str), "Fleet API URL is unavailable"
        )
        configuration.update(
            name=name, security_account_id=account, api_url=endpoint(outputs[0], region, stage)
        )
        FleetAPI(configuration).verify()
        registry_key = "fleet_managers"
    else:
        url = guide.core_endpoint(observed, target)
        guide.require(url is not None, "The original Core stack has no regional API endpoint")
        configuration.update(
            expected_account_id=account, api_url=url, auth_mode="iam", parameters={}
        )
        validate_prebuilt_core(configuration)
        CoreAPI(prebuilt_core_connection(configuration)).verify()
        registry_key = "deployments"

    return save_connection(args, registry_path, registry_key, configuration, stack["stack_id"])


def save_connection(args, registry_path, registry_key, configuration, stack_id):
    name = args.name
    registry = load_registry(registry_path)
    entries = registry.setdefault(registry_key, {})
    previous = entries.get(name)
    if previous is not None:
        guide.require(
            all(previous.get(key) == value for key, value in configuration.items()),
            "This local name already belongs to a different connection. Choose a new name.",
        )
    else:
        entries[name] = configuration
        save_registry(registry_path, registry)

    return {
        "name": name,
        "part": args.part,
        "account_id": configuration.get("security_account_id")
        or configuration["expected_account_id"],
        "region": configuration["region"],
        "stage": configuration["stage"],
        "operator_profile": args.operator_profile,
        "access": args.access,
        "stack_id": stack_id,
        "operator_connection_verified": True,
        "cloud_writes": False,
    }
