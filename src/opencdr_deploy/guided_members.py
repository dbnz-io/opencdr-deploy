"""Resolve a reviewed installation member and resume its genuine Core backfill."""

from pathlib import Path

from . import artifacts, deployment_template, stackset_deploy
from . import guided_install as guide
from .core_api import CoreAPI
from .detection_activation import template_body
from .fleet_api import aws_client
from .guided_backfill import guided_backfill_step


def verified_core_api(args, config):
    core = config["core"]
    record = guide.read_review(args, "core", config)
    if config["mode"] == "organization":
        account = args.target_account_id
        profile = args.profile
        stack_id, _ = guide.verified_member(args, config, record)
        native = guide.native_args(args, config, record)
        deployment = stackset_deploy.read_plan(native.plan, native.plan_sha256)
        template_pin = deployment["artifact"]["template_sha256"]
    else:
        account = core["account_id"]
        profile = args.profile or core["profile"]
        guide.require(
            args.target_account_id in (None, account), "Choose the reviewed standalone Core"
        )
        guide.require(
            not args.stackset_receipt and not args.stackset_receipt_sha256,
            "Standalone Core does not use a StackSet receipt",
        )
        stack_id = record["stack_id"]
        template_pin = record["template_sha256"]
    guide.require(
        guide.matches(guide.PROFILE, profile), "Choose a named Core administrator profile"
    )
    manifest, _ = artifacts.load_release(Path(core["release_directory"]), core["release_sha256"])
    guide.require(manifest["product"] == "opencdr", "Use the exact reviewed Core artifact")
    session = guide.own_session({**core, "account_id": account, "profile": profile})
    cfn = aws_client(session, "cloudformation")
    remote = guide.described_stack(cfn, stack_id)
    guide.require(
        remote
        and remote.get("StackId") == stack_id
        and remote.get("StackStatus") in {"CREATE_COMPLETE", "UPDATE_COMPLETE"},
        "The exact installed Core is unavailable or still changing",
    )
    guide.require(
        deployment_template.digest(template_body(cfn, StackName=stack_id)) == template_pin,
        "The original Core member template no longer matches the approved deployment",
    )
    url = guide.core_endpoint(remote, core)
    guide.require(url, "The installed Core did not expose its exact API endpoint")
    api = CoreAPI(
        {
            "url": url,
            "access": "administrator",
            "deployment": {
                "account_id": account,
                "home_region": core["region"],
                "stage": core["stage"],
            },
        },
        session,
    )
    return api, stack_id, template_pin, manifest["files"]["runtime.zip"]


def backfill(args, config):
    api, stack_id, template_pin, runtime_pin = verified_core_api(args, config)
    return guided_backfill_step(
        api,
        stack_arn=stack_id,
        plan_sha256=args.plan_sha256,
        template_sha256=template_pin,
        runtime_sha256=runtime_pin,
        allow_mutation=args.apply,
        approved_job=getattr(args, "approved_job", None),
        approved_revision=getattr(args, "approved_revision", None),
    )


def activation_readback(args, config):
    api, _, _, _ = verified_core_api(args, config)
    api.verify()
    return {
        "account": api.config["deployment"]["account_id"],
        "endpoint": api.base,
        "active": active_feed(api),
    }


def active_feed(api):
    code, page = api.request("GET", "/detections/feed?limit=1")
    return (
        code == 200
        and isinstance(page, dict)
        and page.get("deployment") == api.config["deployment"]
        and page.get("schema_version") in ("1.0.0", "1.1.0", "1.2.0")
        and isinstance(page.get("items"), list)
        and len(page["items"]) <= 1
    )
