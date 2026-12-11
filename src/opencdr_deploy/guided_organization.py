"""Bind the native Organizations prerequisite review to the reviewed install."""

from importlib import import_module

from . import artifacts
from . import guided_install as guide
from .fleet_api import FleetManagerError
from .stackset_deploy import CONFIG

SCHEMA = "opencdr.install-stackset-admin-review/v1"


def delegated_scope(config):
    guide.require(
        config["mode"] == "organization" and config["organization"]["call_as"] == "delegated-admin",
        "This guided AWS setup is for a selected member serving as the StackSet administrator",
    )
    core, org = config["core"], config["organization"]
    management = org.get("management_profile")
    guide.require(
        management and management != core["profile"],
        "Select separate named AWS profiles for the management and delegated accounts",
    )
    return {
        "management_profile": management,
        "fleet_profile": core["profile"],
        "organization_id": org["organization_id"],
        "management_account_id": org["management_account_id"],
        "fleet_account_id": core["account_id"],
        "region": core["region"],
    }


def native_bootstrap():
    try:
        return import_module(".stackset_admin_bootstrap", __package__)
    except ModuleNotFoundError as error:
        if error.name != f"{__package__}.stackset_admin_bootstrap":
            raise
        raise FleetManagerError(
            "Guided StackSet administration is unavailable in this build. Verify existing "
            "Organizations setup using the reviewed manual prerequisites first",
        ) from None


def inspect(args, config):
    guide.require(
        config["mode"] == "organization", "Standalone Core does not use AWS Organizations"
    )
    target, org = config["core"], config["organization"]
    if org["call_as"] == "self":
        # A SELF deployment requires trusted activation but never needs a delegation.
        session = guide.own_session(target)
        aws = session.client("organizations", config=CONFIG)
        organization = aws.describe_organization()["Organization"]
        guide.require(
            organization.get("Id") == org["organization_id"]
            and (organization.get("ManagementAccountId") or organization.get("MasterAccountId"))
            == target["account_id"],
            "The live AWS Organization differs from the reviewed plan",
        )
        sessions = session.client("cloudformation", config=CONFIG)
        access = sessions.describe_organizations_access().get("Status", "UNKNOWN")
        return {
            "state": "ready" if access == "ENABLED" else "requires-setup",
            "mode": "self",
            "trusted_access": access,
            "delegation": "not-required",
            "next": (
                "Continue with the reviewed Fleet and Core install"
                if access == "ENABLED"
                else "See the manual guide for management-account StackSets trusted access"
            ),
        }
    return native_bootstrap().inspect_stackset_admin(**delegated_scope(config))


def refs(args):
    return (
        guide.companion(args.plan, "organization", "stackset-admin.json"),
        guide.companion(args.plan, "organization", "stackset-admin-review.json"),
    )


def prepare(args, config):
    scope = delegated_scope(config)
    native_path, wrapper = refs(args)
    guide.require(not wrapper.exists(), "An exact StackSet administration review already exists")
    response = native_bootstrap().plan_stackset_admin(**scope, output=native_path)
    digest = response.get("plan_sha256")
    if not digest:
        return response
    guide.read_json(native_path, digest)
    body = {
        "schema": SCHEMA,
        "plan_sha256": args.plan_sha256,
        "scope": scope,
        "native_plan_sha256": digest,
    }
    guide.private_write(wrapper, body)
    return {
        "review": str(wrapper),
        "review_sha256": artifacts.sha256(guide.encode(body)),
        "native_plan": str(native_path),
        "native_plan_sha256": digest,
        "state": response.get("state"),
        "steps": response.get("steps", []),
    }


def original(args, config):
    scope = delegated_scope(config)
    native_path, wrapper = refs(args)
    body = guide.read_json(wrapper, args.review_sha256)
    guide.require(
        body.get("schema") == SCHEMA
        and body.get("plan_sha256") == args.plan_sha256
        and body.get("scope") == scope,
        "StackSet administrator review differs from the original install",
    )
    digest = body.get("native_plan_sha256")
    guide.require(
        guide.matches(guide.SHA, digest), "Native StackSet administrator digest is invalid"
    )
    return {
        "plan": native_path,
        "plan_sha256": digest,
        "management_profile": scope["management_profile"],
        "fleet_profile": scope["fleet_profile"],
    }


def apply(args, config):
    return native_bootstrap().apply_stackset_admin(**original(args, config))


def status(args, config):
    return native_bootstrap().observe_stackset_admin(**original(args, config))
