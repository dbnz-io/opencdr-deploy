"""Private handoff from Fleet Manager installation to Core setup."""

from urllib.parse import urlsplit

from . import guided_fleet_reuse
from . import guided_install as guide
from .fleet_api import endpoint

SCHEMA = "opencdr.fleet-installation/v1"


def local_path(args):
    return guide.companion(args.plan, "fleet", "installation.json")


def _target(args, config):
    guide.require(
        config.get("mode") == "fleet" and guide.read_plan(args.plan, args.plan_sha256) == config,
        "Use the original Fleet Manager installation plan for this handoff.",
    )
    return config["fleet"]


def _installation(args, target, stack_id, url):
    return {
        "schema": SCHEMA,
        "plan_sha256": args.plan_sha256,
        "fleet": {**guide.part_scope(target), "stack_id": stack_id, "api_url": url},
    }


def _verified_installation(args, config):
    target = _target(args, config)
    review = guide.read_review(args, "fleet", config)
    cfn, stack, verified = guide.verify_stack(review, target)
    stack_id = review["stack_id"]
    guide.require(
        verified and stack.get("StackId") == stack_id,
        "Verify the original Fleet Manager deployment before exporting its configuration.",
    )
    urls = [
        item.get("OutputValue")
        for item in stack.get("Outputs", [])
        if item.get("OutputKey") == "FleetManagerApiUrl"
    ]
    guide.require(
        len(urls) == 1 and isinstance(urls[0], str),
        "The verified Fleet Manager stack did not return a single API endpoint.",
    )
    url = endpoint(urls[0], target["region"], target["stage"])
    api_id = guided_fleet_reuse.stack_resource(
        cfn, stack_id, "ApiGatewayRestApi", "AWS::ApiGateway::RestApi"
    )
    guide.require(
        urlsplit(url).hostname.split(".", 1)[0] == api_id,
        "The Fleet Manager endpoint is outside the original AWS stack.",
    )
    return _installation(args, target, stack_id, url)


def _write_exact(path, value):
    try:
        guide.private_write(path, value)
    except FileExistsError:
        guide.require(
            guide.read_json(path, private=True) == value,
            f"The Fleet Manager handoff at {path} differs from the verified configuration.",
        )
    return str(path)


def export_local(args, config):
    """Export the physical Fleet installation without requiring administrator API access."""
    return _write_exact(local_path(args), _verified_installation(args, config))


def export_hosted(args, config):
    """Export the workspace-specific private bundle after checking it in AWS."""
    target = _target(args, config)
    guide.require(
        "platform_connection_file" in target,
        "A Control Plane connection requires a workspace bootstrap file in the Fleet plan.",
    )
    bundle = guide.fleet_connection_bundle(args, config)
    return _write_exact(guide.companion(args.plan, "fleet", "connection.json"), bundle)


def reuse(args, config, profile=None):
    """Use the original deployed Fleet with a profile authorized to register Core."""
    target = _target(args, config)
    review = guide.read_review(args, "fleet", config)
    saved = guide.read_json(local_path(args), private=True)
    fleet = saved.get("fleet")
    guide.require(
        isinstance(fleet, dict) and isinstance(fleet.get("api_url"), str),
        "Use the saved Fleet Manager installation configuration.",
    )
    url = endpoint(fleet["api_url"], target["region"], target["stage"])
    stack_id = review["stack_id"]
    guide.require(
        saved == _installation(args, target, stack_id, url),
        "The saved Fleet Manager handoff differs from the Fleet installation plan.",
    )
    scope = guide.part_scope(target)
    if profile is not None:
        guide.require(guide.matches(guide.PROFILE, profile), "Choose an AWS Fleet profile.")
        scope["profile"] = profile
    binding, _, _, _ = guided_fleet_reuse.observe(scope, url, expected_stack_id=stack_id)
    return binding
