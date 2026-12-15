"""Private handoff from Fleet Manager installation to Core setup."""

import sys
from pathlib import Path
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


def verified_stack(args, config):
    """Verify the reviewed physical deployment and its API, independent of local exports."""
    target = _target(args, config)
    review = guide.read_review(args, "fleet", config)
    cfn, stack, verified = guide.verify_stack(review, target)
    stack_id = review["stack_id"]
    if stack.get("StackId") == stack_id and stack.get("StackStatus") == "UPDATE_ROLLBACK_COMPLETE":
        raise guided_fleet_reuse.FleetRollbackError(guided_fleet_reuse.rollback_message(target))
    state = stack.get("StackStatus")
    if (
        not verified
        and guide.matches(r"[A-Z_]{1,64}", state)
        and state not in {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
    ):
        raise guide.FleetManagerError(f"The original Fleet Manager stack is {state}.")
    guide.require(
        verified and stack.get("StackId") == stack_id,
        "Verify the original Fleet Manager stack and template against the saved review.",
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
    return _installation(args, target, stack_id, url), state


def _verified_installation(args, config):
    return verified_stack(args, config)[0]


def _write_exact(path, value):
    try:
        guide.private_write(path, value)
    except FileExistsError:
        guide.require(
            guide.encode(guide.read_json(path, private=True)) == guide.encode(value),
            f"The Fleet Manager handoff at {path} differs from the verified configuration.",
        )
    return str(path)


def export_local(args, config):
    """Export the physical Fleet installation without requiring administrator API access."""
    return _write_exact(local_path(args), _verified_installation(args, config))


def save_connection(args, bundle, *, present=False):
    """Save only a verified Console bundle. Keep private values out of command results."""
    path = guide.companion(args.plan, "fleet", "connection.json")
    saved = _write_exact(path, bundle)
    if present:
        present_connection(saved, bundle)
    return saved


def present_connection(saved, bundle):
    from . import guided_wizard as wizard

    wizard.heading("Control Plane connection file ready")
    wizard.print_wrapped("OpenCDR verified the AWS export and saved it privately.", color="32")
    print(f"  {saved}")
    reveal = False
    try:
        if sys.stdin.isatty() and sys.stdout.isatty():
            wizard.print_wrapped(
                "If you show the JSON, others can see it. Terminal scrollback may retain it.",
                color="33",
            )
            reveal = wizard.decide(
                "Show the private connection JSON here?", "Show private JSON", cancel="Keep private"
            )
        # Verify again before display or import guidance, even when keeping the file private.
        guide.read_pinned_json(
            Path(saved), guide.artifacts.sha256(guide.encode(bundle)), private=True
        )
    except (wizard.Back, EOFError, KeyboardInterrupt):
        return
    except (OSError, ValueError, guide.FleetManagerError):
        wizard.print_wrapped(
            "File changed or is no longer private. Do not import it. "
            "Run ocdr install connect to verify the original connection again.",
            color="33",
        )
        return
    if reveal and sys.stdin.isatty() and sys.stdout.isatty():
        wizard.heading("Copy the complete connection JSON")
        print(guide.encode(bundle).decode(), end="")
    print()
    wizard.print_wrapped(
        "Back in the Control Plane website", indent="3  ", continuation="   ", color="1"
    )
    wizard.print_wrapped(
        "Return to Fleet Manager → Setup in the same workspace. Paste the complete file "
        "contents into “Paste Fleet connection JSON” and select Connect Fleet Manager. "
        "The website will check access to this Fleet."
    )


def export_hosted(args, config, *, present=False):
    """Export the workspace-specific private bundle after checking it in AWS."""
    target = _target(args, config)
    guide.require(
        "platform_connection_file" in target,
        "A Control Plane connection requires a workspace bootstrap file in the Fleet plan.",
    )
    bundle = guide.fleet_connection_bundle(args, config)
    return save_connection(args, bundle, present=present)


def read_local(args, config):
    """Read the private configuration and check it against the original review."""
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
    return saved


def reuse(args, config, profile=None):
    """Use the original deployed Fleet with a profile authorized to register Core."""
    fleet = read_local(args, config)["fleet"]
    scope = guide.part_scope(fleet)
    if profile is not None:
        guide.require(guide.matches(guide.PROFILE, profile), "Choose an AWS Fleet profile.")
        scope["profile"] = profile
    binding, _, _, _ = guided_fleet_reuse.observe(
        scope, fleet["api_url"], expected_stack_id=fleet["stack_id"]
    )
    return binding
