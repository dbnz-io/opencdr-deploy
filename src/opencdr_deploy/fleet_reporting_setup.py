"""Connect verified Core rollout receipts to a verified Fleet workspace in either order."""

import time
from argparse import Namespace
from pathlib import Path

from . import fleet_control_plane as link
from . import fleet_installation
from . import fleet_reporting as reporting
from . import fleet_reporting_stack as stack
from . import fleet_reporting_template as template
from . import guided_install as guide
from . import guided_wizard as wizard
from .deployment_template import digest
from .fleet_workspace_companion import journal_plan
from .regional_install import REGIONAL_FAILURES

_CHECK = "Verify this workspace and its original Fleet and Core plans before enabling reports."
_RESUME = "Run ocdr install connect for this workspace to check reporting."
_FAILURES = (*REGIONAL_FAILURES, KeyError, TypeError, AttributeError)


def _binding(child, config):
    if guide.is_reused_fleet(config):
        return config["fleet"]
    return guide.reuse_fleet_from_install(child, config)


def _prefix(directory, stack_id):
    return directory / ("fleet-reports-" + digest(stack_id)[:32])


def _remember(directory, stack_id, child):
    # An immutable pointer, never a source of authorization. Do not duplicate credentials.
    guide.require(child.plan.parent.resolve() == directory.resolve(), _CHECK)
    ref = {"plan": child.plan.name, "sha256": child.plan_sha256}
    path = Path(f"{_prefix(directory, stack_id)}.{digest(ref)}.json")
    try:
        guide.private_write(path, ref)
    except FileExistsError:
        guide.require(guide.read_json(path, private=True) == ref, _CHECK)


def _pending(directory, stack_id):
    prefix = _prefix(directory, stack_id)
    for path in sorted(directory.glob(prefix.name + ".*.json")):
        if not guide.matches(r"[a-f0-9]{64}", path.name[len(prefix.name) + 1 : -5]):
            continue
        ref = guide.read_json(path, private=True)
        guide.require(
            path.name == f"{prefix.name}.{digest(ref)}.json"
            and guide.matches(guide.SHA, ref["sha256"])
            and Path(ref["plan"]).name == ref["plan"]
            and ref["plan"] not in {".", ".."},
            _CHECK,
        )
        child = Namespace(plan=directory / ref["plan"], plan_sha256=ref["sha256"], output=None)
        guide.read_json(child.plan, child.plan_sha256, private=True)
        config = guide.read_plan(child.plan, child.plan_sha256)
        guide.require(
            config["mode"] == "organization" and _binding(child, config)["stack_id"] == stack_id,
            _CHECK,
        )
        yield child, config


def _workspaces(directory, fleet):
    # Only look beside this Fleet's known private plan, including additional workspace journals.
    base = f"fleet-{fleet['account_id']}-{fleet['region']}-{fleet['stage']}"
    for plan in sorted(directory.glob(base + "*.plan.json")):
        if guide.matches(r"(?:-[a-f0-9]{12})?\.plan\.json", plan.name[len(base) :]):
            yield from _saved(plan, fleet)


def _saved(plan, fleet):
    directory = plan.parent
    handoff = guide.companion(plan, "fleet", "installation.json")
    if not handoff.exists():
        return
    saved = guide.read_json(handoff, private=True)
    if saved["fleet"]["stack_id"] != fleet["stack_id"]:
        return
    args = Namespace(plan=plan, plan_sha256=saved["plan_sha256"], output=None)
    guide.read_json(plan, args.plan_sha256, private=True)
    config = guide.read_plan(plan, args.plan_sha256)
    guide.require(
        fleet_installation.read_local(args, config)["fleet"]["api_url"] == fleet["api_url"], _CHECK
    )
    original = guide.companion(plan, "fleet", "connection.json")
    if original.exists():
        yield args, config, original
    suffix = ".fleet.connection.json"
    for path in sorted(directory.glob(plan.name + ".opencdr-fleet-workspace-*" + suffix)):
        prefix = Path(str(path)[: -len(suffix)])
        record = guide.read_json(
            guide.companion(prefix, "fleet", "control-plane-attempt.json"), private=True
        )
        selected = Namespace(
            **vars(args),
            workspace_sha256=record["workspace_sha256"],
            workspace_stack_id=fleet["stack_id"],
            workspace_parent_sha256=record["companion"]["parent_sha256"],
        )
        guide.require(journal_plan(selected) == prefix, _CHECK)
        yield selected, config, path


def _review(review, manifest, bootstrap):
    wizard.heading("Fleet deployment reports")
    wizard.print_wrapped(f"Fleet · {review['account_id']} · {review['region']}")
    wizard.print_wrapped(f"Workspace role · {bootstrap}")
    wizard.print_wrapped(f"Read-only observer · {review['observer_arn']}")
    for spec in manifest["sets"]:
        stage = spec.get("stage", manifest["deployment"]["stage"])
        wizard.print_wrapped(
            f"{spec['region']} · {stage} · Core {spec['version']} · " + ", ".join(spec["accounts"])
        )
        wizard.print_wrapped(spec["arn"])
    wizard.print_wrapped(
        "Fleet will check rollout every 5 minutes and ask AWS to check drift daily at 03:10 UTC. "
        "It will never repair drift automatically."
    )
    wizard.print_wrapped(
        "AWS will set up a collector role, Lambda and schedules. This workspace can read "
        "the summary in a private S3 bucket. The bucket is retained. AWS charges may apply."
    )
    if reporting.reporting_call_as(manifest) == "DELEGATED_ADMIN":
        wizard.print_wrapped(
            "The collector lets CloudFormation check delegated administrators in AWS Organizations."
        )
    action = "Update" if review["action"] == "UPDATE" else "Enable"
    return (
        wizard.choose(
            "Set up these checks?",
            {"later": "Do this later", "enable": f"{action} reporting and daily drift checks"},
            default="later",
        )
        == "enable"
    )


def _sync(args, config, path, pairs):
    target = config["fleet"]
    stack_id = guide.read_review(args, "fleet", config)["stack_id"]
    journal = _prefix(args.plan.parent, stack_id)
    wizard.print_wrapped("Checking the Fleet workspace and its read-only observer in AWS…")
    bundle = link.verified_bundle(args, config)
    guide.require(
        guide.encode(guide.read_json(path, private=True)) == guide.encode(bundle)
        and all(
            f["stack_id"] == stack_id and f["api_url"] == bundle["endpoint"]
            for f in (_binding(*pair) for pair in pairs)
        ),
        _CHECK,
    )
    attempt = link._read(args, "attempt")
    if attempt:
        bootstrap = attempt["bootstrap_role_arn"]
    else:
        _, _, original, _ = link._live(args, config)
        bootstrap = link._parameter_rows(original)[link.BOOTSTRAP]["ParameterValue"]
    observer, external = bundle["roleArn"], bundle["externalId"]
    manifest = stack.existing_manifest(target, observer, bootstrap, external, journal)
    for number, (child, child_config) in enumerate(pairs, 1):
        wizard.print_wrapped(
            f"Checking StackSet {number} of {len(pairs)} · verifying release and accounts…"
        )
        manifest = reporting.guided_manifest(child, child_config, manifest)
    proposed = template.build(manifest, bootstrap, observer, external)
    approved = None

    def approve(review):
        nonlocal approved
        if approved is None and _review(review, manifest, bootstrap):
            approved = review
        return approved == review

    for index in range(31):
        result = stack.run_reporting_stack(
            target, proposed, external, journal, bootstrap_arn=bootstrap, approve=approve
        )
        state = result["state"]
        if state == "ready":
            wizard.print_wrapped(
                "✓ Fleet reporting is configured. In the Control Plane, open Fleet → Deployments. "
                "Allow 5 minutes for the first report and up to a day for the first drift check.",
                color="32",
            )
            return
        if state not in {"preparing", "applying"} or index == 30:
            wizard.print_wrapped(f"Fleet reporting · {state}. {_RESUME}", color="33")
            return
        if index == 0:
            wizard.print_wrapped("Waiting for AWS to finish setting up Fleet reporting…")
        time.sleep(5)


def _notice(error):
    if isinstance(error, guide.FleetManagerError):
        wizard.print_wrapped(str(error), color="33")
    wizard.print_wrapped("Fleet deployment reports are unconfirmed. " + _RESUME, color="33")


def after_rollout(args, pairs):
    """Track only successful organization deployments. Reporting cannot undo a Core result."""
    if not pairs:
        return
    try:
        fleet = _binding(*pairs[0])
        directory = args.plan.parent
        for child, config in pairs:
            guide.require(
                config["mode"] == "organization"
                and _binding(child, config)["stack_id"] == fleet["stack_id"],
                _CHECK,
            )
            _remember(directory, fleet["stack_id"], child)
        found = False
        for selected, config, path in _workspaces(directory, fleet):
            found = True
            try:
                _sync(selected, config, path, pairs)
            except _FAILURES as error:
                _notice(error)
        if not found:
            wizard.print_wrapped(
                "Run ocdr install connect to share rollout and daily drift reports."
            )
    except _FAILURES as error:
        _notice(error)
    except (wizard.Back, KeyboardInterrupt, EOFError):
        wizard.print_wrapped("Fleet reporting paused. " + _RESUME)


def after_connect(args, config, path):
    """Resume reporting when the user connects the workspace after deploying Core."""
    try:
        directory = args.plan.parent
        if not any(directory.glob("fleet-reports-*.json")):
            return
        stack_id = guide.read_review(args, "fleet", config)["stack_id"]
        pairs = list(_pending(directory, stack_id))
        if pairs:
            _sync(args, config, path, pairs)
    except _FAILURES as error:
        _notice(error)
    except (wizard.Back, KeyboardInterrupt, EOFError):
        wizard.print_wrapped("Fleet reporting paused. " + _RESUME)
