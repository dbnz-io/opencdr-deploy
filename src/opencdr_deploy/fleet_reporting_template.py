"""Render the pinned Fleet Manager reporting template for a verified workspace."""

import hashlib
import json
from importlib.resources import files

from . import guided_install as guide
from .fleet_reporting import manifest_line, reporting_call_as

_BLUEPRINT_SHA256 = "f6281942f9e0edd1ad3c92d6cc4ab01a8081651a445ead42e18e42e916320930"


def build(manifest, bootstrap_arn, observer_arn, external_id, drift_enabled=True):
    """Bind only the verified observer, exact StackSets and report object."""
    line = manifest_line(manifest)
    owner = manifest["deployment"]
    guide.require(
        guide.matches(guide.CONSOLE_ROLE, observer_arn)
        and observer_arn.split(":")[4] == owner["account_id"]
        and guide.matches(guide.CONSOLE_ROLE, bootstrap_arn)
        and observer_arn != bootstrap_arn
        and guide.matches(guide.CONSOLE_EXTERNAL_ID, external_id)
        and isinstance(drift_enabled, bool),
        "Check the Fleet observer, workspace role and External ID.",
    )
    seed = json.dumps([observer_arn, external_id], separators=(",", ":")).encode()
    caller = reporting_call_as(manifest)
    values = {
        "@account": owner["account_id"],
        "@region": owner["home_region"],
        "@bucket": "ocdr-report-" + hashlib.sha256(seed).hexdigest()[:40],
        "@observer": observer_arn,
        "@caller": caller,
        "@stacksets": sorted(item["arn"] for item in manifest["sets"]),
        "@drift": "true" if drift_enabled else "false",
    }
    payload = files("opencdr_deploy").joinpath("fleet_reporting.json").read_bytes()
    guide.require(
        hashlib.sha256(payload).hexdigest() == _BLUEPRINT_SHA256,
        "The Fleet reporting template changed. Reinstall ocdr from a trusted release.",
    )

    def render(node):
        if isinstance(node, dict):
            return {k: render(v) for k, v in node.items()}
        if isinstance(node, list):
            return [render(v) for v in node]
        return values.get(node, node)

    result = render(json.loads(payload))
    resources = result["Resources"]
    code = resources["Collector"]["Properties"]["Code"]
    code["ZipFile"] = line + code["ZipFile"]
    statements = resources["CollectorRole"]["Properties"]["Policies"][0]["PolicyDocument"][
        "Statement"
    ]
    if caller == "SELF":
        statements[:] = [
            s for s in statements if s["Action"] != "organizations:ListDelegatedAdministrators"
        ]
    if not drift_enabled:
        del resources["Drift"], resources["DriftPermission"]
        statements[0]["Action"] = [
            action
            for action in statements[0]["Action"]
            if action
            not in {"cloudformation:ListStackSetOperations", "cloudformation:DetectStackSetDrift"}
        ]
    guide.require(
        len(
            json.dumps(
                resources["CollectorRole"]["Properties"]["Policies"], separators=(",", ":")
            ).encode()
        )
        <= 10240,
        "The combined reporting role exceeds the AWS inline policy limit.",
    )
    guide.require(
        len(json.dumps(result, separators=(",", ":")).encode()) <= 51200,
        "Fleet reporting exceeds the CloudFormation template size limit.",
    )
    return result
