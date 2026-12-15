"""Pinned Core detection bundles and the existing IAM owner-review protocol."""

import hashlib
import io
import json
import time
import zipfile
from pathlib import Path

from . import guided_install as guide
from .detection_activation import digest
from .fleet_api import FleetManagerError

ROUTE = "/detection-packages"
SCHEMA = "opencdr.detection-packages/v1"
ASSET = "src/domain/detection_packages.json"
UNSUPPORTED = "Use a Core build with embedded detection packages. Existing rules are unchanged."
MISMATCH = "The installed detection packages differ from the reviewed Core build."
UNCONFIRMED = "Original package request unconfirmed. Check its review before another write."


def load_catalog(directory, runtime_sha256):
    """Only consume the same bytes that were pinned and sent to this installation."""
    path = Path(directory) / "runtime.zip"
    raw = path.read_bytes()
    guide.require(hashlib.sha256(raw).hexdigest() == runtime_sha256, MISMATCH)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = [entry for entry in archive.infolist() if entry.filename == ASSET]
            guide.require(len(entries) == 1 and entries[0].file_size <= 1_000_000, UNSUPPORTED)
            return json.loads(archive.read(entries[0]))
    except (zipfile.BadZipFile, ValueError) as error:
        raise FleetManagerError(UNSUPPORTED) from error


def operation(catalog, profile):
    """Reconstruct the native proposal for comparison, never upload replacement content."""
    entries = {entry["rule_id"]: entry for entry in catalog["rules"]}
    guide.require(
        len(entries) == len(catalog["rules"])
        and profile["sha256"] == digest({k: v for k, v in profile.items() if k != "sha256"})
        and profile["rule_pins"]
        == [
            {
                k: entries[name][k]
                for k in ("rule_id", "source_sha256", "source_version", "native_document_sha256")
            }
            for name in profile["rule_ids"]
        ],
        MISMATCH,
    )
    changes = []
    for name in profile["rule_ids"]:
        entry = entries[name]
        raw = entry["source_json"]
        rule = json.loads(raw)
        # Preserve the Git bytes. Native review assigns creation to the executing actor.
        rule.pop("created_by", None)
        guide.require(
            hashlib.sha256(raw.encode()).hexdigest() == entry["source_sha256"]
            and digest(rule) == entry["native_document_sha256"]
            and digest(rule) == digest(entry["document"])
            and rule["version"] == entry["source_version"]
            and rule["rule_id"] == name
            and rule["rule_kind"] == "signal"
            and type(rule["enabled"]) is bool
            and type(rule["notify"]) is bool
            and not rule.get("response_actions")
            and not rule.get("response_module"),
            MISMATCH,
        )
        changes.append(
            {
                "resource": "rule",
                "id": name,
                "action": "put",
                "expected_rev": 0,
                "rule_kind": "signal",
                "document": rule,
            }
        )
    return {"kind": "package.apply", "changes": changes}


class ReviewUnavailable(FleetManagerError):
    """Core deliberately hides both absent and no-longer-readable reviews."""


def request(api, method, path, body=None):
    code, result = api.request(method, path, body)
    if code != 200:
        if code == 404 and path == ROUTE:
            raise FleetManagerError(UNSUPPORTED)
        if (
            code == 404
            and method == "GET"
            and path.startswith("/reviews/")
            and isinstance(result, dict)
            and result.get("code") == "approval_not_found"
        ):
            raise ReviewUnavailable("The original review is absent or no longer visible.")
        if code == 403:
            raise FleetManagerError("Check Core administrator access and the review grant.")
        if code == 409:
            raise FleetManagerError("Core conflict. Inspect the original rules or review.")
        raise FleetManagerError(f"Core could not verify the package step (HTTP {code}).")
    guide.require(
        isinstance(result, dict) and result.get("deployment") == api.config["deployment"],
        "The response belongs to a different Core deployment.",
    )
    return result


def inventory(api, actor, catalog):
    guide.require(
        catalog["schema"] == SCHEMA
        and catalog["sha256"] == digest({k: v for k, v in catalog.items() if k != "sha256"}),
        MISMATCH,
    )
    report = request(api, "GET", ROUTE)
    profiles = {item["id"]: item for item in catalog["profiles"]}
    guide.require(
        report.get("schema") == SCHEMA
        and report.get("catalog") == catalog["catalog"]
        and report.get("actor") == actor
        and isinstance(report.get("packages"), list)
        and len(report["packages"]) == len(profiles) == len(catalog["profiles"])
        and 0 < len(profiles) <= 16,
        MISMATCH,
    )
    states = {}
    for item in report["packages"]:
        profile = profiles[item["id"]]
        docs = [c["document"] for c in operation(catalog, profile)["changes"]]
        guide.require(
            item["id"] not in states
            and guide.matches(r"[a-z0-9][a-z0-9-]{0,63}", item["id"])
            and guide.matches(guide.SHA, item["sha256"])
            and all(item[k] == profile[k] for k in ("title", "version", "sha256", "rule_count"))
            and type(item["rule_count"]) is int
            and 0
            < item["rule_count"]
            == len(set(profile["rule_ids"]))
            == len(profile["rule_ids"])
            <= 50
            and type(item["enabled_rule_count"]) is type(item["notify_rule_count"]) is int
            and item["enabled_rule_count"] == sum(doc["enabled"] for doc in docs)
            and item["notify_rule_count"] == sum(doc["notify"] for doc in docs)
            and item["state"] in {"available", "stored", "conflict"},
            MISMATCH,
        )
        states[item["id"]] = item["state"]
    guide.require(
        set(states.values()) == {"available"}
        or ("available" not in states.values() and list(states.values()).count("stored") <= 1),
        MISMATCH,
    )
    setup = report["review_setup"]
    effect = None
    if setup in {"empty", "notification-only"} and "available" in states.values():
        effect = setup_effect(api.config["deployment"], actor)
    guide.require(
        digest(report["review_setup_effect"]) == digest(effect),
        "Core's proposed approval settings changed. Review them with the owner.",
    )
    return states, setup


def setup_effect(deployment, actor):
    return {
        "target_id": owner(deployment),
        "grant_lifetime_seconds": 1800,
        "permissions": ["approve", "mutate", "read"],
        "operations": ["package.apply"],
        "selected_package_only": True,
        "reviewers": [actor],
        "allow_self_if_sole": True,
        "emergency_actors": [],
    }


def owner(deployment):
    return ":".join(deployment[key] for key in ("account_id", "home_region", "stage"))


def read_authority(api, actor):
    policy = request(api, "GET", "/review-policy")["policy"]
    grant = request(api, "GET", f"/review-grants/{actor}")["grant"]
    return {"policy": policy, "grant": grant}


def validate_authority(authority, scope, actor):
    grant = authority["grant"]
    row = authority["policy"]
    policy = row.get("policy", {})
    guide.require(
        grant.get("actor") == actor
        and grant.get("owner") == row.get("owner") == scope
        and grant.get("enabled") is True
        and grant.get("expires_at", 0) > time.time() + 15
        and scope in grant.get("target_ids", [])
        and "mutate" in grant.get("permissions", [])
        and "package.apply" in grant.get("operations", [])
        and "package.apply" in policy.get("operations", [])
        and row.get("policy_sha256") == digest(policy),
        "Ask the Core owner to check your package.apply grant and review policy.",
    )
    return (
        policy.get("allow_self_if_sole") is True
        and policy.get("reviewers") == [actor]
        and "approve" in grant.get("permissions", [])
    )


def review_id(scope, actor, request_id):
    return digest({"owner": scope, "actor": actor, "request_id": request_id})[:32]


def detail(api, attempt, expected_operation):
    """Verify the actual owner-retained proposal before a decision or execution."""
    key = attempt["approval_id"]
    item = request(api, "GET", f"/reviews/{key}")
    review, binding = item["review"], item["binding"]
    plan = binding["plan"]
    material = binding["material"]
    scope = owner(api.config["deployment"])
    guide.require(
        review["approval_id"] == key
        and review["owner"] == binding["owner"] == scope
        and review["proposer"] == binding["proposer"] == attempt["actor"]
        and review["expires_at"] == binding["expires_at"] == attempt["expires_at"]
        and review["binding_sha256"] == digest(binding)
        and binding["policy_revision"] == attempt["policy_rev"]
        and binding["policy_sha256"] == attempt["policy_sha256"]
        and binding["proposer_grant"]["revision"] == attempt["grant_rev"]
        and plan["operation"] == "package.apply"
        and plan["response_required"] is False
        and len(plan["targets"]) == 1
        and plan["targets"][0]["target_id"] == scope
        and plan["content_sha256"] == digest(material["content"]) == digest(expected_operation)
        and plan["dependencies_sha256"] == digest(material["dependencies"])
        and material["dependencies"]["rules"] == [],
        "The owner's review does not match the selected package. No further action was taken.",
    )
    return review


def verification(api, review, profile):
    """A successful write and evaluator observations are distinct evidence."""
    path = "/reviews/" + review["approval_id"]
    receipt = request(api, "GET", path + "/execution")["execution"]
    if receipt is None:
        return None
    guide.require(
        receipt["approval_id"] == review["approval_id"]
        and receipt["binding_sha256"] == review["binding_sha256"]
        and receipt["state"] == "succeeded"
        and receipt["stored"] is True,
        UNCONFIRMED,
    )
    check = request(api, "GET", path + "/verification")
    guide.require(
        check["approval_id"] == receipt["approval_id"]
        and check["request_id"] == receipt["request_id"]
        and check["stored_matches"] is True
        and check["configuration_stable"] is True
        and len(check["checks"]) == profile["rule_count"]
        and {
            row["key"]["rule_id"]
            for row in check["checks"]
            if row["resource"] == "rule"
            and row["key"]["rule_kind"] == "signal"
            and row["matches"] is True
        }
        == set(profile["rule_ids"]),
        "The package was written but its stored rules cannot be confirmed. Check for changes.",
    )
    return {"request_id": check["request_id"], "runtime_activation": check["runtime_activation"]}
