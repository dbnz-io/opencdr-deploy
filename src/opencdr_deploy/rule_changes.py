"""Per-Core rule plans and native owner reviews. Every write is a separate opt-in."""

import time
import uuid
from copy import deepcopy

from . import detection_packages as packages
from .detection_activation import digest
from .fleet_api import FleetManagerError
from .guided_install import SHA, matches, require

AUDIT = {"rev", "updated_by", "updated_at", "timestamp", "created_by"}
FLAGS = {"enabled", "notify"}
MISMATCH = "The original Core rule review changed. Check the saved request before continuing."
DENIED = "Ask the Core owner for a current rule.write or package.apply review grant."
INVALID = "Check the rule selection, revisions and package source before continuing."
REASON = "Manage reviewed detection rules with ocdr"
SETUP = "/detection-packages/change-setup"


def _document(row):
    return {k: deepcopy(v) for k, v in row.items() if k not in AUDIT}


def _body(row):
    body = {k: v for k, v in _document(row).items() if k not in FLAGS}
    # Core normalization includes an explicit null for an absent condition value.
    for condition in body.get("conditions", []):
        if condition.get("op") not in ("any_of", "array_any_in_list"):
            condition.setdefault("value", None)
    return body


def _known(row, native):
    return native is not None and digest(_body(row)) == digest(_body(native))


def _catalog(data):
    if data is None:
        return {}, {}
    require(
        data["schema"] == packages.SCHEMA
        and digest({k: v for k, v in data.items() if k != "sha256"}) == data["sha256"],
        packages.MISMATCH,
    )
    profiles = {p["id"]: p for p in data["profiles"]}
    require(len(profiles) == len(data["profiles"]), packages.MISMATCH)
    native = {}
    for profile in profiles.values():
        for change in packages.operation(data, profile)["changes"]:
            native[change["id"]] = change["document"]
    return native, profiles


def _key(kind, name):
    require(
        kind in {"signal", "correlation"}
        and isinstance(name, str)
        and 0 < len(name) <= 128
        and name.isprintable()
        and name.strip() == name,
        INVALID,
    )
    return (kind, name)


def _selection(ids, rows):
    selected = set()
    require(isinstance(ids, (list, tuple, set)) and ids, INVALID)
    for item in ids:
        if isinstance(item, (tuple, list)) and len(item) == 2:
            key = _key(*item)
        else:
            found = [key for key in rows if key[1] == item]
            require(len(found) == 1, "Choose one existing rule with its exact kind and ID.")
            key = found[0]
        require(key in rows and key not in selected, INVALID)
        selected.add(key)
    return selected


def plan(
    rules,
    *,
    ids=None,
    enabled=None,
    notify=None,
    catalog=None,
    package_id=None,
    update_only=False,
    previous_catalog=None,
):
    """Plan a flag edit, package selection or update from verified native source.

    A package selector controls membership via enabled. An update alone preserves both
    flags. A different predicate can only be replaced when an independently verified
    prior catalog proves that exact old content and the new version is higher.
    """
    native, profiles = _catalog(catalog)
    prior, _ = _catalog(previous_catalog)
    package = package_id is not None or update_only
    rows = {}
    for row in rules:
        key = _key(row["rule_kind"], row["rule_id"])
        require(key not in rows, INVALID)
        rows[key] = row
    if package:
        require(
            ids is None
            and enabled is None
            and notify is None
            and (package_id in profiles or (package_id is None and update_only and native)),
            INVALID,
        )
        selected = set(native if package_id is None else profiles[package_id]["rule_ids"])
        scope = set(rows) if update_only else set(rows) | {("signal", n) for n in selected}
    else:
        require(
            (enabled is not None or notify is not None)
            and all(v is None or type(v) is bool for v in (enabled, notify)),
            INVALID,
        )
        scope = _selection(ids, rows)
    summary, changes, skipped, before = [], [], [], {}
    all_native = True
    for kind, name in sorted(scope):
        old = rows.get((kind, name))
        source = native.get(name) if kind == "signal" else None
        known = old is None or _known(old, source)
        previous = old and _known(old, prior.get(name))
        reason = None
        if old and (type(old.get("rev")) is not int or old["rev"] < 1):
            reason = "No verified revision"
        elif old and (old.get("response_actions") or old.get("response_module")):
            reason = "Response actions require a separate owner review"
        elif old and any(type(old.get(field, True)) is not bool for field in FLAGS):
            reason = "Invalid rule flags"
        elif package:
            if update_only and name not in selected:
                continue
            if source is None or not (known or previous):
                reason = "Custom or unrecognized content preserved"
            elif (
                not known
                and name in selected
                and (
                    type(source.get("version")) is not int
                    or type(old.get("version")) is not int
                    or source["version"] <= old["version"]
                )
            ):
                reason = "A newer verified rule version is required"
        if reason:
            skipped.append({"rule_id": name, "rule_kind": kind, "reason": reason})
            continue
        current = _document(old) if old else None
        document = deepcopy(current)
        if package:
            if name in selected:
                document = deepcopy(source)
                if old:
                    document["notify"] = old.get("notify", True)
                    if update_only:
                        document["enabled"] = old.get("enabled", True)
            else:
                document["enabled"] = False
        else:
            for key, flag in (("enabled", enabled), ("notify", notify)):
                if flag is not None:
                    document[key] = flag
        if old:
            for field in FLAGS:
                document.setdefault(field, True)
                current.setdefault(field, True)
            if _known(document, current) and all(document[k] == current[k] for k in FLAGS):
                continue
        rev = old["rev"] if old else 0
        before[kind + ":" + name] = digest(_document(old)) if old else None
        all_native &= kind == "signal" and _known(document, source) and known
        changes.append(
            {
                "resource": "rule",
                "id": name,
                "rule_kind": kind,
                "action": "put",
                "expected_rev": rev,
                "document": document,
            }
        )
        summary.append(
            {
                "rule_id": name,
                "rule_kind": kind,
                "expected_rev": rev,
                "action": "update" if old else "add",
                "before_enabled": old.get("enabled", True) if old else None,
                "before_notify": old.get("notify", True) if old else None,
                "enabled": document["enabled"],
                "notify": document["notify"],
                "before_version": old.get("version") if old else None,
                "version": document.get("version"),
            }
        )
    require(len(changes) <= 50, "Choose at most 50 rule changes per review.")
    return {
        "changes": changes,
        "summary": summary,
        "skipped": skipped,
        "before": before,
        "all_native": all_native,
    }


def _read(api, path):
    return packages.request(api, "GET", path)


def _authority(api, actor):
    authority = packages.read_authority(api, actor)
    row, grant = authority["policy"], authority["grant"]
    policy = row.get("policy", {})
    scope = packages.owner(api.config["deployment"])
    require(
        row.get("owner") == grant.get("owner") == scope
        and grant.get("actor") == actor
        and grant.get("enabled") is True
        and scope in grant.get("target_ids", [])
        and row.get("policy_sha256") == digest(policy)
        and type(row.get("rev")) is int
        and row["rev"] >= 1
        and type(grant.get("revision")) is int
        and grant["revision"] >= 1
        and "mutate" in grant.get("permissions", []),
        DENIED,
    )
    return row, grant


def _guided(row, grant, actor, scope):
    ops = ["package.apply"]
    if "notification_content_sha256" in grant:
        ops.insert(0, "configuration.write")
    require(
        actor.startswith("aws:" + scope.split(":")[0] + ":")
        and grant["target_ids"] == [scope]
        and grant["revision"] == row["rev"]
        and grant["permissions"] == ["approve", "mutate", "read"]
        and grant["operations"] == ["package.apply"]
        and matches(SHA, grant["package_content_sha256"])
        and row["policy"]
        == {
            "operations": ops,
            "reviewers": [actor],
            "allow_self_if_sole": True,
            "max_lifetime_seconds": 1800,
            "emergency_actors": [],
        },
        DENIED,
    )


def _validate_changes(changes):
    require(isinstance(changes, list) and 1 <= len(changes) <= 50, INVALID)
    seen = set()
    for change in changes:
        doc = change["document"]
        key = _key(change["rule_kind"], change["id"])
        require(
            set(change) == {"resource", "action", "rule_kind", "id", "document", "expected_rev"}
            and key not in seen
            and key == (doc.get("rule_kind"), doc.get("rule_id"))
            and change["resource"] == "rule"
            and change["action"] == "put"
            and type(change["expected_rev"]) is int
            and change["expected_rev"] >= 0
            and not (set(doc) & AUDIT)
            and not doc.get("response_actions")
            and not doc.get("response_module")
            and all(type(doc.get(k)) is bool for k in FLAGS),
            INVALID,
        )
        seen.add(key)
    return {kind + ":" + name for kind, name in seen}


def prepare(api, actor, plan):
    """Read-only. Return the exact intent the caller must retain and present."""
    changes = deepcopy(plan["changes"])
    require(_validate_changes(changes) == set(plan["before"]), INVALID)
    row, grant = _authority(api, actor)
    policy = row["policy"]
    owner = packages.owner(api.config["deployment"])
    allowed = set(policy["operations"]) & set(grant["operations"])
    require({"package.apply", "rule.write"} & allowed, DENIED)
    kind = "package.apply" if "package.apply" in allowed else "rule.write"
    operation = {"kind": kind, "changes": changes}
    now = int(time.time())
    setup = None
    expires = grant["expires_at"]
    if "package_content_sha256" in grant:
        _guided(row, grant, actor, owner)
        require(
            plan["all_native"] is True,
            "The installer grant covers verified bundled rules only. Ask the Core owner "
            "for a separate rule.write grant for other rules.",
        )
        # Even identical operation bytes can have different dependency generations.
        # Only a resumed intent can continue an existing temporary grant.
        status = _read(api, "/status")
        require(
            status.get("capabilities", {}).get("rule_changes") == "1.0.0",
            "This Core needs an update for guided rule changes or a separate owner grant.",
        )
        setup = {
            "operation": operation,
            "request_id": uuid.uuid4().hex,
            "expected_rev": row["rev"],
        }
        expires = now + 1800
    require(type(expires) is int and expires > now + 15, DENIED)
    request_id = uuid.uuid4().hex
    rev = int(setup is not None)
    decision = policy.get("reviewers") == [actor] and (
        policy.get("allow_self_if_sole") is True and "approve" in grant["permissions"]
    )
    intent = {
        "actor": actor,
        "deployment": deepcopy(api.config["deployment"]),
        "request_id": request_id,
        "approval_id": packages.review_id(owner, actor, request_id),
        "operation": operation,
        "before": deepcopy(plan["before"]),
        "policy_rev": row["rev"] + rev,
        "grant_rev": grant["revision"] + rev,
        "policy_sha256": row["policy_sha256"],
        "can_self_approve": decision,
        "expires_at": min(expires, now + policy["max_lifetime_seconds"]),
        "setup_required": setup is not None,
        "setup": setup,
        "sent": {},
        "guided": "package_content_sha256" in grant,
        "original_grant": digest(_retained(grant)),
    }
    return {**intent, "intent_sha256": _immutable(intent)}


def _immutable(item):
    fields = (
        "actor",
        "deployment",
        "request_id",
        "approval_id",
        "operation",
        "before",
        "policy_rev",
        "grant_rev",
        "policy_sha256",
        "can_self_approve",
        "expires_at",
        "setup_required",
        "setup",
        "guided",
        "original_grant",
    )
    return digest({key: item[key] for key in fields})


def _retained(grant):
    rotated = {
        "updated_at",
        "revision",
        "rule_change_content_sha256",
        "rule_change_dependencies_sha256",
        "rule_change_expires_at",
    }
    return {k: v for k, v in grant.items() if k not in rotated}


# Only these native errors reject input before the requested write. A generic
# gateway error, transaction conflict or uncertain request stays open for reads.
_REJECTIONS = {
    400: {
        "invalid_rule_change",
        "invalid_approval_expiry",
        "invalid_review_operation",
        "invalid_mutation_change",
        "invalid_mutation_changes",
        "invalid_approval_plan",
    },
    403: {
        "rule_change_requires_owner",
        "rule_change_requires_local_administrator",
        "approval_reviewer_ineligible",
        "approval_requires_other_reviewer",
        "approval_permission_denied",
        "approval_target_scope_denied",
        "approval_operation_scope_denied",
        "approval_grant_expired_or_revoked",
        "operation_not_reviewable",
        "mutation_iam_access_required",
        "approval_execution_lifetime_exhausted",
        "approval_proposer_authority_changed",
        "approval_reviewer_authority_changed",
        "detection_packages_require_direct_iam_administrator",
    },
    409: {
        "rule_revision_changed",
        "mutation_revision_conflict",
        "approval_plan_changed",
        "review_configuration_unstable",
        "review_configuration_changed",
        "approval_expired",
        "rule_change_requires_owner",
        "use_initial_package_setup",
    },
    413: {
        "review_material_too_large",
        "approval_plan_too_large",
        "mutation_transaction_limit",
        "mutation_transaction_bytes",
    },
}


class _Rejected(Exception):
    def __init__(self, stage, status):
        self.stage = stage
        self.reason = {
            400: "Core rejected these settings. Check the selected rules and review period.",
            403: "Core denied this request. Check the administrator profile and review grant.",
            409: "Core rules or permissions changed. Review the current settings first.",
            413: "This review is too large. Choose fewer rules.",
        }[status]


def _post(api, intent, stage, path, body, save):
    """Journal before transport. Recovery reads the original state, never resubmits."""
    require(callable(save) and stage not in intent["sent"], MISMATCH)
    intent["sent"][stage] = {"request_id": body["request_id"], "sha256": digest(body)}
    save(intent)
    try:
        code, result = api.request("POST", path, body)
    except (OSError, FleetManagerError):
        return None
    if (
        isinstance(result, dict)
        and isinstance(result.get("code"), str)
        and result["code"] in _REJECTIONS.get(code, ())
        and (
            result.get("deployment") == intent["deployment"]
            or (stage == "setup" and set(result) == {"code"})
        )
    ):
        raise _Rejected(stage, code)
    if code != 200:
        return None
    require(isinstance(result, dict) and result.get("deployment") == intent["deployment"], MISMATCH)
    return result


def _check_setup(api, intent, setup, save):
    if not intent["guided"]:
        return None
    body = intent["setup"]
    step = "setup"
    reply = None
    if body and step not in intent["sent"]:
        if not setup:
            return "setup_required"
        require(
            body["operation"] == intent["operation"]
            and body["expected_rev"] + 1 == intent["policy_rev"],
            MISMATCH,
        )
        reply = _post(api, intent, step, SETUP, body, save)
    policy, grant = _authority(api, intent["actor"])
    _guided(policy, grant, intent["actor"], packages.owner(intent["deployment"]))
    if grant["revision"] != intent["grant_rev"]:
        return "unknown"
    require(
        digest(_retained(grant)) == intent["original_grant"]
        and policy["rev"] == intent["policy_rev"]
        and policy["policy_sha256"] == intent["policy_sha256"]
        and grant.get("rule_change_content_sha256") == digest(intent["operation"])
        and matches(SHA, grant.get("rule_change_dependencies_sha256"))
        and grant["rule_change_expires_at"] >= intent["expires_at"],
        MISMATCH,
    )
    if reply is not None:
        require(
            reply["request_id"] == body["request_id"]
            and reply["content_sha256"] == digest(intent["operation"])
            and reply["revision"] == grant["revision"]
            and reply["actor"] == intent["actor"]
            and reply["expires_at"] == grant["rule_change_expires_at"],
            MISMATCH,
        )
    intent["dependencies_sha256"] = grant["rule_change_dependencies_sha256"]
    return None


def _detail(api, intent, path):
    data = _read(api, path)
    scope = packages.owner(intent["deployment"])
    row, binding = data["review"], data["binding"]
    proof = binding["plan"]
    material = binding["material"]
    deps = material["dependencies"]
    operation = intent["operation"]
    require(
        row["approval_id"] == intent["approval_id"]
        and row["owner"] == binding["owner"] == scope
        and row["proposer"] == binding["proposer"] == intent["actor"]
        and row["expires_at"] == binding["expires_at"] == intent["expires_at"]
        and row["binding_sha256"] == digest(binding)
        and binding["policy_revision"] == intent["policy_rev"]
        and binding["policy_sha256"] == intent["policy_sha256"]
        and binding["proposer_grant"]["actor"] == intent["actor"]
        and binding["proposer_grant"]["revision"] == intent["grant_rev"]
        and proof["operation"] == operation["kind"]
        and len(proof["targets"]) == 1
        and proof["targets"][0]["target_id"] == scope
        and proof["content_sha256"] == digest(operation) == digest(material["content"])
        and proof["dependencies_sha256"] == digest(deps)
        and (not intent["guided"] or intent["dependencies_sha256"] == digest(deps))
        and proof["response_required"] is False,
        "The review changed or needs response approval. Check with the Core owner.",
    )
    for change in operation["changes"]:
        identity = change["rule_kind"] + ":" + change["id"]
        previous = deps["resources"]["rule:" + identity]
        require(
            (previous or {}).get("rev", 0) == change["expected_rev"]
            and (digest(_document(previous)) if previous else None) == intent["before"][identity],
            "The original rule content changed. Review the current rules.",
        )
    return row


def _receipt(api, intent, path, review):
    receipt = _read(api, path + "/execution")["execution"]
    if receipt is None:
        return None
    operation = intent["operation"]
    execution = intent["sent"].get("execute")
    require(
        execution
        and receipt["request_id"] == execution["request_id"]
        and receipt["approval_id"] == review["approval_id"]
        and receipt["approval_rev"] == review["rev"]
        and receipt["actor"] == receipt["proposer"] == intent["actor"]
        and receipt["binding_sha256"] == review["binding_sha256"]
        and receipt["state"] == "succeeded"
        and receipt["stored"] is True,
        MISMATCH,
    )
    verified = _read(api, path + "/verification")
    require(
        verified["approval_id"] == review["approval_id"]
        and verified["request_id"] == receipt["request_id"]
        and verified["configuration_stable"] is True
        and verified["stored_matches"] is True
        and len(verified["checks"]) == len(operation["changes"])
        and {
            (r["key"]["rule_kind"], r["key"]["rule_id"])
            for r in verified["checks"]
            if r["resource"] == "rule" and r["matches"] is True
        }
        == {(c["rule_kind"], c["id"]) for c in operation["changes"]}
        and verified["runtime_activation"] in ("verified", "not_verified"),
        "The original review executed, but the stored rules could not be verified.",
    )
    return {
        "state": "stored",
        "request_id": receipt["request_id"],
        "runtime_activation": verified["runtime_activation"],
        "approval_id": review["approval_id"],
        "binding_sha256": review["binding_sha256"],
    }


def advance(api, attempt, *, setup=False, propose=False, approve=False, execute=False, save=None):
    """Read the current stage. Each allowed transition requires an unsent durable intent."""
    try:
        return _advance(api, attempt, setup, propose, approve, execute, save)
    except _Rejected as rejection:
        return {
            "state": "rejected",
            "stage": rejection.stage,
            "reason": rejection.reason,
            "approval_id": attempt["approval_id"],
            "request_id": attempt["sent"][rejection.stage]["request_id"],
        }


def _advance(api, item, setup, propose, approve, execute, save):
    key = item["approval_id"]
    path = "/reviews/" + key
    operation = item["operation"]
    sent = item["sent"]
    require(
        all(type(flag) is bool for flag in (setup, propose, approve, execute))
        and item["intent_sha256"] == _immutable(item)
        and matches("[a-f0-9]{32}", item["request_id"])
        and item["deployment"] == api.config["deployment"]
        and key
        == packages.review_id(packages.owner(item["deployment"]), item["actor"], item["request_id"])
        and operation["kind"] in {"package.apply", "rule.write"}
        and set(operation) == {"kind", "changes"}
        and _validate_changes(operation["changes"]) == set(item["before"]),
        MISMATCH,
    )

    def result(state):
        return {"state": state, "request_id": item["request_id"], "approval_id": key}

    def expired():
        return item["expires_at"] <= time.time() + 5

    if "propose" not in sent:
        if expired():
            return result("expired")
        stop = _check_setup(api, item, setup, save)
        if stop:
            return result(stop)
        if not propose:
            return result("ready")
        request = {
            "operation": operation,
            "reason": REASON,
            "request_id": item["request_id"],
            "expires_at": item["expires_at"],
        }
        _post(api, item, "propose", "/reviews", request, save)
    try:
        row = _detail(api, item, path)
    except packages.ReviewUnavailable:
        return result("unknown")
    if row["state"] == "pending":
        if expired():
            return result("expired")
        if "approve" in sent:
            return result("unknown")
        if not approve or item["can_self_approve"] is not True:
            return result("pending")
        _post(
            api,
            item,
            "approve",
            path + "/decisions",
            {
                "mode": "self_exception",
                "approve": True,
                "reason": REASON,
                "expected_rev": row["rev"],
                "request_id": digest([key, "approve"])[:32],
            },
            save,
        )
        row = _detail(api, item, path)
        if row["state"] == "pending":
            return result("unknown")
    if row["state"] in ("rejected", "withdrawn", "expired"):
        return result(row["state"])
    require(row["state"] == "approved", MISMATCH)
    active = _receipt(api, item, path, row)
    if active:
        return active
    if "execute" in sent:
        return result("unknown")
    if expired():
        return result("expired")
    if not execute:
        return result("approved")
    _post(
        api,
        item,
        "execute",
        path + "/execute",
        {
            "request_id": digest([key, "execute"])[:32],
            "expected_rev": row["rev"],
            "reason": REASON,
        },
        save,
    )
    return _receipt(api, item, path, row) or result("unknown")
