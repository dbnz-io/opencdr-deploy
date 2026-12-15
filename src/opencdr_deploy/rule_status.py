"""Read-only package and Core inspection. Raw authored rules never enter public reports."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import urlencode

from botocore.exceptions import BotoCoreError, ClientError

from . import detection_packages as packages
from .detection_activation import digest
from .fleet_api import FleetManagerError
from .guided_install import require
from .notification_api import CHANNELS, LEVELS

KINDS = ("signal", "correlation")
AUTHORED_IGNORE = {"rev", "created_by", "updated_by", "updated_at", "timestamp"}
# Mirrors OpenCDR's opencdr.runtime-document/1, distinct from package content identity.
RUNTIME_IGNORE = {
    "rev",
    "created_by",
    "updated_by",
    "timestamp",
    "expected_rev",
    "release_id",
    "release_version",
    "contract_version",
    "content_fingerprint",
    "source_type",
    "source_commit",
    "catalog_generation",
}
TELEMETRY = {
    "cloudtrail-management-events",
    "cloudtrail-read-management-events",
    "cloudtrail-data-events",
    "cloudtrail-signin-events",
    "guardduty-findings",
}
# A generic CloudTrail sample cannot attest to data, sign-in or read-event delivery.
SAMPLES = {
    "guardduty-findings": "guardduty-findings",
    "cloudtrail-management-events": "cloudtrail-management",
}
INVALID = "Core returned an incomplete rule inventory. Check the deployment and try again."
CHANGED = "Core changed during the rule check. Refresh the original installation."
READ_ERRORS = (
    FleetManagerError,
    BotoCoreError,
    ClientError,
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    RecursionError,
)


def _id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value)


def _flag(doc, name):
    value = doc.get(name, True)
    return value if type(value) is bool else None


def _summary(doc):
    name = doc["rule_id"]
    version = doc.get("version")
    severity = doc.get("severity")
    return {
        "rule_id": name,
        "rule_kind": doc["rule_kind"],
        "title": name.replace("_", " "),
        "version": version
        if type(version) is int
        or (isinstance(version, str) and re.fullmatch(r"v?[0-9]+(?:\.[0-9]+){0,3}", version))
        else None,
        "severity": severity if severity in (*LEVELS, "INFO") else "UNKNOWN",
        "enabled": _flag(doc, "enabled"),
        "notify": _flag(doc, "notify"),
        "response": bool(doc.get("response_module") or doc.get("response_actions")),
        "packages": [],
        "sources": [],
        "known_ingestion_issue": False,
    }


def load_catalog(directory, runtime_sha256):
    """Load the caller's SHA-pinned release directory without fetching any files."""
    try:
        catalog = packages.load_catalog(directory, runtime_sha256)
        catalog_report(catalog)
        return catalog
    except READ_ERRORS + (IndexError,):
        raise FleetManagerError(packages.MISMATCH) from None


def catalog_report(catalog):
    """Project only reviewed metadata, never raw source, conditions or response parameters."""
    try:
        require(
            catalog["schema"] == packages.SCHEMA
            and catalog["sha256"] == digest({k: v for k, v in catalog.items() if k != "sha256"})
            and 0 < len(catalog["profiles"]) <= 16
            and 0 < len(catalog["rules"]) <= 800,
            packages.MISMATCH,
        )
        profiles, rules = {}, {}
        for profile in catalog["profiles"]:
            pid = profile["id"]
            changes = packages.operation(catalog, profile)["changes"]
            require(
                _id(pid)
                and pid not in profiles
                and type(profile["rule_count"]) is int
                and 0 < profile["rule_count"] == len(changes) == len(set(profile["rule_ids"])) <= 50
                and _id(profile["version"])
                and isinstance(profile["title"], str)
                and profile["title"].isprintable()
                and 0 < len(profile["title"]) <= 120,
                packages.MISMATCH,
            )
            requirements = profile.get("telemetry_requirements", [])
            sources = {r["rule_id"]: r for r in requirements}
            require(
                not requirements
                or (len(sources) == len(requirements) and set(sources) == set(profile["rule_ids"])),
                packages.MISMATCH,
            )
            profiles[pid] = {
                "id": pid,
                "title": profile["title"],
                "version": profile["version"],
                "rule_count": len(changes),
                "enabled_rule_count": sum(c["document"]["enabled"] for c in changes),
                "notify_rule_count": sum(c["document"]["notify"] for c in changes),
            }
            for change in changes:
                doc = change["document"]
                name = doc["rule_id"]
                require(_id(name), packages.MISMATCH)
                row = rules.setdefault(name, _summary(doc))
                title = doc.get("name") or doc.get("title") or doc.get("description")
                if isinstance(title, str) and title.isprintable() and len(title) <= 220:
                    row["title"] = title
                requirement = sources.get(name, {})
                telemetry = requirement.get("telemetry", [])
                require(
                    isinstance(telemetry, list) and set(telemetry) <= TELEMETRY, packages.MISMATCH
                )
                row["sources"] = sorted(set(row["sources"]) | set(telemetry))
                row["known_ingestion_issue"] |= bool(requirement.get("known_ingestion_issue"))
                row["packages"].append(pid)
        require(len(rules) == len(catalog["rules"]), packages.MISMATCH)
        return {"packages": list(profiles.values()), "rules": [rules[k] for k in sorted(rules)]}
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        raise FleetManagerError(packages.MISMATCH) from None


def _status(api):
    report = api.verify()
    owner = api.config["deployment"]
    require(
        report.get("deployment") == owner
        and set(owner) == {"account_id", "home_region", "stage"}
        and re.fullmatch("[0-9]{12}", owner["account_id"])
        and _id(owner["home_region"])
        and _id(owner["stage"]),
        "Could not verify the selected Core identity.",
    )
    return report


def _generation(status):
    cfg = status.get("configuration")
    if (
        isinstance(cfg, dict)
        and cfg.get("supported") is True
        and cfg.get("writing") is False
        and _id(cfg.get("generation"))
    ):
        return cfg["generation"]
    return None


def _get(api, path):
    code, data = api.request("GET", path, None)
    require(code == 200 and isinstance(data, dict), INVALID)
    owner = api.config["deployment"]
    require(data.get("deployment", owner) == owner, INVALID)
    return data


def _pages(api):
    rules = {}
    for kind in KINDS:
        params = {"rule_kind": kind, "page_size": 50, "order": "asc"}
        tokens = set()
        for _ in range(100):
            page = _get(api, "/rules?" + urlencode(params))
            items = page.get("items")
            require(
                isinstance(items, list)
                and len(items) <= 50
                and page.get("query", {}).get("rule_kind") == kind,
                INVALID,
            )
            for doc in items:
                require(
                    isinstance(doc, dict)
                    and doc.get("rule_kind") == kind
                    and _id(doc.get("rule_id")),
                    INVALID,
                )
                key = (kind, doc["rule_id"])
                require(key not in rules and "rule_body" not in doc, INVALID)
                rules[key] = doc
            token = page.get("next_token")
            if page.get("has_next") is False and token is None:
                break
            require(
                page.get("has_next") is True
                and isinstance(token, str)
                and 0 < len(token) <= 4096
                and token not in tokens,
                INVALID,
            )
            tokens.add(token)
            params["next_token"] = token
        else:
            raise FleetManagerError(INVALID)
    return [rules[k] for k in sorted(rules)]


def _revision(doc):
    rev = doc.get("rev")
    return rev if type(rev) is int and rev >= 1 else None


def read_rules(api):
    """Private change-planning input, never a CLI report. Native review rechecks revisions."""
    try:
        before = _generation(_status(api))
        require(before is not None, CHANGED)
        docs = _pages(api)
        require(before == _generation(_status(api)), CHANGED)
        require(
            all(
                _revision(doc) is not None
                and _flag(doc, "enabled") is not None
                and _flag(doc, "notify") is not None
                for doc in docs
            ),
            INVALID,
        )
        return docs
    except FleetManagerError:
        raise
    except READ_ERRORS:
        raise FleetManagerError(INVALID) from None


def _timestamp(value):
    if isinstance(value, str) and len(value) <= 40:
        try:
            instant = datetime.fromisoformat(value)
            if instant.tzinfo and instant <= datetime.now(UTC):
                return instant.astimezone(UTC).isoformat()
        except (ValueError, OverflowError):
            pass
    return None


def _rows(data):
    require(data.get("complete") is True and isinstance(data.get("rules"), list), INVALID)
    entries = {}
    for row in data["rules"]:
        key = (row["kind"], row["runtime_id"])
        require(
            key not in entries
            and row["domain"] == "opencdr.runtime-document/1"
            and type(row["enabled"]) is bool,
            INVALID,
        )
        entries[key] = (row["sha256"], row["enabled"])
    return entries


def _runtime(data, owner, docs):
    """Only a current matching cache load counts. This never proves successful detection."""
    ev = data["evidence"]
    gen = data["generation"]
    require(
        _id(gen)
        and ev["schema_version"] == "1.0.0"
        and ev["deployment"] == owner
        and ev["stable"] is True
        and ev["generation"] == gen
        and all(type(d.get("enabled")) is bool for d in docs),
        INVALID,
    )
    expected = {
        (d["rule_kind"], d["rule_id"]): (
            digest({k: v for k, v in d.items() if k not in RUNTIME_IGNORE}),
            d.get("enabled") is True,
        )
        for d in docs
    }
    require(_rows(ev["stored"]) == expected, INVALID)
    states = {}
    for kind in KINDS:
        loaded = ev["evaluators"].get(kind)
        aggregate = data[kind + "_evaluator"]
        states[kind] = "pending"
        if not loaded or loaded.get("current") is not True or loaded.get("generation") != gen:
            continue
        require(
            loaded["scope"] == "one_evaluator_cache_load" and _timestamp(loaded["observed_at"]),
            INVALID,
        )
        actual = _rows(loaded)
        desired = {key: value for key, value in expected.items() if key[0] == kind and value[1]}
        if (
            actual == desired
            and aggregate.get("current") is True
            and aggregate.get("generation") == gen
        ):
            states[kind] = "observed"
        else:
            states[kind] = "unknown"
    state = (
        "observed"
        if set(states.values()) == {"observed"} and data["status"] == "verified"
        else "pending"
    )
    if "unknown" in states.values() or (
        state == "pending" and set(states.values()) == {"observed"}
    ):
        state = "unknown"
    return state, states


def _samples(data, owner):
    ev = data["evidence"]
    require(
        ev["stable"] is True
        and ev["deployment"] == owner
        and ev["schema_version"] == "1.0.0"
        and ev["generation"] == data["generation"],
        INVALID,
    )
    samples = []
    for row in ev["sources"]:
        recorded = _timestamp(row.get("observed_at"))
        if (
            row.get("account_id") == owner["account_id"]
            and row.get("region") == owner["home_region"]
            and row.get("scope") == "latest_processor_invocation_sample"
            and row.get("identity_matches") is True
            and (row.get("outcome") != "parsed" or row.get("missing_fields") == [])
            and row.get("source") in ("guardduty-findings", "cloudtrail-management", "cloudtrail")
            and row.get("outcome") in ("parsed", "failed", "unsupported")
            and recorded
        ):
            samples.append(
                {
                    "source": row["source"],
                    "region": row["region"],
                    "outcome": row["outcome"],
                    "observed_at": recorded,
                }
            )
    samples.sort(key=lambda r: r["observed_at"], reverse=True)
    return samples, ev.get("sources_complete") is True


def _sample_status(row, samples):
    if row["known_ingestion_issue"]:
        return "review"
    required = row["sources"]
    if not required or any(src not in SAMPLES for src in required):
        return "unknown"
    for src in required:
        latest = next((s for s in samples if s["source"] == SAMPLES[src]), None)
        if not latest:
            return "unknown"
        if latest["outcome"] != "parsed":
            return "review"
    return "sampled"


def _notifications(api, status):
    """Never return settings, destination references or legacy webhook targets."""
    inventory = None
    if status.get("capabilities", {}).get("notifications") == "1.0.0":
        inventory = _get(api, "/notifications")
        require(
            inventory.get("deployment") == api.config["deployment"]
            and type(inventory["version"]) is int
            and inventory["version"] == 1
            and type(inventory["revision"]) is int,
            INVALID,
        )
        if inventory["revision"] == 0:
            require(
                inventory["channels"] == []
                and not inventory.get("legacy_channels")
                and inventory["notifications_enabled"] is False,
                INVALID,
            )
            return {"notifications_enabled": False}, {
                "state": "disabled",
                "channels": [],
                "custom_routing": False,
            }
    settings = _get(api, "/settings/global")
    enabled = settings["notifications_enabled"]
    require(type(enabled) is bool and settings.get("setting_id") == "global", INVALID)
    cfg = settings.get("channels", {})
    require(isinstance(cfg, dict) and isinstance(settings.get("routing", {}), dict), INVALID)
    channels = sorted(name for name in CHANNELS if cfg.get(name, {}).get("enabled") is True)
    managed = [name for name in channels if "destination_ref" in cfg[name]]
    for name in managed:
        levels = cfg[name].get("severities")
        require(
            isinstance(levels, list)
            and bool(levels)
            and len(set(levels)) == len(levels)
            and set(levels) <= set(LEVELS)
            and isinstance(cfg[name]["destination_ref"], str)
            and cfg[name]["destination_ref"],
            INVALID,
        )
    if inventory is not None:
        require(
            inventory["revision"] == _revision(settings)
            and inventory["notifications_enabled"] is enabled,
            INVALID,
        )
        rows = inventory["channels"]
        require(
            isinstance(rows, list)
            and len({r["channel"] for r in rows}) == len(rows)
            and all(r["channel"] in CHANNELS and type(r["enabled"]) is bool for r in rows),
            INVALID,
        )
        selected = {r["channel"]: r["severities"] for r in rows if r["enabled"]}
        require(selected == {name: cfg[name]["severities"] for name in managed}, INVALID)
    return settings, {
        "state": "enabled" if enabled else "disabled",
        "channels": channels,
        "custom_routing": bool(settings.get("routing")),
    }


def _fleet_source(doc):
    """Classify one explicit production source. Avoid exposing customer predicates."""
    conditions = doc.get("conditions")
    if (
        doc.get("rule_kind") != "signal"
        or doc.get("evaluation_mode", "production") != "production"
        or not isinstance(conditions, list)
        or doc.get("any_of")
    ):
        return "unknown"
    sources = [c for c in conditions if isinstance(c, dict) and c.get("field") == "source"]
    if len(sources) != 1 or sources[0].get("op") != "equals":
        return "unknown"
    source = sources[0].get("value")
    if not isinstance(source, str) or not source or source != source.strip():
        return "unknown"
    return "guardduty" if source == "guardduty" else "other"


def _policy(doc, settings):
    """A severity and rule can allow an alert without any proof of delivery."""
    if doc.get("enabled") is False:
        return "disabled", []
    if doc.get("notify") is False:
        return "rule-off", []
    if (
        settings is None
        or doc.get("rule_kind") != "signal"
        or doc.get("evaluation_mode", "production") != "production"
        or _flag(doc, "enabled") is not True
        or _flag(doc, "notify") is not True
    ):
        return "unknown", []
    if not settings["notifications_enabled"]:
        return "global-off", []
    severity = doc.get("severity")
    if severity == "INFO":
        severity = "INFORMATIONAL"
    if severity not in LEVELS:
        return "unknown", []
    source = _fleet_source(doc)
    conditional = source == "unknown"
    if source == "guardduty":
        gd = settings.get("guardduty_notify") or {}
        if gd.get("by_service") or gd.get("by_severity_and_service"):
            conditional = True
        elif not gd.get("by_severity", {}).get(severity, gd.get("default", False)):
            return "guardduty-off", []
    channels = {
        name: cfg
        for name, cfg in settings.get("channels", {}).items()
        if name in CHANNELS and cfg.get("enabled") is True
    }
    if not channels:
        return "no-channel", []
    route = settings.get("routing", {}).get(doc.get("severity"))
    if isinstance(route, str):
        route = [route]
    allowed = (
        {
            name.lower().strip()
            for name in route
            if isinstance(name, str) and name.lower().strip() in CHANNELS
        }
        if isinstance(route, list)
        else set()
    )
    matched = []
    for name, cfg in channels.items():
        if allowed and name not in allowed:
            continue
        if "destination_ref" not in cfg:
            conditional = True
        elif severity not in cfg["severities"]:
            continue
        matched.append(name)
    if not matched:
        return "filtered", []
    return ("conditional" if conditional else "eligible"), sorted(matched)


def _content(doc):
    # The native settings API fills in missing values on unary conditions.
    result = {k: v for k, v in doc.items() if k not in AUTHORED_IGNORE}
    if isinstance(result.get("conditions"), list):
        result["conditions"] = [
            {"value": None, **c}
            if isinstance(c, dict) and c.get("op") in ("exists", "not_exists", "wildcard")
            else c
            for c in result["conditions"]
        ]
    return result


def _match(doc, reference, meta, local):
    row = _summary(doc)
    if not reference:
        return {**row, "match": "custom" if local else "unknown"}
    left, right = (_content(d) for d in (doc, reference))
    exact = digest(left) == digest(right)
    if digest({**left, "enabled": right["enabled"], "notify": right["notify"]}) == digest(right):
        row.update({k: meta[k] for k in ("title", "packages", "sources", "known_ingestion_issue")})
    return {**row, "match": "exact" if exact else "changed"}


def inspect_core(api, catalog=None):
    """A report suitable for terminal/JSON display; optional endpoints degrade independently."""
    local = catalog_report(catalog) if catalog else {"packages": [], "rules": []}
    references = {entry["rule_id"]: entry["document"] for entry in (catalog or {}).get("rules", [])}
    metadata = {row["rule_id"]: row for row in local["rules"]}
    before = _status(api)
    owner = before["deployment"]
    warnings = []
    docs = None
    try:
        docs = _pages(api)
    except READ_ERRORS:
        warnings.append("Rule inventory unavailable. Check Core read access.")
    runtime = "unknown"
    states = {}
    samples = []
    try:
        raw = _get(api, "/rules/runtime-status")
        samples, complete = _samples(raw, owner)
        if not complete:
            warnings.append("Source samples are incomplete.")
            samples = []
        if docs is not None:
            runtime, states = _runtime(raw, owner, docs)
            if runtime == "unknown":
                warnings.append("Evaluator content differs from the current rule inventory.")
    except READ_ERRORS:
        warnings.append("Evaluator evidence unavailable or incomplete.")
    settings = None
    notifications = {"state": "unknown", "channels": [], "custom_routing": None}
    try:
        settings, notifications = _notifications(api, before)
    except READ_ERRORS:
        warnings.append("Core alert settings unavailable. Fleet notifications are separate.")
    after = _status(api)
    generation = _generation(before)
    require(owner == after["deployment"] and generation == _generation(after), CHANGED)
    if generation is None:
        warnings.append("A stable configuration revision could not be verified.")
        runtime, states = "unknown", {}
        settings = None
        samples = []
        notifications = {"state": "unknown", "channels": [], "custom_routing": None}
    rows = []
    for doc in docs or []:
        kind = doc["rule_kind"]
        name = doc["rule_id"]
        reference = references.get(name) if kind == "signal" else None
        row = _match(doc, reference, metadata.get(name), bool(catalog))
        try:
            notification, channels = _policy(doc, settings)
        except READ_ERRORS:
            notification, channels = "unknown", []
        evaluator = states.get(kind, "unknown") if row["enabled"] is True else "unknown"
        row.update(
            rev=_revision(doc),
            fleet_source=_fleet_source(doc),
            evaluator="disabled" if row["enabled"] is False else evaluator,
            source_status=_sample_status(row, samples),
            notification=notification,
            channels=channels,
        )
        rows.append(row)
    for summary, profile in zip(
        local["packages"], (catalog or {}).get("profiles", []), strict=True
    ):
        summary["state"] = "unknown"
        if docs is not None and generation:
            summary["state"] = "available" if not docs else "conflict"
            if len(rows) == profile["rule_count"] and all(
                row["match"] == "exact" and summary["id"] in row["packages"] for row in rows
            ):
                summary["state"] = "stored"
    return {
        "deployment": owner,
        "generation": generation,
        "inventory_state": "read" if docs is not None else "unavailable",
        "runtime": runtime,
        "packages": local["packages"],
        "rules": rows,
        "notifications": notifications,
        "sources": samples,
        "warnings": warnings,
    }
