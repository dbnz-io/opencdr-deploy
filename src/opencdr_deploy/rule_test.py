"""Run one Core candidate preview. Never print sample data, match records or service errors."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from .fleet_api import FleetManagerError
from .guided_install import require

MAX_SAMPLE = 1_000_000
INVALID = "Use a UTF-8 JSON event, an array of events, or an object with events and optional lists."
LIMIT = "Use 1 to 500 sample records and a JSON file no larger than 1 MB."
UNCONFIRMED = "Core could not confirm the rule test. Check access, the sample and required lists."


def _example():
    return {
        "source": "aws.signin",
        "detail-type": "AWS Console Sign In via CloudTrail",
        "account": "000000000000",
        "region": "us-east-1",
        "time": "2026-01-01T00:00:00Z",
        "detail": {
            "eventID": "opencdr-synthetic-signin-1",
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "eventTime": "2026-01-01T00:00:00Z",
            "userIdentity": {
                "type": "Root",
                "accountId": "000000000000",
                "arn": "arn:aws:iam::000000000000:root",
            },
            "recipientAccountId": "000000000000",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "192.0.2.10",
            "responseElements": {"ConsoleLogin": "Success"},
        },
    }


def _unique(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs), "Remove duplicate keys from the test file.")
    return row


def _size(value):
    try:
        return len(json.dumps(value, allow_nan=False, separators=(",", ":")).encode())
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise FleetManagerError(INVALID) from None


def _validate(value):
    require(isinstance(value, dict) and set(value) <= {"events", "lists"}, INVALID)
    events, lists = value.get("events"), value.get("lists", {})
    require(isinstance(events, list) and all(isinstance(e, dict) and e for e in events), INVALID)
    require(1 <= len(events) <= 500, LIMIT)
    require(isinstance(lists, dict), INVALID)
    for name, entry in lists.items():
        require(
            isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", name),
            INVALID,
        )
        items = entry
        if isinstance(entry, dict):
            require(
                entry.get("matcher") in ("exact", "cidr") and entry.get("list_id", name) == name,
                INVALID,
            )
            if "version" in entry:
                require(
                    type(entry["version"]) is int and 1 <= entry["version"] <= 9007199254740991,
                    INVALID,
                )
            items = entry.get("values")
        require(
            isinstance(items, list)
            and len(items) <= 10000
            and all(isinstance(v, str) and 0 < len(v) <= 2048 for v in items),
            INVALID,
        )
    sample = {"events": events, "lists": lists}
    require(_size(sample) <= MAX_SAMPLE, LIMIT)
    return sample


def load_sample(path=None):
    """Read a bounded regular file, or use a fictitious root sign-in."""
    if path is None:
        return {"events": [_example()], "lists": {}}
    try:
        try:
            selected = Path(path).expanduser()
        except RuntimeError:
            raise FleetManagerError(INVALID) from None
        fd = os.open(
            selected,
            os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            metadata = os.fstat(fd)
            require(stat.S_ISREG(metadata.st_mode), "Choose a regular JSON sample file.")
            require(metadata.st_size <= MAX_SAMPLE, LIMIT)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_SAMPLE + 1)
        finally:
            os.close(fd)
        require(len(raw) <= MAX_SAMPLE, LIMIT)
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
    except (OSError, TypeError, ValueError, RecursionError, OverflowError):
        raise FleetManagerError(INVALID) from None
    if isinstance(value, list):
        value = {"events": value}
    elif isinstance(value, dict) and "events" not in value and "lists" not in value:
        value = {"events": [value]}
    return _validate(value)


def _index(row, total):
    require(isinstance(row, dict), UNCONFIRMED)
    index = row.get("event_index")
    require(type(index) is int and 0 <= index < total, UNCONFIRMED)
    return index


def _result(response, rule, total):
    require(isinstance(response, dict), UNCONFIRMED)
    if response.get("valid") is False:
        raise FleetManagerError(
            "Core rejected the test. Check the rule and supply its required lists."
        )
    evaluated, skipped = response.get("evaluated"), response.get("skipped")
    matches = response.get("matches")
    evidence = response.get("condition_evidence", [])
    warnings = response.get("warnings", [])
    require(
        response.get("valid") is True
        and response.get("errors", []) == []
        and all(type(count) is int and count >= 0 for count in (evaluated, skipped))
        and evaluated + skipped == total
        and all(isinstance(records, list) for records in (matches, evidence, warnings)),
        UNCONFIRMED,
    )
    hits = {_index(row, total) for row in matches}
    require(
        len(hits) == len(matches) <= evaluated
        and all(row.get("rule_id") == rule["rule_id"] for row in matches),
        UNCONFIRMED,
    )
    unknown = set()
    for row in evidence:
        index = _index(row, total)
        if row.get("rule_outcome") == "unknown":
            unknown.add(index)
    require(len(hits | unknown) <= evaluated, UNCONFIRMED)
    return {
        "evaluated": evaluated,
        "skipped": skipped,
        "matches": len(matches),
        "unknown": len(unknown),
        "warnings": len(warnings),
    }


def evaluate(api, rule, sample):
    """Post only to Core's analysis endpoint. The caller owns selection and consent."""
    require(
        isinstance(rule, dict)
        and rule.get("rule_kind") in ("signal", "correlation")
        and isinstance(rule.get("rule_id"), str)
        and bool(rule["rule_id"]),
        INVALID,
    )
    body = {"rule": rule, **_validate(sample)}
    require(_size(body) <= 2_000_000, "Reduce the sample size to fit Core's 2 MB request limit.")
    try:
        code, response = api.request("POST", "/rules/evaluate", body)
    except Exception:
        raise FleetManagerError(UNCONFIRMED) from None
    require(code == 200 and isinstance(response, dict), UNCONFIRMED)
    if "deployment" in response:
        owner = getattr(api, "config", None)
        require(
            isinstance(owner, dict)
            and isinstance(owner.get("deployment"), dict)
            and response["deployment"] == owner["deployment"],
            UNCONFIRMED,
        )
    return _result(response, rule, len(sample["events"]))
