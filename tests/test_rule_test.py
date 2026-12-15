"""The preview boundary submits a reviewed sample and returns aggregate counts only."""

import json
from unittest.mock import Mock

import pytest

from opencdr_deploy import rule_test
from opencdr_deploy.fleet_api import FleetManagerError

RULE = {"rule_id": "003_root_console_login", "rule_kind": "signal", "rev": 1, "enabled": False}
PRIVATE = "private_event_identifier"
PREVIEW = {
    "valid": True,
    "evaluated": 1,
    "skipped": 0,
    "matches": [{"event_index": 0, "rule_id": RULE["rule_id"], "event_id": PRIVATE}],
    "warnings": [],
    "errors": [],
    "condition_evidence": [{"event_index": 0, "rule_outcome": "match", "event_id": PRIVATE}],
}


def test_builtin_is_synthetic_and_can_test_disabled_rule():
    client = Mock()
    client.request.return_value = (200, PREVIEW)
    sample = rule_test.load_sample()
    assert sample["events"][0]["detail"]["userIdentity"]["type"] == "Root"
    assert sample["events"][0]["account"] == "000000000000"
    assert sample["lists"] == {}
    result = rule_test.evaluate(client, RULE, sample)
    assert result == {"evaluated": 1, "skipped": 0, "matches": 1, "unknown": 0, "warnings": 0}
    client.request.assert_called_once_with("POST", "/rules/evaluate", {"rule": RULE, **sample})
    assert not RULE["enabled"]


@pytest.mark.parametrize("form", ["event", "array", "envelope", "with_lists"])
def test_file_forms_are_converted_to_event_sequence(tmp_path, form):
    path = tmp_path / "sample.json"
    record = {"detail-type": "GuardDuty Finding", "detail": {"value": 400}}
    lists = (
        {"trusted-networks": {"values": ["192.0.2.0/24"], "matcher": "cidr", "version": 4}}
        if form == "with_lists"
        else {}
    )
    value = {
        "event": record,
        "array": [record],
        "envelope": {"events": [record]},
        "with_lists": {"events": [record], "lists": lists},
    }[form]
    path.write_text(json.dumps(value))
    assert rule_test.load_sample(path) == {"events": [record], "lists": lists}


@pytest.mark.parametrize(
    "contents",
    [
        b"",
        b"[]",
        b"[1]",
        b"null",
        b"[{}]",
        b"not json",
        b"\xff",
        b'{"a":NaN}',
        b'{"a":1e600}',
        b'{"duplicate":{"v":1,"v":2}}',
        b'{"events":[{"a":1}],"endpoint":"private"}',
        b'{"events":[{"a":1}],"lists":{"a":{"matcher":"raw"}}}',
        b'{"lists":{"a":[]}}',
        json.dumps([{"event": "example"}] * 501).encode(),
        b" " * (rule_test.MAX_SAMPLE + 1),
    ],
)
def test_bad_samples_are_rejected_locally(tmp_path, contents):
    path = tmp_path / PRIVATE
    path.write_bytes(contents)
    with pytest.raises(FleetManagerError) as caught:
        rule_test.load_sample(path)
    assert PRIVATE not in str(caught.value)


def test_directory_and_symlink_do_not_follow_unreviewed_files(tmp_path):
    path = tmp_path / "alias"
    path.symlink_to(tmp_path)
    for value in (path, tmp_path, tmp_path / "nonexistent"):
        with pytest.raises(FleetManagerError):
            rule_test.load_sample(value)


def test_unknown_or_skipped_is_not_a_verified_negative():
    client = Mock()
    entry = {"event_index": 0, "rule_outcome": "unknown", "reason": PRIVATE}
    client.request.return_value = (
        200,
        {
            **PREVIEW,
            "matches": [],
            "evaluated": 1,
            "skipped": 1,
            "condition_evidence": [entry, entry],
            "warnings": [{"message": PRIVATE}],
        },
    )
    output = rule_test.evaluate(client, RULE, {"events": [{"id": 0}, {"id": 1}]})
    assert output == {"matches": 0, "unknown": 1, "warnings": 1, "skipped": 1, "evaluated": 1}


@pytest.mark.parametrize(
    "patch",
    [
        {"evaluated": True},
        {"evaluated": 0},
        {"skipped": 1},
        {"valid": False},
        {"valid": 1},
        {"errors": [{"message": PRIVATE}]},
        {"matches": [{"rule_id": "wrong", "event_index": 0}]},
        {"matches": [{"rule_id": RULE["rule_id"], "event_index": -1}]},
        {"matches": PREVIEW["matches"] * 2},
        {"condition_evidence": [{"event_index": True}]},
    ],
)
def test_ambiguous_success_cannot_claim_match(patch):
    client = Mock()
    client.request.return_value = (200, {**PREVIEW, **patch})
    with pytest.raises(FleetManagerError) as caught:
        rule_test.evaluate(client, RULE, rule_test.load_sample())
    assert PRIVATE not in str(caught.value)
    client.request.assert_called_once()


def test_never_retries_or_discloses_provider_errors():
    client = Mock()
    client.request.side_effect = OSError(PRIVATE)
    with pytest.raises(FleetManagerError) as caught:
        rule_test.evaluate(client, RULE, rule_test.load_sample())
    assert PRIVATE not in str(caught.value)
    client.request.assert_called_once()


def test_revalidate_mutated_sample_before_submission():
    client = Mock()
    with pytest.raises(FleetManagerError):
        rule_test.evaluate(client, RULE, {**rule_test.load_sample(), "rule": {"rule_id": "wrong"}})
    client.request.assert_not_called()
