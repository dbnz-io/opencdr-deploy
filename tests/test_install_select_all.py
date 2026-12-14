"""Keyboard-to-scope checks using local discovery fixtures only."""

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from opencdr_deploy import guided_scope, regional_wizard, stackset_deploy, terminal_ui
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy.wizard_draft import Draft

REGIONS = [
    {"region": "us-east-1", "state": "enabled"},
    {"region": "us-west-2", "state": "enabled"},
    {"region": "ap-east-1", "state": "disabled"},
    {"region": "eu-west-1", "state": "unavailable"},
]
MANAGEMENT = "111111111111"
FIRST = "222222222222"
SECOND = "333333333333"
UNIT = "ou-abcd-12345678"
OTHER = "ou-abcd-12345679"


def keyboard(monkeypatch, keys):
    keys = iter(keys)
    monkeypatch.setattr(terminal_ui, "interactive", lambda: True)
    monkeypatch.setattr(
        terminal_ui,
        "sys",
        SimpleNamespace(stdin=SimpleNamespace(fileno=lambda: 10), stdout=terminal_ui.sys.stdout),
    )
    monkeypatch.setattr(terminal_ui, "_keyboard", lambda _: nullcontext())
    monkeypatch.setattr(terminal_ui, "_key", lambda _: next(keys))


def test_select_all_enabled_only_visible_and_adjustable(monkeypatch, capsys):
    keyboard(monkeypatch, ["+", "\r", "+", " ", "\r"])

    def select():
        return regional_wizard._choose_regions(
            REGIONS, "Core", multiple=True, all_enabled=True, default="us-west-2"
        )

    assert select() == ["us-west-2", "us-east-1"]
    assert select() == ["us-east-1"]
    output = capsys.readouterr().out
    assert "+ Select all enabled Regions" in output and "- Clear selection" in output
    assert "ap-east-1" not in output and "eu-west-1" not in output


def test_fleet_remains_single_region(monkeypatch, capsys):
    keyboard(monkeypatch, ["down", "\r"])
    assert regional_wizard._choose_regions(REGIONS, "Fleet Manager deployment Region") == [
        "us-west-2"
    ]
    output = capsys.readouterr().out
    assert "Select all" not in output and "- Clear" not in output


def test_simple_terminal_keeps_all_enabled(monkeypatch):
    monkeypatch.setattr(terminal_ui, "interactive", lambda: False)
    monkeypatch.setattr(wizard, "ask", lambda *_: "all-enabled")
    assert regional_wizard._choose_regions(REGIONS, "Core", multiple=True, all_enabled=True) == [
        "us-east-1",
        "us-west-2",
    ]


def test_multi_account_uses_only_scoped_active_members(monkeypatch, capsys):
    keyboard(monkeypatch, ["+", "\r", "+", "\r"])

    def discovery(**kwargs):
        assert kwargs["organizational_unit_ids"] == [UNIT, OTHER]
        return {
            "state": "partial",
            "accounts": [
                {"account_id": MANAGEMENT, "parent_ou_id": UNIT, "eligibility": "candidate"},
                {"account_id": FIRST, "parent_ou_id": UNIT, "eligibility": "candidate"},
                {"account_id": SECOND, "parent_ou_id": OTHER, "eligibility": "candidate"},
                {"account_id": "444444444444", "parent_ou_id": UNIT, "eligibility": "ineligible"},
                {
                    "account_id": "555555555555",
                    "parent_ou_id": "ou-abcd-99999999",
                    "eligibility": "candidate",
                },
            ],
        }

    monkeypatch.setattr(guided_scope, "discover_enrollment_candidates", discovery)
    accounts, units = guided_scope._targets(
        {"profile": "reader", "account_id": MANAGEMENT},
        object(),
        {UNIT: "Production", OTHER: "QA"},
        False,
        "o-abcdefghij",
        MANAGEMENT,
        "us-east-1",
    )
    assert accounts == [FIRST, SECOND] and units == [UNIT, OTHER]
    output = capsys.readouterr().out
    assert "Select all listed eligible accounts" in output and "Select all listed OUs" in output
    assert "part of the inventory" in output and MANAGEMENT not in output


@pytest.mark.parametrize("token", ["all", "all-eligible"])
def test_saved_all_never_widens_on_resume(tmp_path, monkeypatch, token):
    monkeypatch.setattr(terminal_ui, "interactive", lambda: False)
    replies = iter([token])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(replies))
    options = {MANAGEMENT: "management", FIRST: "first", SECOND: "second"}

    def select():
        return wizard._select_org_targets(
            "members", "AWS accounts", options, stackset_deploy.ACCOUNT, excluded={MANAGEMENT}
        )

    with Draft.open(tmp_path / "registry.json") as draft, wizard.recording(draft):
        assert select() == [FIRST, SECOND]
        assert wizard.saved_answer("members") == f"{FIRST} {SECOND}"
        options["444444444444"] = "new"
        assert select() == [FIRST, SECOND]


def test_all_over_limit_is_never_truncated_or_approved(monkeypatch, capsys):
    monkeypatch.setattr(terminal_ui, "interactive", lambda: False)
    replies = iter(["all", "1 3"])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(replies))
    options = {f"{i:012d}": f"member-{i}" for i in range(101, 152)}
    assert wizard._select_org_targets(
        "members", "AWS accounts", options, stackset_deploy.ACCOUNT
    ) == ["000000000101", "000000000103"]
    assert "Choose up to 50 per plan" in capsys.readouterr().out
