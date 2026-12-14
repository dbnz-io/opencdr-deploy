"""Check the terminal presentation independently of inventory discovery and AWS."""

import sys
from dataclasses import replace
from pathlib import Path

import pytest

from opencdr_deploy.installation_inventory import Installation, print_list

FLEET = Installation(
    "fleet",
    "fleet-abcdef123456-111111111111",
    "111111111111",
    "us-east-1",
    "ops-prod",
    "prod",
    "guided",
    "handoff recorded",
    Path("hidden-plan-path"),
)
DATA = replace(
    FLEET,
    name="retained-123456789abc",
    region="us-east-2",
    source="retained",
    status="retained data",
)
CORE = replace(
    FLEET,
    part="core",
    name="core-west",
    region="us-west-2",
    source="stackset",
    status="activation recorded",
)


@pytest.fixture
def render(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "80")

    def show(*records):
        print_list(records)
        return capsys.readouterr().out

    return show


def test_counts_only_installation_records_and_separates_retained_storage(render):
    other = replace(CORE, name="core-east", region="us-east-1")
    text = render(DATA, CORE, FLEET, other)
    assert "Current AWS state has not been checked" in text
    assert "hidden-plan-path" not in text and "\x1b" not in text
    fleet, other_groups = text.split("OpenCDR Core  ·  2 records")
    assert "Fleet Manager  ·  1 record" in fleet
    assert FLEET.name in fleet and DATA.name not in fleet
    assert "Fleet details saved" in fleet and "us-east-2" not in fleet
    core, data = other_groups.split("Retained data  ·  1 record")
    assert CORE.name in core and other.name in core and "Activation recorded" in core
    assert DATA.name in data and "Fleet data only" in data and "us-east-2" in data
    assert "Excluded from installation counts" in data
    for group in (fleet, core, data):
        assert all(label in group for label in ("AWS account", "Region", "AWS profile", "Stage"))
        assert FLEET.account_id in group and FLEET.profile in group
        assert max(map(len, group.splitlines())) <= 80


def test_retained_only_explains_why_there_are_no_installations(render):
    text = render(DATA)
    assert "No installation records" in text and "Fleet Manager" not in text
    assert "Storage kept after Fleet removal" in text and DATA.name in text


def test_empty_list_has_no_phantom_sections(render):
    text = render()
    assert "No matching local records" in text
    assert "AWS profile" not in text and "Retained data" not in text


def test_filtered_core_view_does_not_infer_a_fleet_count_or_live_status(render):
    text = render(replace(CORE, status="apply attempted; unverified", profile=None))
    assert "OpenCDR Core  ·  1 record" in text and "Fleet" not in text
    assert "Unverified" in text and "unknown" in text and "StackSet" in text
    assert "apply attempted" in text and "ready" not in text.lower()


@pytest.mark.parametrize("columns", [32, 40, 72])
def test_narrow_layout_preserves_long_identifiers_and_strips_controls(render, monkeypatch, columns):
    monkeypatch.setenv("COLUMNS", str(columns))
    long_profile = "operations-" + "a" * 100
    unsafe = replace(FLEET, profile=long_profile, stage="prod\x1b[2J\n\x07")
    text = render(unsafe, DATA)
    assert max(map(len, text.splitlines())) <= columns
    assert "\x1b" not in text and "\x07" not in text
    joined = "".join(text.split())
    assert long_profile in joined and FLEET.name in joined and DATA.name in joined


def test_color_hierarchy_respects_no_color(render, monkeypatch):
    monkeypatch.delenv("OCDR_SIMPLE_TERMINAL", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    colored = render(FLEET, DATA)
    assert "\x1b[1;36mFleet Manager" in colored and "\x1b[2mRetained data" in colored
    monkeypatch.setenv("NO_COLOR", "1")
    plain = render(FLEET, DATA)
    assert "\x1b" not in plain and FLEET.name in plain and DATA.name in plain


def test_core_sso_inventory_shows_the_role_without_resolving_credentials(render):
    alias = f"ocdr-sso-{CORE.account_id}-{'a' * 32}-{b'CoreAccess'.hex()}"
    text = render(replace(CORE, profile=alias))
    assert "SSO · CoreAccess" in text and alias not in text
