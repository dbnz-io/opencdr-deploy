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


def test_one_header_one_line_per_record_with_full_names_and_no_panels(render):
    other = replace(CORE, name="core-east", region="us-east-1")
    text = render(DATA, CORE, FLEET, other)
    header, data, core, fleet, second, note = text.splitlines()
    assert " ".join(header.split()) == "TYPE AWS ACCOUNT REGION AWS PROFILE STAGE LOCAL STATUS NAME"
    assert "Current AWS state not checked" in note
    assert "hidden-plan-path" not in text and "\x1b" not in text
    assert "─" not in text and "ocdr remove" not in text
    assert fleet.startswith("Fleet ") and "Handoff saved" in fleet
    assert data.startswith("Data ") and "Fleet data only" in data
    assert core.startswith("Core ") and "Activated" in core
    for record, line in ((DATA, data), (CORE, core), (FLEET, fleet), (other, second)):
        for value in (record.account_id, record.region, record.profile, record.stage, record.name):
            assert value in line
        assert line.index(record.name) == header.index("NAME")


def test_retained_data_never_looks_like_an_installed_fleet(render):
    text = render(DATA)
    assert "Fleet Manager" not in text and DATA.name in text
    assert text.splitlines()[1].split()[0] == "Data"


def test_empty_list_has_no_phantom_sections(render):
    text = render()
    assert "No matching local records" in text
    assert "AWS PROFILE" not in text and "Retained data" not in text


def test_filtered_core_view_does_not_infer_a_fleet_count_or_live_status(render):
    text = render(replace(CORE, status="apply attempted; unverified", profile=None))
    assert "Core" in text and "Fleet" not in text
    assert "Unverified" in text and "unknown" in text and "ready" not in text.lower()


@pytest.mark.parametrize("columns", [32, 40, 72])
def test_narrow_layout_preserves_long_identifiers_and_strips_controls(render, monkeypatch, columns):
    monkeypatch.setenv("COLUMNS", str(columns))
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setenv("NO_COLOR", "1")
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
    assert "\x1b[1;36mTYPE" in colored and "\x1b[2mCurrent AWS state" in colored
    monkeypatch.setenv("NO_COLOR", "1")
    plain = render(FLEET, DATA)
    assert "\x1b" not in plain and FLEET.name in plain and DATA.name in plain
    assert max(map(len, plain.splitlines())) <= 80


def test_core_sso_inventory_shows_the_role_without_resolving_credentials(render):
    alias = f"ocdr-sso-{CORE.account_id}-{'a' * 32}-{b'CoreAccess'.hex()}"
    text = render(replace(CORE, profile=alias))
    assert "SSO · CoreAccess" in text and alias not in text
