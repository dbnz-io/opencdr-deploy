"""A public version name alone never authorizes execution of remote code."""

import io
import json
from unittest.mock import Mock

import pytest
from test_installer_discovery import TARGET
from test_installer_discovery import clean as clean

from opencdr_deploy import component_source
from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy import release_choices as releases
from opencdr_deploy.wizard_draft import Draft


def row(tag, **changes):
    return (
        dict(
            tag_name=tag,
            draft=False,
            prerelease=False,
            html_url=f"https://github.com/dbnz-io/opencdr/releases/tag/{tag}",
        )
        | changes
    )


def serve(monkeypatch, payload, status=200):
    def fetch(request, timeout):
        assert (
            request.full_url == "https://api.github.com/repos/dbnz-io/opencdr/releases?per_page=100"
        )
        assert timeout <= 5
        stream = io.BytesIO(payload)
        stream.code = status
        return stream

    monkeypatch.setattr(releases, "open_request", fetch)


def test_published_stable_releases_are_numeric_scoped_and_bounded(monkeypatch):
    serve(
        monkeypatch,
        json.dumps(
            [
                row("v1.3.0"),
                row("v1.10.0"),
                row("v2.0.0-rc.1"),
                row("v3.0.1", draft=True),
                row("v1.5.0", prerelease=True),
                row("bad\x1b[2J"),
                row("v1.3.0"),
            ]
        ).encode(),
    )
    assert releases.published("core") == ["v1.10.0", "v1.3.0"]


@pytest.mark.parametrize(
    "payload",
    [
        b"{}",
        b"[{",
        b"x" * 2_000_001,
        json.dumps([row("v1.2.0", html_url="https://untrusted.invalid/")]).encode(),
    ],
)
def test_invalid_discovery_stays_offline(monkeypatch, payload):
    serve(monkeypatch, payload)
    assert releases.published("core") is None


def test_unknown_release_never_grants_build_permission(clean, monkeypatch, capsys):
    monkeypatch.setattr(releases, "published", lambda _: ["v19.0.0", "v1.3.0"])
    monkeypatch.setattr(component_source, "build_tag", lambda *_: pytest.fail("Unverified source"))
    choices = iter([releases.OTHER, "v1.3.0", releases.EXIT])
    monkeypatch.setattr(wizard, "choose", lambda *_: next(choices))
    with pytest.raises(EOFError):
        wizard.release("core", TARGET)
    out = " ".join(capsys.readouterr().out.split())
    assert "Update ocdr" in out and "detection activation" in out


def test_other_version_pins_exact_commit_and_resumes_without_lookup(clean, monkeypatch):
    infos = {
        tag: dict(commit=char * 40, blocked="", warning="")
        for tag, char in [("v2.0.0", "a"), ("v1.4.0", "b")]
    }
    monkeypatch.setattr(releases, "published", lambda _: list(infos))
    monkeypatch.setattr(component_source, "tagged_releases", lambda _: infos)
    choices = iter([releases.OTHER, "v1.4.0"])
    monkeypatch.setattr(wizard, "choose", lambda *_: next(choices))
    result = (str(clean / "verified"), "c" * 64, "1.4.0")
    build = Mock(return_value=result)
    monkeypatch.setattr(component_source, "build_tag", build)
    monkeypatch.setattr(wizard, "_verify_release", lambda *_: result)
    with Draft.open(clean / "registry") as draft:
        with wizard.recording(draft):
            assert wizard.release("core", TARGET) == result[:2]
            assert wizard.saved_answer("release-source") == "v1.4.0"
        monkeypatch.setattr(releases, "published", lambda _: pytest.fail("Unexpected lookup"))
        with wizard.recording(draft):
            assert wizard.release("core", TARGET) == result[:2]
    build.assert_called_once_with("core", TARGET, "v1.4.0", "b" * 40)


def test_default_cannot_silently_change_to_a_local_checkout(clean, monkeypatch):
    monkeypatch.setattr(releases, "published", lambda _: ["v0.2.0"])
    monkeypatch.setattr(wizard, "_local_release", lambda *_: pytest.fail("Local build"))
    build = Mock(return_value=("verified", "a" * 64, "0.2.0"))
    monkeypatch.setattr(component_source, "build_tag", build)
    monkeypatch.setattr(wizard, "_verify_release", lambda *_: ("bad", "a" * 64, "0.1.0"))
    choices = iter(["v0.2.0", "Save and exit"])
    monkeypatch.setattr(wizard, "choose", lambda *_: next(choices))
    with pytest.raises(EOFError):
        wizard.release("fleet", TARGET)
    assert build.call_count == 1
