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
            html_url=f"https://github.com/opencdr-io/opencdr/releases/tag/{tag}",
        )
        | changes
    )


def serve(monkeypatch, payload, status=200):
    def fetch(request, timeout):
        assert (
            request.full_url
            == "https://api.github.com/repos/opencdr-io/opencdr/releases?per_page=100"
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


@pytest.mark.parametrize(
    ("published", "label"),
    [
        (["v1.3.1", "v1.3.0"], "Latest release"),
        (["v1.4.0", "v1.3.1", "v1.3.0"], "Latest compatible release"),
        (None, "Latest listed release"),
    ],
)
@pytest.mark.parametrize("stackset", [False, True])
def test_core_defaults_to_pinned_public_tag(clean, monkeypatch, capsys, published, label, stackset):
    if published is not None:
        serve(monkeypatch, json.dumps([row(tag) for tag in published]).encode())
    monkeypatch.setattr(wizard, "_nearby_repository", lambda *_: pytest.fail("Local discovery"))
    monkeypatch.setattr("builtins.input", lambda _: "")
    result = ("verified", "c" * 64, "1.3.1")
    build, verify = Mock(return_value=result), Mock(return_value=result)
    monkeypatch.setattr(component_source, "build_tag", build)
    monkeypatch.setattr(wizard, "_verify_release", verify)
    with Draft.open(clean / "registry") as draft, wizard.recording(draft):
        assert wizard.release("core", TARGET, stackset=stackset) == result[:2]
        assert wizard.saved_answer("release-source") == "v1.3.1"
    build.assert_called_once_with(
        "core", TARGET, "v1.3.1", "82e8db7676f92862a8d938c66e21939a2eb9f879"
    )
    verify.assert_called_once_with("core", *result[:2], **({"stackset": True} if stackset else {}))
    assert f"{label} · v1.3.1" in " ".join(capsys.readouterr().out.split())


def test_unknown_release_never_grants_build_permission(clean, monkeypatch, capsys):
    monkeypatch.setattr(releases, "published", lambda _: ["v19.0.0", "v1.3.0"])
    monkeypatch.setattr(component_source, "build_tag", lambda *_: pytest.fail("Unverified source"))

    def choose(label, options, default):
        assert not {"v19.0.0", "v1.3.0", releases.OTHER}.intersection(options)
        assert default is None
        return releases.EXIT

    monkeypatch.setattr(wizard, "choose", choose)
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


def test_newest_compatible_version_is_default_without_unusable_choices(clean, monkeypatch, capsys):
    monkeypatch.setattr(releases, "published", lambda _: ["v9.0.0", "v0.2.0", "v0.1.0"])
    monkeypatch.setattr(wizard, "_nearby_repository", lambda _: pytest.fail("Local discovery"))

    def choose(label, options, default):
        assert list(options)[0] == "v0.2.0" and default == "1"
        assert not {"v9.0.0", "v0.1.0", releases.OTHER, releases.NEARBY}.intersection(options)
        return releases.EXIT

    monkeypatch.setattr(wizard, "choose", choose)
    with pytest.raises(EOFError):
        wizard.release("fleet", TARGET)
    assert "v9.0.0" in capsys.readouterr().out


@pytest.mark.parametrize("outcome", ["approve", "back", "decline"])
def test_detected_checkout_gets_its_own_review_without_a_path_prompt(
    clean, monkeypatch, capsys, outcome
):
    from opencdr_deploy import local_release

    checkout = clean / "opencdr-internal"
    checkout.mkdir()
    (checkout / ".git").mkdir()
    (checkout / "pyproject.toml").touch()
    (checkout / "serverless.yml").write_text(
        "service: opencdr\n  managementObserver:\n  DetectionFeedTable:\n"
    )
    monkeypatch.setattr(releases, "published", lambda _: ["v1.3.0", "v1.2.2"])
    source = {
        "repository": str(checkout),
        "commit": "a" * 40,
        "dirty": True,
        "snapshot_sha256": "b" * 64,
    }
    inspect = Mock(return_value=source)
    result = (str(clean / "verified"), "c" * 64, "0.1.0-local.build")
    build = Mock(return_value=result)
    validate = Mock(return_value=result)
    monkeypatch.setattr(local_release, "inspect_repository", inspect)
    monkeypatch.setattr(local_release, "build_local_release", build)
    monkeypatch.setattr(wizard, "_verify_release", validate)
    menus = []

    def choose(label, options, default=None):
        menus.append(options)
        if len(menus) == 1:
            assert default is None
            assert options[releases.NEARBY] == "Review local Core · opencdr-internal"
            assert not {releases.OTHER, "v1.3.0", "v1.2.2"}.intersection(options)
            assert releases.LOCAL in options and releases.DIRECTORY in options
            return releases.NEARBY
        assert not build.called
        assert releases.EXIT in options
        return releases.EXIT

    def answer(label):
        assert label.startswith("Build this local source?")
        assert not build.called
        return {"approve": "yes", "decline": "no", "back": "/back"}[outcome]

    monkeypatch.setattr(wizard, "choose", choose)
    monkeypatch.setattr("builtins.input", answer)
    with Draft.open(clean / "registry") as draft, wizard.recording(draft):
        if outcome == "approve":
            assert wizard.release("core", TARGET, stackset=True) == result[:2]
            build.assert_called_once_with(
                "core", str(checkout), **TARGET, expected_snapshot_sha256="b" * 64
            )
            validate.assert_called_once_with("core", *result[:2], stackset=True)
            assert wizard.saved_answer("repository") == str(checkout)
        else:
            with pytest.raises(EOFError):
                wizard.release("core", TARGET, stackset=True)
            build.assert_not_called()
            if outcome == "back":
                assert releases.NEARBY in menus[1]
                assert wizard.saved_answer("repository") is None
    inspect.assert_called_once_with("core", str(checkout))
    output = capsys.readouterr().out
    assert str(checkout) in output and source["commit"] in output
    assert "No compatible Core release" in output and "v1.3.0" in output
    assert "working-tree changes" in output
