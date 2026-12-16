"""Signed publisher to guided wizard integration with fake transport and real OpenSSH."""

import io
import json
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError

import pytest
from test_catalogue_publish import component as component
from test_catalogue_publish import pair as pair
from test_core_console_observer import template as observer_template  # noqa: F401
from test_installer_discovery import TARGET
from test_signed_catalogue import NOW
from test_signed_catalogue import document as document
from test_signed_catalogue import signing as signing

from opencdr_deploy import (
    catalogue_client as client,
)
from opencdr_deploy import (
    catalogue_publish as publisher,
)
from opencdr_deploy import (
    cli,
    component_source,
    guided_releases,
)
from opencdr_deploy import (
    guided_wizard as wizard,
)
from opencdr_deploy import (
    official_releases as official,
)
from opencdr_deploy import (
    signed_catalogue as signed,
)
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.wizard_draft import Draft


def response(raw):
    stream = io.BytesIO(raw if isinstance(raw, bytes) else json.dumps(raw).encode())
    stream.code = 200
    return stream


@pytest.fixture
def github(monkeypatch, tmp_path, signing):
    trust, sign = signing
    root = tmp_path / "private"
    remote = SimpleNamespace(
        root=root, cache=root / client.CACHE, assets={}, requests=[], calls=[], fault=None
    )
    monkeypatch.setattr(signed, "TRUST", trust)
    monkeypatch.setattr(guided_releases, "home_directory", lambda: root)
    monkeypatch.setattr(official, "home_directory", lambda: root)
    monkeypatch.delenv("OCDR_RELEASE_INDEX_URL", raising=False)

    def publish(payload):
        remote.seq = json.loads(payload)["sequence"]
        remote.raw = signed.pack(payload, sign(payload))

    def advance(updates, issued=NOW):
        args = {}
        if hasattr(remote, "raw"):
            baseline = tmp_path / "previous.json"
            baseline.write_bytes(remote.raw)
            args = dict(previous=baseline, trust=trust, renew=not updates)
        payload = publisher.build(updates, issued, **args)
        for part, (directory, tag, _) in updates.items():
            prefix = f"{official.RELEASES}/{signed.PRODUCTS[part]}/releases/download/{tag}"
            for name in ("release.json", "template.json", "runtime.zip"):
                remote.assets[f"{prefix}/{name}"] = (Path(directory) / name).read_bytes()
        publish(payload)

    def metadata(req, timeout):
        remote.calls.append(req.full_url)
        assert 0 < timeout <= 6
        if remote.fault:
            raise remote.fault
        if req.full_url == f"{client.API}/tags/ocdr-catalogue-v1":
            return response(
                dict(
                    id=42,
                    tag_name=client.TAG,
                    prerelease=True,
                    draft=False,
                    url=f"https://api.github.com/repos/{client.REPO}/releases/42",
                )
            )
        assert req.full_url == f"{client.API}/42/assets?per_page=100&page=1"
        return response(
            [
                {
                    "name": f"catalogue-{remote.seq:020d}.json",
                    "state": "uploaded",
                    "browser_download_url": "https://example.invalid/not-used",
                }
            ]
        )

    def asset(req, timeout):
        url = req.full_url
        if url == (
            f"https://github.com/{client.REPO}/releases/download/{client.TAG}/"
            f"catalogue-{remote.seq:020d}.json"
        ):
            return response(remote.raw)
        remote.requests.append(url)
        return response(remote.assets[url])

    remote.publish, remote.advance = publish, advance
    monkeypatch.setattr(client, "open_request", metadata)
    monkeypatch.setattr(official, "_open_asset", asset)
    monkeypatch.setattr(official, "catalogue", lambda: pytest.fail("legacy downgrade"))
    monkeypatch.setattr(component_source, "build_tag", lambda *_: pytest.fail("source build"))
    return remote


def test_initial_pair_and_independent_upgrades_without_cli_edits(github, pair, component, capsys):
    github.advance(pair)
    assert cli.main(["release", "sync", "--official"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first == {
        "source": "signed-official",
        "sequence": 1,
        "expires_at": NOW + signed.LIFETIME,
        "versions": {"core": "1.4.0", "fleet": "0.3.0"},
    }
    assert len(github.requests) == 6
    github.advance({"core": component("core", "1.10.0")}, NOW + 1)
    assert cli.main(["release", "sync", "--official", "--component", "core"]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["versions"] == {"core": "1.10.0"} and second["sequence"] == 2
    assert len(github.requests) == 9
    github.advance({"fleet": component("fleet", "0.4.2")}, NOW + 2)
    latest = official.sync_official()
    assert latest["versions"] == {"core": "1.10.0", "fleet": "0.4.2"}
    assert latest["sequence"] == 3 and len(github.requests) == 12
    assert github.cache.read_bytes() == github.raw
    assert github.cache.stat().st_mode & 0o777 == 0o600


def test_signed_pre_transfer_pins_stay_intact_and_download_only_from_new_owner(
    github, pair, component
):
    github.advance(pair)
    previous = json.loads(signed.unpack(github.raw)[0])
    for entries in previous["releases"].values():
        entries[0]["url"] = entries[0]["url"].replace("/opencdr-io/", "/dbnz-io/")
    github.publish(signed.serialize(previous))
    assert official.sync_official()["versions"] == {"core": "1.4.0", "fleet": "0.3.0"}
    assert github.cache.read_bytes() == github.raw
    github.advance({"core": component("core", "1.10.0")}, NOW + 1)
    assert official.sync_official()["versions"] == {"core": "1.10.0", "fleet": "0.3.0"}
    current = signed.verify(github.cache.read_bytes(), signed.TRUST)
    assert current["releases"]["core"][1:] == previous["releases"]["core"]
    assert current["releases"]["fleet"] == previous["releases"]["fleet"]
    assert current["releases"]["core"][0]["url"].startswith("https://github.com/opencdr-io/")
    assert len(github.requests) == 9
    assert all(url.startswith("https://github.com/opencdr-io/") for url in github.requests)


def test_signed_wizard_defaults_and_saved_install_remains_pinned(
    github, pair, component, tmp_path, monkeypatch, capsys
):
    github.advance(pair)
    monkeypatch.setattr("builtins.input", lambda _: "")
    with Draft.open(tmp_path / "registry") as draft, wizard.recording(draft):
        saved = wizard.release("core", TARGET, stackset=True)
        assert saved[1] == pair["core"][2]
        assert len(github.requests) == 3
        github.advance({"core": component("core", "1.4.1")}, NOW + 1)
        github.calls.clear()
        assert wizard.release("core", TARGET, stackset=True) == saved
        assert not github.calls
    assert wizard.release("core", TARGET, stackset=True)[1] != saved[1]
    assert len(github.requests) == 6
    assert "Latest compatible release · v1.4.1" in capsys.readouterr().out


def test_earlier_version_and_offline_cache(github, pair, component, monkeypatch, capsys):
    github.advance(pair)
    github.advance({"fleet": component("fleet", "0.4.0")}, NOW + 1)
    for offline in (False, True):
        if offline:
            github.fault = TimeoutError()
        answers = iter(["2", "1"])
        monkeypatch.setattr("builtins.input", lambda _, answers=answers: next(answers))
        assert wizard.release("fleet", TARGET)[1] == pair["fleet"][2]
        assert len(github.requests) == 3
    assert "last verified catalogue" in capsys.readouterr().out
    with pytest.raises(FleetManagerError, match="refresh"):
        official.sync_official()
    monkeypatch.setattr(time, "time", lambda: NOW + 1 + signed.LIFETIME)
    with pytest.raises(FleetManagerError, match="expired"):
        client.refresh(github.root, allow_cached=True)


def test_admin_trust_has_precedence_even_on_error(github, monkeypatch):
    monkeypatch.setattr(
        guided_releases, "reviewed_release", lambda *_: ("admin", "a" * 64, "9.2.0")
    )
    assert wizard.release("fleet", TARGET) == ("admin", "a" * 64)

    def invalid(*_):
        raise FleetManagerError("unverified")

    monkeypatch.setattr(guided_releases, "reviewed_release", invalid)
    monkeypatch.setattr(wizard, "choose", lambda *_: "Save and exit")
    with pytest.raises(EOFError):
        wizard.release("fleet", TARGET)
    assert not github.calls and not github.requests


@pytest.mark.parametrize(
    "problem",
    [
        "rollback",
        "rebind",
        "fork",
        "bad signature",
        "sequence",
        "older",
        "expired",
        "missing",
        "wrong time",
    ],
)
def test_rejected_refresh_never_replaces_or_silently_uses_cache(
    github, document, problem, monkeypatch
):
    document["sequence"] = 2
    github.publish(signed.serialize(document))
    client.refresh(github.root)
    saved = github.cache.read_bytes()
    document["sequence"] = 3
    if problem == "rollback":
        document["sequence"] = 1
    if problem == "fork":
        document["sequence"] = 2
        document["expires_at"] -= 1
    if problem == "rebind":
        document["releases"]["core"][1]["manifest_sha256"] = "a" * 64
    if problem == "older":
        document["releases"]["core"].pop(0)
    if problem == "expired":
        monkeypatch.setattr(time, "time", lambda: NOW + signed.LIFETIME)
    if problem == "wrong time":
        document["issued_at"] -= 10
        document["expires_at"] -= 10
    github.publish(signed.serialize(document))
    if problem == "bad signature":
        github.raw = signed.pack(signed.serialize(document), b"wrong")
    if problem == "sequence":
        github.seq += 1
    if problem == "missing":
        github.fault = HTTPError("https://example.invalid", 404, "gone", {}, None)
    with pytest.raises(FleetManagerError):
        client.refresh(github.root, allow_cached=True)
    assert github.cache.read_bytes() == saved
    assert not github.requests


def test_expired_floor_can_renew_but_tampered_cache_and_missing_key_fail(github, pair, monkeypatch):
    github.advance(pair)
    client.refresh(github.root)
    now = NOW + signed.LIFETIME + 1
    monkeypatch.setattr(time, "time", lambda: now)
    github.advance({}, now)
    assert client.refresh(github.root)[0]["sequence"] == 2
    github.cache.write_bytes(b"{}")
    with pytest.raises(FleetManagerError, match="envelope"):
        client.refresh(github.root)
    monkeypatch.setattr(signed, "TRUST", github.root / "missing-key")
    with pytest.raises(FleetManagerError, match="signer"):
        official.sync_official()


def test_signed_download_rejects_changed_runtime_and_rechecks_cache(github, pair):
    github.advance(pair)
    url = next(url for url in github.assets if "/opencdr/" in url and url.endswith("runtime.zip"))
    raw = github.assets[url]
    github.assets[url] += b"tamper"
    with pytest.raises(FleetManagerError, match="digest"):
        official.sync_official(["core"])
    github.assets[url] = raw
    official.sync_official(["core"])
    directory = github.root / "official-releases" / ("core-" + pair["core"][2])
    (directory / "template.json").write_bytes(b"{}")
    with pytest.raises(FleetManagerError, match="digest"):
        official.sync_official(["core"])


def test_github_pagination_and_unknown_assets(monkeypatch):
    rows = [dict(name=f"catalogue-{n:020d}.json", state="uploaded") for n in range(1, 102)]
    url = f"https://api.github.com/repos/{client.REPO}/releases/10"
    pages = [
        dict(id=10, draft=False, prerelease=True, tag_name=client.TAG, url=url),
        rows[:100],
        rows[100:],
    ]
    calls = []

    def request(req, timeout):
        calls.append(req.full_url)
        return response(pages[len(calls) - 1])

    monkeypatch.setattr(client, "open_request", request)
    assert client._head(time.monotonic() + 5) == (101, client.REPO)
    assert calls[-1].endswith("/10/assets?per_page=100&page=2")
    for invalid in (
        rows[0],
        {"name": "unrelated", "state": "uploaded"},
        {"name": rows[-1]["name"], "state": "starter"},
    ):
        calls.clear()
        pages[2] = [invalid]
        with pytest.raises(FleetManagerError):
            client._head(time.monotonic() + 5)


def test_invalid_metadata_or_signature_never_shows_legacy_choices(
    github, pair, monkeypatch, capsys
):
    github.advance(pair)
    github.raw = signed.pack(signed.unpack(github.raw)[0], b"invalid")

    def choose(_, menu, default=None):
        assert default is None
        assert list(menu) == [
            "Build from a local source repository",
            "Use a reviewed release directory",
            "Back",
            "Save and exit",
        ]
        return "Save and exit"

    monkeypatch.setattr(wizard, "choose", choose)
    with pytest.raises(EOFError):
        wizard.release("core", TARGET)
    assert "No official version selected" in capsys.readouterr().out
    assert not github.cache.exists() and not github.requests


def test_expiry_while_picking_release_blocks_download(github, pair, monkeypatch):
    github.advance(pair)

    def choose(_, menu, default=None):
        monkeypatch.setattr(time, "time", lambda: NOW + signed.LIFETIME)
        return "Save and exit" if isinstance(menu, list) else next(iter(menu))

    monkeypatch.setattr(wizard, "choose", choose)
    with pytest.raises(EOFError):
        wizard.release("core", TARGET)
    assert not github.requests


@pytest.mark.parametrize("slug", [client.LEGACY_REPO, client.REPO])
def test_catalogue_uses_fixed_id_and_approved_download_host(monkeypatch, slug):
    def get(url, deadline, *, asset=False):
        if url == f"{client.API}/tags/{client.TAG}":
            return json.dumps(
                dict(
                    id=123,
                    tag_name=client.TAG,
                    prerelease=True,
                    draft=False,
                    url=f"https://api.github.com/repos/{slug}/releases/123",
                )
            ).encode()
        if url == f"{client.API}/123/assets?per_page=100&page=1":
            return json.dumps([dict(name=f"catalogue-{2:020d}.json", state="uploaded")]).encode()
        assert asset
        prefix = f"https://github.com/{slug}/releases/download/{client.TAG}/"
        assert url == f"{prefix}catalogue-{2:020d}.json"
        return b"payload"

    monkeypatch.setattr(client, "_fetch", get)
    assert client._download() == (2, b"payload")


@pytest.mark.parametrize(
    "bad",
    [
        "https://api.github.com/repos/other/ocdr/releases/123",
        "https://api.github.com/repos/dbnz-io/ocdr/releases/123",
        "https://api.github.com/repos/dbnz-io/opencdr-deploy/releases/123",
        "https://api.github.com/repos/opencdr-io/ocdr/releases/999",
        "https://example.org/repos/opencdr-io/ocdr/releases/123",
        "https://api.github.com/repos/opencdr-io/opencdr-deploy/releases/123?x=1",
        None,
    ],
)
def test_catalogue_rejects_unexpected_repository_metadata(monkeypatch, bad):
    def bad_response(url, deadline):
        assert url == f"{client.API}/tags/{client.TAG}"
        return json.dumps(dict(id=123, tag_name=client.TAG, prerelease=True, draft=False, url=bad))

    monkeypatch.setattr(client, "_fetch", bad_response)
    with pytest.raises(FleetManagerError, match="Cannot identify"):
        client._download()
