from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from opencdr_deploy import fleet_manager, sources
from opencdr_deploy.cli import run
from opencdr_deploy.sources import (
    SourceError,
    install_core_source,
    installed_versions,
    validate_repository_url,
    validate_version,
)


def git(*arguments: str, cwd: Path) -> None:
    subprocess.run(["git", *arguments], cwd=cwd, check=True, capture_output=True, text=True)


def core_repository(tmp_path: Path, tag: str = "v1.2.1") -> Path:
    repository = tmp_path / "upstream"
    repository.mkdir()
    git("init", cwd=repository)
    git("config", "user.email", "tests@example.com", cwd=repository)
    git("config", "user.name", "OpenCDR tests", cwd=repository)
    git("config", "commit.gpgsign", "false", cwd=repository)
    (repository / "scripts").mkdir()
    (repository / "serverless.yml").write_text("service: opencdr\n")
    (repository / "scripts" / "qa.py").write_text("print('ok')\n")
    git("add", ".", cwd=repository)
    git("commit", "-m", "fixture", cwd=repository)
    git("tag", tag, cwd=repository)
    return repository


@pytest.mark.parametrize(
    "before,after",
    [
        ("dbnz-io/opencdr", "opencdr-io/opencdr"),
        ("dbnz-io/opencdr-fleet-manager", "opencdr-io/opencdr-fleet-manager"),
        ("example/opencdr", "example/opencdr"),
        ("dbnz-io/other", "dbnz-io/other"),
    ],
)
def test_managed_source_only_migrates_exact_old_defaults(tmp_path, before, after):
    calls = []
    _, metadata = install_core_source(
        name="sandbox",
        version="v1.4.0",
        repository_url=f"https://github.com/{before}.git",
        root=tmp_path,
        runner=lambda command, **kwargs: calls.append(command),
        dry_run=True,
    )
    assert calls[0][-2] == metadata["repository_url"] == f"https://github.com/{after}.git"


def test_pre_transfer_fleet_receipt_requires_the_same_checkout_commit(tmp_path, monkeypatch):
    config = {"name": "fleet", "source_root": tmp_path, "source_version": "v0.3.0"}
    receipt = tmp_path / "fleet" / "v0.3.0.source.json"
    receipt.parent.mkdir()
    old = {
        "repository_url": "https://github.com/dbnz-io/opencdr-fleet-manager.git",
        "version": "v0.3.0",
        "commit": "a" * 40,
    }
    receipt.write_text(json.dumps(old))

    (receipt.parent / old["version"]).mkdir()
    monkeypatch.setattr(sources, "_verify_checkout", lambda *args: commit)
    commit = old["commit"]
    _, source = fleet_manager._source(config, None, dry_run=True)
    assert source["repository_url"] == "https://github.com/opencdr-io/opencdr-fleet-manager.git"
    assert json.loads(receipt.read_text()) == old
    commit = "b" * 40
    with pytest.raises(fleet_manager.FleetManagerError, match="saved receipt"):
        fleet_manager._source(config, None, dry_run=True)
    old["repository_url"] = "https://github.com/other/opencdr-fleet-manager.git"
    receipt.write_text(json.dumps(old))
    with pytest.raises(fleet_manager.FleetManagerError, match="another repository"):
        fleet_manager._source(config, None, dry_run=True)


@pytest.mark.parametrize("name", ["opencdr", "opencdr-fleet-manager"])
def test_restore_rejects_changed_commit_before_replacing_old_receipt(tmp_path, monkeypatch, name):
    receipt = tmp_path / "sandbox" / "v1.0.0.source.json"
    receipt.parent.mkdir()
    old = {
        "repository_url": f"https://github.com/dbnz-io/{name}.git",
        "version": "v1.0.0",
        "commit": "a" * 40,
    }
    receipt.write_text(json.dumps(old))
    monkeypatch.setattr(sources, "_verify_checkout", lambda *args: "c" * 40)
    with pytest.raises(SourceError, match="saved receipt"):
        install_core_source(
            name="sandbox",
            version=old["version"],
            repository_url=old["repository_url"],
            root=tmp_path,
            runner=lambda *args, **kwargs: None,
        )
    assert json.loads(receipt.read_text()) == old
    assert not (receipt.parent / old["version"]).exists()


def test_managed_source_clones_exact_tag_and_retains_metadata(tmp_path):
    upstream = core_repository(tmp_path)
    root = tmp_path / "managed"

    checkout, metadata = install_core_source(
        name="production",
        version="v1.2.1",
        repository_url=upstream.as_uri(),
        root=root,
        runner=run,
    )

    assert checkout == root / "production" / "v1.2.1"
    assert (checkout / "serverless.yml").is_file()
    assert metadata["version"] == "v1.2.1"
    assert len(metadata["commit"]) == 40
    stored = json.loads((checkout.parent / "v1.2.1.source.json").read_text())
    assert stored["commit"] == metadata["commit"]
    assert (checkout.parent / "v1.2.1.source.json").stat().st_mode & 0o777 == 0o600
    assert installed_versions(root, "production")[0]["version"] == "v1.2.1"

    cached, cached_metadata = install_core_source(
        name="production",
        version="v1.2.1",
        repository_url=upstream.as_uri(),
        root=root,
        runner=run,
    )
    assert cached == checkout
    assert cached_metadata["commit"] == metadata["commit"]


@pytest.mark.parametrize("version", ["main", "1.2.1", "v1", "v1.2.1/other"])
def test_managed_source_requires_version_tags(version):
    with pytest.raises(SourceError, match="immutable tags"):
        validate_version(version)


@pytest.mark.parametrize(
    "url",
    ["http://github.com/opencdr-io/opencdr.git", "https://token@github.com/repo.git", "-x"],
)
def test_managed_source_rejects_unsafe_repository_urls(url):
    with pytest.raises(SourceError):
        validate_repository_url(url)
