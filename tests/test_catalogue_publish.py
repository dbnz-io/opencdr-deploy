"""Offline publisher checks using synthetic component ZIPs and injected signer results."""

import json
from copy import deepcopy
from pathlib import Path
from zipfile import ZipFile

import pytest
from test_core_console_observer import template as observer_template  # noqa: F401
from test_detection_package_contract import _catalog, _seal
from test_notification_support import package

from opencdr_deploy import artifacts, detection_packages, signed_catalogue
from opencdr_deploy import catalogue_publish as publisher
from opencdr_deploy.fleet_api import FleetManagerError

NOW = 1_800_000_000


@pytest.fixture
def component(tmp_path, request):
    def create(part, version, *, fault=None):
        directory = tmp_path / f"{part}-{version}-{fault}"
        directory.mkdir()
        manifest, template, _ = package(directory, part)
        manifest["version"] = version
        resources = template["Resources"]
        runtime_version = "0.0.0" if fault == "runtime_version" else version
        if part == "core":
            observer = deepcopy(request.getfixturevalue("observer_template"))
            template["Parameters"].update(observer["Parameters"])
            resources.update(observer["Resources"])
            resources["DetectionFeedTable"] = {
                "Type": "AWS::DynamoDB::Table",
                "DeletionPolicy": "Retain",
                "UpdateReplacePolicy": "Delete" if fault == "retention" else "Retain",
            }
            data = _catalog()
            if fault == "catalog":
                data["profiles"][0]["rule_pins"][0]["source_version"] = 99
                _seal(data["profiles"][0])
                _seal(data)
            with ZipFile(directory / "runtime.zip", "a") as archive:
                archive.writestr(detection_packages.ASSET, json.dumps(data))
                if fault != "handler":
                    archive.writestr("src/handlers/detection_packages.py", b"pass")
            pin = artifacts.sha256((directory / "runtime.zip").read_bytes())
            for row in resources.values():
                if row["Type"] == "AWS::Lambda::Function":
                    row["Properties"]["Environment"]["Variables"].update(
                        DETECTION_ACTIVATION_REQUIRED="true",
                        DETECTION_RUNTIME_ID=pin,
                        OPENCDR_CORE_VERSION=runtime_version,
                    )
        else:
            with ZipFile(directory / "runtime.zip", "a") as archive:
                archive.writestr(
                    "opencdr_fleet/__init__.py", f'__version__ = "{runtime_version}"\n'
                )
            template["Parameters"].update(
                PlatformBootstrapRoleArn={}, PlatformExternalId={"NoEcho": True}
            )
            template["Outputs"] = {
                k: {} for k in ("FleetManagerApiUrl", *publisher.FLEET_READ_ROLES)
            }
            if fault == "roles":
                del template["Outputs"]["PollRoleArn"]
        if fault == "different_artifact":
            template["Description"] = "Different reviewed content"
        if fault == "notifications":
            del resources["ApiLambdaFunction"]
        (directory / "template.json").write_text(json.dumps(template))
        manifest["files"] = {
            key: artifacts.sha256((directory / key).read_bytes()) for key in manifest["files"]
        }
        raw = json.dumps(manifest).encode()
        (directory / "release.json").write_bytes(raw)
        return str(directory), "v" + version, artifacts.sha256(raw)

    return create


@pytest.fixture
def pair(component):
    return {"core": component("core", "1.4.0"), "fleet": component("fleet", "0.3.0")}


@pytest.fixture
def history(pair, tmp_path, monkeypatch):
    trust = tmp_path / "allowed-signers"
    prior = tmp_path / "published.json"
    previous = publisher.build(pair, NOW)
    prior.write_bytes(b"approved")
    seen = []

    def verify(raw, key, *, allow_expired):
        seen.append((raw, key, allow_expired))
        if key != trust or raw != b"approved":
            raise FleetManagerError("Signature mismatch")
        return signed_catalogue.parse(previous)

    monkeypatch.setattr(signed_catalogue, "verify", verify)
    return {"previous": prior, "trust": trust}, signed_catalogue.parse(previous), seen


def _args(pair):
    return [
        "--initial",
        "--issued-at",
        str(NOW),
        "--core",
        *pair["core"],
        "--fleet",
        *pair["fleet"],
    ]


def test_initial_cli_emits_exact_canonical_bytes(pair, capsysbinary):
    publisher.main(_args(pair))
    raw = capsysbinary.readouterr().out
    assert raw == publisher.build(dict(reversed(list(pair.items()))), NOW)
    doc = signed_catalogue.parse(raw)
    assert doc["sequence"] == 1 and raw.endswith(b"\n")
    assert doc["issued_at"] == NOW and doc["expires_at"] == NOW + signed_catalogue.LIFETIME
    for part, product in signed_catalogue.PRODUCTS.items():
        _, tag, pin = pair[part]
        assert doc["releases"][part] == [
            {
                "url": f"https://github.com/opencdr-io/{product}/releases/download/{tag}/release.json",
                "manifest_sha256": pin,
            }
        ]


@pytest.mark.parametrize("part,version", [("core", "1.10.0"), ("fleet", "0.10.0")])
def test_single_update_keeps_signed_history_and_other_product(history, component, part, version):
    kwargs, old, seen = history
    update = component(part, version)
    payload = publisher.build({part: update}, NOW + 1, **kwargs)
    assert seen == [(b"approved", kwargs["trust"], True)]
    new = signed_catalogue.parse(payload)
    assert new["sequence"] == 2
    other = "fleet" if part == "core" else "core"
    assert new["releases"][other] == old["releases"][other]
    assert new["releases"][part][1:] == old["releases"][part]
    assert new["releases"][part][0]["manifest_sha256"] == update[-1]


def test_previous_must_be_independently_verified(history):
    kwargs, _, _ = history
    with pytest.raises(FleetManagerError, match="--trust"):
        publisher.build({}, NOW + 1, previous=kwargs["previous"], renew=True)
    kwargs["previous"].write_bytes(b"not approved")
    with pytest.raises(FleetManagerError, match="Signature mismatch"):
        publisher.build({}, NOW + 1, renew=True, **kwargs)


def test_renew_advances_only_expiry_and_sequence(history, pair):
    kwargs, old, _ = history
    now = old["expires_at"] + 500
    doc = signed_catalogue.parse(publisher.build({}, now, renew=True, **kwargs))
    assert doc == {
        **old,
        "sequence": 2,
        "issued_at": now,
        "expires_at": now + signed_catalogue.LIFETIME,
    }
    with pytest.raises(FleetManagerError):
        publisher.build(pair, now, renew=True, **kwargs)
    with pytest.raises(FleetManagerError):
        publisher.build({}, now, **kwargs)
    with pytest.raises(FleetManagerError):
        publisher.build({}, NOW, renew=True, **kwargs)


@pytest.mark.parametrize("version", ["1.4.0", "1.3.1"])
def test_no_overwrite_or_downgrade(history, component, version):
    kwargs, _, _ = history
    release = component("core", version, fault="different_artifact")
    with pytest.raises(FleetManagerError, match="newer core"):
        publisher.build({"core": release}, NOW + 1, **kwargs)


@pytest.mark.parametrize(
    "part,fault",
    [
        ("core", "catalog"),
        ("core", "retention"),
        ("core", "runtime_version"),
        ("fleet", "runtime_version"),
        ("core", "handler"),
        ("fleet", "roles"),
        ("core", "notifications"),
        ("fleet", "notifications"),
    ],
)
def test_incomplete_runtime_rejected_even_with_matching_digest(pair, component, part, fault):
    pair[part] = component(part, "3.0.0", fault=fault)
    with pytest.raises(FleetManagerError):
        publisher.build(pair, NOW)


@pytest.mark.parametrize("bad", ["digest", "product", "version", "prerelease", "partial", "tamper"])
def test_initial_requires_exact_verified_stable_pair(pair, bad):
    directory, tag, pin = pair["core"]
    if bad == "digest":
        pair["core"] = (directory, tag, "0" * 64)
    if bad == "product":
        pair["core"] = pair["fleet"]
    if bad == "version":
        pair["core"] = (directory, "v1.4.1", pin)
    if bad == "prerelease":
        pair["core"] = (directory, "v1.4.0-rc.1", pin)
    if bad == "partial":
        del pair["fleet"]
    if bad == "tamper":
        (Path(directory) / "runtime.zip").write_bytes(b"changed")
    with pytest.raises(FleetManagerError):
        publisher.build(pair, NOW)


def test_core_api_must_exist_even_if_other_capability_checks_pass(pair, monkeypatch):
    monkeypatch.setattr(publisher, "runtime_functions", lambda _: {})
    with pytest.raises(FleetManagerError, match="Core API version"):
        publisher.build(pair, NOW)


def test_verification_binds_recomputed_bytes_to_reviewed_inputs(history, pair, capsysbinary):
    kwargs, _, seen = history
    options = ["--verify", str(kwargs["previous"]), "--trust", str(kwargs["trust"])]
    publisher.main([*_args(pair), *options])
    assert seen == [(b"approved", kwargs["trust"], False)]
    assert not capsysbinary.readouterr().out
    args = _args(pair)
    args[2] = str(NOW + 1)
    with pytest.raises(SystemExit, match="2"):
        publisher.main([*args, *options])
    assert b"differs" in capsysbinary.readouterr().err
    with pytest.raises(SystemExit, match="2"):
        publisher.main([*_args(pair), "--core", *pair["core"]])


def test_pack_uses_only_the_two_supplied_files(tmp_path, monkeypatch, capsysbinary):
    data = tmp_path / "unsigned.json"
    signature = tmp_path / "unsigned.json.sig"
    data.write_bytes(b"bytes\n")
    signature.write_bytes(b"external")

    def pack(payload, sig):
        assert (payload, sig) == (b"bytes\n", b"external")
        return b"envelope\n"

    monkeypatch.setattr(signed_catalogue, "pack", pack)
    args = ["--pack", str(data), str(signature)]
    publisher.main(args)
    assert capsysbinary.readouterr().out == b"envelope\n"
    with pytest.raises(SystemExit, match="2"):
        publisher.main([*args, "--trust", str(tmp_path)])
    signature.write_bytes(b"x" * 8193)
    with pytest.raises(SystemExit, match="2"):
        publisher.main(args)


def test_history_bounds_after_multiple_updates(pair, tmp_path, component, monkeypatch):
    previous = tmp_path / "previous"
    previous.write_bytes(publisher.build(pair, NOW))

    def verified(raw, key, *, allow_expired):
        assert allow_expired and key == tmp_path / "trust"
        return signed_catalogue.parse(raw)

    monkeypatch.setattr(signed_catalogue, "verify", verified)
    pins = [pair["fleet"][-1]]
    for index in range(1, signed_catalogue.HISTORY + 2):
        release = component("fleet", f"0.3.{index}")
        pins.append(release[-1])
        previous.write_bytes(
            publisher.build(
                {"fleet": release}, NOW + index, previous=previous, trust=tmp_path / "trust"
            )
        )
    result = signed_catalogue.parse(previous.read_bytes())
    assert [item["manifest_sha256"] for item in result["releases"]["fleet"]] == list(
        reversed(pins[-signed_catalogue.HISTORY :])
    )


def test_renew_expired_envelope_and_verify_rebuilt_payload(
    pair, tmp_path, monkeypatch, capsysbinary
):
    """Use real envelope bytes with only the OpenSSH process replaced."""
    payload = tmp_path / "payload"
    signature = tmp_path / "signature"
    old = tmp_path / "published"
    new = tmp_path / "next"
    trust = tmp_path / "allowed-signers"
    trust.write_text("ocdr-official ssh-ed25519 AAAA\n")
    trust.chmod(0o600)
    publisher.main(_args(pair))
    approved = {b"first": capsysbinary.readouterr().out}
    old.write_bytes(signed_catalogue.pack(approved[b"first"], b"first"))
    now = NOW + signed_catalogue.LIFETIME + 1
    monkeypatch.setattr(signed_catalogue.time, "time", lambda: now)

    def signer(command, **kwargs):
        assert command[:3] == ["ssh-keygen", "-Y", "verify"]
        assert kwargs["input"] == approved[Path(command[-1]).read_bytes()]

    monkeypatch.setattr(signed_catalogue.subprocess, "run", signer)
    args = ["--previous", str(old), "--trust", str(trust), "--renew", "--issued-at", str(now)]
    publisher.main(args)
    approved[b"next"] = capsysbinary.readouterr().out
    payload.write_bytes(approved[b"next"])
    signature.write_bytes(b"next")
    publisher.main(["--pack", str(payload), str(signature)])
    new.write_bytes(capsysbinary.readouterr().out)
    assert signed_catalogue.unpack(new.read_bytes()) == (approved[b"next"], b"next")
    publisher.main([*args, "--verify", str(new)])
    assert not capsysbinary.readouterr().out
    with pytest.raises(SystemExit, match="2"):
        publisher.main([*args, "--verify", str(old)])
    assert b"expired" in capsysbinary.readouterr().err
