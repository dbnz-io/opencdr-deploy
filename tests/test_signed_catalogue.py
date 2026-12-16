"""Offline compatibility, authenticity and freshness checks for the official release list."""

import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from opencdr_deploy import signed_catalogue as index
from opencdr_deploy.fleet_api import FleetManagerError

NOW = 1_800_000_000
NAMESPACE = "ocdr-catalogue-v1"


def entry(product, tag):
    url = f"https://github.com/opencdr-io/{product}/releases/download/{tag}/release.json"
    return {"url": url, "manifest_sha256": hashlib.sha256(url.encode()).hexdigest()}


@pytest.fixture
def document():
    return {
        "schema": "opencdr.official-catalogue/v1",
        "installer_contract": "guided-install/1",
        "sequence": 1,
        "issued_at": NOW,
        "expires_at": NOW + 90 * 86400,
        "releases": {
            "core": [entry("opencdr", "v1.10.0"), entry("opencdr", "v1.9.9")],
            "fleet": [entry("opencdr-fleet-manager", "v0.3.0")],
        },
    }


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def test_roundtrip_numeric_order_and_bounds(document):
    document["sequence"] = 10**20 - 1
    document["releases"]["fleet"] = [
        entry("opencdr-fleet-manager", f"v0.3.{n}") for n in reversed(range(20))
    ]
    payload = canonical(document)
    assert index.serialize(document) == payload
    assert index.parse(payload) == document
    document["releases"]["fleet"].append(entry("opencdr-fleet-manager", "v0.2.0"))
    with pytest.raises(FleetManagerError):
        index.parse(canonical(document))


@pytest.mark.parametrize(
    "changes",
    [
        {"schema": "opencdr.release-set/v1"},
        {"installer_contract": "guided-install/2"},
        {"sequence": True},
        {"sequence": 1.0},
        {"sequence": 0},
        {"sequence": -1},
        {"sequence": 10**20},
        {"expires_at": NOW},
        {"expires_at": NOW - 1},
        {"expires_at": NOW + 90 * 86400 + 1},
        {"issued_at": float(NOW)},
        {"expires_at": str(NOW + 100)},
        {"signature": "not part of the payload"},
        {"releases": []},
    ],
)
def test_strict_document_and_lifetime(document, changes):
    with pytest.raises(FleetManagerError):
        index.parse(canonical({**document, **changes}))


def test_requires_exact_canonical_bytes(document):
    payload = canonical(document)
    for malformed in (
        payload[:-1],
        payload + b"\n",
        b"\xef\xbb\xbf" + payload,
        b'{"sequence":1,' + payload[1:],
        (json.dumps(document, sort_keys=True) + "\n").encode(),
        (json.dumps(document, separators=(",", ":")) + "\n").encode(),
        b"null\n",
        b"\xff",
    ):
        with pytest.raises(FleetManagerError):
            index.parse(malformed)


def test_both_products_and_only_verified_history_shapes(document):
    releases = document["releases"]
    first, second = releases["core"]
    for invalid in (
        {"core": [first]},
        {**releases, "other": [first]},
        {**releases, "core": []},
        {**releases, "core": first},
        {**releases, "core": [second, first]},
        {**releases, "core": [first, {**first, "manifest_sha256": "a" * 64}]},
        {**releases, "core": [first, {**second, "manifest_sha256": first["manifest_sha256"]}]},
        {**releases, "fleet": [entry("opencdr", "v2.0.0")]},
        {
            **releases,
            "fleet": [{**releases["fleet"][0], "manifest_sha256": first["manifest_sha256"]}],
        },
    ):
        with pytest.raises(FleetManagerError):
            index.parse(canonical({**document, "releases": invalid}))


@pytest.mark.parametrize(
    "change",
    [
        {"url": "http://github.com/opencdr-io/opencdr/releases/download/v1.10.0/release.json"},
        {"url": "https://github.com/other/opencdr/releases/download/v1.10.0/release.json"},
        {"url": entry("opencdr", "v1.10.0")["url"] + "?download=1"},
        {"url": entry("opencdr", "v1.10.0")["url"] + "#fragment"},
        {"url": entry("opencdr", "v1.10.0-rc1")["url"]},
        {"url": entry("opencdr", "v1.010.0")["url"]},
        {"url": entry("opencdr", "v1.10")["url"]},
        {"url": entry("opencdr", "latest")["url"]},
        {"manifest_sha256": "A" * 64},
        {"manifest_sha256": "a" * 63},
        {"manifest_sha256": None},
        {"trusted": True},
    ],
)
def test_release_must_use_exact_product_tag_and_digest(document, change):
    document["releases"]["core"][0].update(change)
    with pytest.raises(FleetManagerError):
        index.parse(canonical(document))


@pytest.fixture
def signing(tmp_path, monkeypatch):
    if not shutil.which("ssh-keygen"):
        pytest.skip("OpenSSH release signer required")
    monkeypatch.setattr(time, "time", lambda: NOW)
    # Do not retain even the synthetic private key in pytest's session cache.
    with tempfile.TemporaryDirectory(dir=tmp_path) as scratch:
        key = Path(scratch) / "ephemeral"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
            check=True,
            timeout=10,
        )
        trust = tmp_path / "allowed-signers"
        trust.write_text("ocdr-official " + key.with_suffix(".pub").read_text())
        trust.chmod(0o600)

        def sign(payload, namespace=NAMESPACE):
            return subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace],
                input=payload,
                capture_output=True,
                check=True,
                timeout=10,
            ).stdout

        yield trust, sign


def test_only_exact_authenticated_payload_is_accepted(document, signing):
    trust, sign = signing
    payload = canonical(document)
    signature = sign(payload)
    envelope = index.pack(payload, signature)
    assert index.unpack(envelope) == (payload, signature)
    assert index.verify(envelope, trust) == document
    trust.write_text(trust.read_text().removesuffix(" test\n") + "\n")
    assert index.verify(envelope, trust) == document
    for invalid in (
        index.pack(canonical({**document, "sequence": 2}), signature),
        index.pack(payload, sign(payload, "opencdr-release-index")),
        envelope[:-8],
        b"{}",
    ):
        with pytest.raises(FleetManagerError):
            index.verify(invalid, trust, allow_expired=True)


def test_wrong_key_or_principal_cannot_authorize_an_update(document, signing):
    trust, sign = signing
    payload = canonical(document)
    envelope = index.pack(payload, sign(payload))
    line = trust.read_text()
    principal, kind, data, _ = line.split()
    for invalid in (
        line.replace(principal, "opencdr-release"),
        line.replace(principal, "*"),
        line.replace(kind, "ssh-rsa"),
        line.replace(data, data[:-1] + ("A" if data[-1] != "A" else "B")),
        line + line,
    ):
        trust.write_text(invalid)
        with pytest.raises(FleetManagerError):
            index.verify(envelope, trust)


def test_validity_window_applies_to_signed_bytes(document, signing):
    trust, sign = signing

    def signed(**changes):
        payload = canonical({**document, **changes})
        return index.pack(payload, sign(payload))

    assert index.verify(signed(issued_at=NOW + 300), trust)["sequence"] == 1
    with pytest.raises(FleetManagerError):
        index.verify(signed(issued_at=NOW + 301), trust, allow_expired=True)
    expired = signed(issued_at=NOW - 100, expires_at=NOW)
    with pytest.raises(FleetManagerError):
        index.verify(expired, trust)
    assert index.verify(expired, trust, allow_expired=True)["expires_at"] == NOW


def test_signer_file_must_be_regular_and_protected(document, signing):
    trust, sign = signing
    payload = canonical(document)
    envelope = index.pack(payload, sign(payload))
    link = trust.with_name("symlink")
    link.symlink_to(trust)
    with pytest.raises(FleetManagerError):
        index.verify(envelope, link)
    trust.chmod(0o666)
    with pytest.raises(FleetManagerError):
        index.verify(envelope, trust)


def test_envelope_encoding_and_bounds(document):
    payload = canonical(document)
    envelope = index.pack(payload, b"sig")
    raw = json.loads(envelope)
    for invalid in (
        envelope + b" ",
        b'{"payload":"duplicate",' + envelope[1:],
        b" " * 65537,
        canonical({**raw, "payload": "@@impossible@@"}),
        canonical({**raw, "payload": base64.b64encode(b"x" * 32769).decode()}),
        canonical({**raw, "signature": None}),
        canonical({**raw, "signature": ""}),
        canonical({**raw, "signature": base64.b64encode(b"x" * 8193).decode()}),
        canonical({**raw, "signer": "untrusted"}),
    ):
        with pytest.raises(FleetManagerError):
            index.unpack(invalid)
    for invalid in (b"", b"x" * 8193):
        with pytest.raises(FleetManagerError):
            index.pack(payload, invalid)


def test_authenticated_but_noncanonical_document_is_rejected(document, signing):
    trust, sign = signing
    payload = canonical(document) + b" "
    envelope = canonical(
        {
            "payload": base64.b64encode(payload).decode(),
            "signature": base64.b64encode(sign(payload)).decode(),
        }
    )
    with pytest.raises(FleetManagerError):
        index.verify(envelope, trust)
