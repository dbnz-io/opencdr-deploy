"""CI transport for signed releases. The isolated signing runner needs only stdlib."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

REPO = "opencdr-io/ocdr"
LEGACY_REPO = "opencdr-io/opencdr-deploy"
OWNER_ID = "366256653"
REPO_ID = "1436057056"
TAG = "ocdr-catalogue-v1"
TRUST = Path("src/opencdr_deploy/data/official-allowed-signers")
PRODUCTS = {"core": "opencdr", "fleet": "opencdr-fleet-manager"}
VERSION = re.compile(r"v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
DIGEST = re.compile("[a-f0-9]{64}")
ASSET = re.compile(r"catalogue-([0-9]{20})\.json")
FILES = {"release.json", "template.json", "runtime.zip"}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def repository():
    name = os.environ.get("GITHUB_REPOSITORY")
    require(
        name in {REPO, LEGACY_REPO}
        and os.environ.get("GITHUB_REPOSITORY_OWNER_ID") == OWNER_ID
        and os.environ.get("GITHUB_REPOSITORY_ID") == REPO_ID,
        "Run catalogue publication in the original ocdr repository.",
    )
    return name


def gh(*args):
    return subprocess.check_output(["gh", *args], timeout=120)


def pages(path):
    result = json.loads(gh("api", "--paginate", "--slurp", path + "?per_page=100"))
    require(
        isinstance(result, list) and result and all(isinstance(p, list) for p in result),
        "Invalid release listing.",
    )
    return (item for page in result for item in page)


def head():
    path = f"repos/{repository()}/releases"
    release = json.loads(gh("api", f"{path}/tags/{TAG}"))
    rid = release["id"]
    require(
        release["tag_name"] == TAG
        and release["prerelease"] is True
        and release["draft"] is False
        and type(rid) is int
        and rid > 0,
        "Expected the reserved published catalogue prerelease.",
    )
    entries = {}
    for asset in pages(f"{path}/{rid}/assets"):
        match = ASSET.fullmatch(asset["name"])
        require(match and asset["state"] == "uploaded", "Unexpected or unfinished catalogue asset.")
        number = int(match[1])
        require(number > 0 and number not in entries, "Invalid catalogue sequence.")
        entries[number] = asset
    if not entries:
        return f"{rid}:0", 0, b""
    number = max(entries)
    item = entries[number]
    require(type(item["id"]) is int and 0 < item["size"] <= 65536, "Invalid catalogue asset.")
    raw = gh("api", "-H", "Accept: application/octet-stream", f"{path}/assets/{item['id']}")
    require(len(raw) == item["size"], "Incomplete catalogue asset.")
    return f"{rid}:{number}:{hashlib.sha256(raw).hexdigest()}", number, raw


def version(tag):
    return tuple(map(int, tag[1:].split(".")))


def latest(product):
    """Discover candidates only. Fetch and verify all three files before review."""
    choices = {}
    for release in pages(f"repos/opencdr-io/{product}/releases"):
        tag = release["tag_name"]
        if release["draft"] is not False or release["prerelease"] is not False:
            continue
        if not VERSION.fullmatch(tag):
            continue
        assets = {a["name"]: a for a in release["assets"] if a["state"] == "uploaded"}
        if not assets.keys() >= FILES:
            continue
        choices[version(tag)] = tag, assets["release.json"].get("digest")
    if not choices:
        return None
    tag, digest = choices[max(choices)]
    require(
        re.fullmatch("sha256:[0-9a-f]{64}", digest or ""),
        "GitHub manifest digest missing. Review the digest and run a manual update.",
    )
    return tag, digest[7:]


def recheck(payload, sequence, *, baseline):
    """Check both approved manifest pins again before signing or appending."""
    data = json.loads(payload)
    require(data["sequence"] == sequence + 1, "Candidate sequence changed.")
    for part, product in PRODUCTS.items():
        top = data["releases"][part][0]
        tag = top["url"].split("/")[-2]
        path = f"{product}/releases/download/{tag}/release.json"
        if top["url"] == f"https://github.com/dbnz-io/{path}" and baseline:
            # Review verifies this envelope. The isolated signing step checks
            # its exact hash against BASELINE before reusing any historical pin.
            previous = json.loads(base64.b64decode(json.loads(baseline)["payload"], validate=True))
            require(
                previous["sequence"] == sequence and previous["releases"][part][0] == top,
                "Legacy URL must match the prior signed release.",
            )
        else:
            require(top["url"] == f"https://github.com/opencdr-io/{path}", "Invalid release URL.")
        require(VERSION.fullmatch(tag), "Invalid release URL.")
        path = f"repos/opencdr-io/{product}/releases"
        release = json.loads(gh("api", f"{path}/tags/{tag}"))
        assets = {a["name"]: a for a in release["assets"] if a["state"] == "uploaded"}
        require(
            release["tag_name"] == tag
            and release["draft"] is False
            and release["prerelease"] is False
            and assets.keys() >= FILES,
            "Component release incomplete or unpublished.",
        )
        manifest = assets["release.json"]
        require(
            type(manifest["id"]) is int and 0 < manifest["size"] <= 64000,
            "Invalid component manifest.",
        )
        raw = gh("api", "-H", "Accept: application/octet-stream", f"{path}/assets/{manifest['id']}")
        require(
            hashlib.sha256(raw).hexdigest() == top["manifest_sha256"],
            "Component manifest changed. Request a new review.",
        )
        pins = json.loads(raw)["files"]
        for name in ("template.json", "runtime.zip"):
            digest = assets[name].get("digest")
            require(
                digest is None or digest == "sha256:" + pins[name],
                "Component asset changed. Request a new review.",
            )


def select(inputs, previous, issued, scheduled):
    mode = "discover" if scheduled else inputs["mode"]
    require(mode in {"bootstrap", "discover", "renew", "update"}, "Invalid promotion mode.")
    require(
        (mode == "bootstrap") == (previous is None),
        "Only an explicit initial bootstrap may start an empty catalogue.",
    )
    updates = {}
    for part, product in PRODUCTS.items():
        tag = inputs.get(part + "_tag", "")
        pin = inputs.get(part + "_sha256", "")
        if tag or pin:
            require(
                mode in {"bootstrap", "update"}
                and VERSION.fullmatch(tag)
                and DIGEST.fullmatch(pin),
                "Provide both a stable tag and a reviewed digest.",
            )
            updates[part] = tag, pin
        elif mode == "discover" and (found := latest(product)):
            current = previous["releases"][part][0]
            old_tag = current["url"].split("/")[-2]
            if found[0] == old_tag:
                require(found[1] == current["manifest_sha256"], "Published manifest changed.")
            elif version(found[0]) > version(old_tag):
                updates[part] = found
    if mode == "bootstrap":
        require(updates.keys() == PRODUCTS.keys(), "Bootstrap requires both approved releases.")
    if mode == "update":
        require(updates, "Specify at least one tested release.")
    renew = mode == "renew" or (
        mode == "discover"
        and not updates
        and previous["expires_at"] - issued <= 30 * 86400
        and datetime.fromtimestamp(issued, UTC).weekday() == 0
    )
    return updates, renew


def build(*args):
    return subprocess.check_output(
        [sys.executable, "-m", "opencdr_deploy.catalogue_publish", *args], timeout=120
    )


def prepare(work, raw, sequence, issued):
    from opencdr_deploy import official_releases, signed_catalogue

    previous = signed_catalogue.verify(raw, TRUST, allow_expired=True) if raw else None
    require(
        (previous["sequence"] if previous else 0) == sequence,
        "Catalogue sequence and asset name disagree.",
    )
    updates, renew = select(
        json.loads(os.getenv("CATALOGUE_INPUTS") or "{}") or {},
        previous,
        issued,
        os.environ["GITHUB_EVENT_NAME"] == "schedule",
    )
    if not (updates or renew):
        return None
    args = ["--issued-at", str(issued), "--trust", str(TRUST)]
    if previous:
        path = work / "previous.json"
        path.write_bytes(raw)
        args.extend(["--previous", str(path)])
        # Renewal or a single-product update still endorses the complete active pair.
        for part in PRODUCTS.keys() - updates.keys():
            official_releases.fetch_component(
                part, previous["releases"][part][0], root=work, signed=True
            )
    else:
        args.append("--initial")
    if renew:
        args.append("--renew")
    for part, (tag, pin) in updates.items():
        entry = {
            "url": f"https://github.com/opencdr-io/{PRODUCTS[part]}/releases/download/{tag}/release.json",
            "manifest_sha256": pin,
        }
        directory, _, _ = official_releases.fetch_component(part, entry, root=work)
        args.extend([f"--{part}", directory, tag, pin])
    payload = build(*args)
    recheck(payload, sequence, baseline=raw)
    return args, payload


def review(baseline, issued, payload):
    data = json.loads(payload)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as stream:
        print(f"### Proposed catalogue {data['sequence']}", file=stream)
        print("Check installation, upgrade and live test evidence before approval.", file=stream)
        for part in PRODUCTS:
            top = data["releases"][part][0]
            tag = top["url"].split("/")[-2]
            print(f"- {part} {tag} · release.json SHA-256 {top['manifest_sha256']}", file=stream)
        print(f"\nPrior release and asset · {baseline}", file=stream)
        print(f"\nUnsigned payload SHA-256 · {hashlib.sha256(payload).hexdigest()}", file=stream)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
        print(f"baseline={baseline}", file=stream)
        print(f"issued={issued}", file=stream)
        print("payload=" + base64.b64encode(payload).decode(), file=stream)


def unchanged(baseline):
    require(baseline == os.environ["BASELINE"], "Catalogue changed. Review a fresh candidate.")


def publish(work, args, payload, sequence):
    raw = work / "payload"
    signature = work / "payload.sig"
    raw.write_bytes(payload)
    signature.write_bytes(base64.b64decode(os.environ["SIGNATURE"], validate=True))
    envelope = work / f"catalogue-{sequence:020d}.json"
    envelope.write_bytes(build("--pack", raw, signature))
    build(*args, "--verify", envelope)
    unchanged(head()[0])
    # Unique next sequence, no overwrite. A racing writer gets a duplicate-name error.
    gh("release", "upload", TAG, str(envelope), "--repo", repository())
    _, current, uploaded = head()
    require(
        current == sequence and uploaded == envelope.read_bytes(),
        "Cannot confirm publication. Review the original release before retrying.",
    )


def main(action):
    scheduled = os.environ["GITHUB_EVENT_NAME"] == "schedule"
    if scheduled and action == "plan" and not TRUST.exists():
        print("Waiting for the reviewed public signer.")
        return
    require(TRUST.is_file() and not TRUST.is_symlink(), "Provision the official signer first.")
    baseline, sequence, raw = head()
    temp = Path(os.environ["RUNNER_TEMP"])
    if action != "plan":
        unchanged(baseline)
        approved = base64.b64decode(os.environ["PAYLOAD"], validate=True)
        if action == "check":
            recheck(approved, sequence, baseline=raw)
            (temp / "catalogue-payload").write_bytes(approved)
            return
    if scheduled and action == "plan" and not raw:
        print("Waiting for a manually approved bootstrap.")
        return
    work = temp / "catalogue"
    work.mkdir(mode=0o700)
    issued = int(time.time()) if action == "plan" else int(os.environ["ISSUED"])
    candidate = prepare(work, raw, sequence, issued)
    if action == "plan":
        if candidate:
            review(baseline, issued, candidate[1])
        else:
            print("No new eligible pair or renewal due.")
        return
    require(
        action == "publish" and candidate and candidate[1] == approved,
        "Candidate changed. Review a fresh candidate.",
    )
    publish(work, *candidate, sequence + 1)


if __name__ == "__main__":
    main(sys.argv[1])
