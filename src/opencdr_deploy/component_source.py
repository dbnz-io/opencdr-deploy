"""Fetch an approved public source revision when no deployment package is available."""

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from . import local_release
from .fleet_api import FleetManagerError
from .guided_install import part_scope
from .guided_release_index import PRODUCTS

# Untagged development revisions only. Stable releases use the reviewed tag list below.
_PINS = {
    "fleet": (
        "d76013b463357f8402947e514c4c4e7bbccf00a1",
        "f46d24f38e95e830737f3c30451681ad0cc3635d26d2e6dfe27107b0f01091a9",
    ),
}

_CORE_BLOCK = (
    "This release lacks the detection activation and IAM observer required by guided Core setup."
)
_FLEET_BLOCK = (
    "This release lacks the Fleet read-only role outputs required by guided installation."
)


@dataclass(frozen=True)
class _Tag:
    commit: str
    snapshot_sha256: str = ""
    blocked: str = ""
    warning: str = ""


_LEGACY_CORE = {
    "v1.3.0": "d5731178379c4bf2ba6054951a3a48449a4ce9c6",
    "v1.2.2": "3a6bd26789bd9480482843b3de79e244eac9a8b1",
    "v1.2.1": "af293908fd981a8b76e04196d307fc7e7374cb78",
    "v1.2.0": "903c5942c5c038d66127e70df2a95ebd0668e011",
    "v1.1.3": "b48a1199b2f4ff0077e0ebe18405a3612653da56",
    "v1.1.2": "46eacb42e8a850cea2e5cc945380b39832700c6a",
    "v1.1.1": "fb24d0efbfce3265f6247974b788f2f8ac4d45dc",
    "v1.1.0": "80d4d9efdd9d253093f35cfa078f7bb596bc676d",
    "v1.0.6": "c62de0b2f092efc77a4bdd31d0bde94739e7c30e",
    "v1.0.5": "05f9a91b3bd4ee5a10f9bd8bf0108b1f3c1b305f",
    "v1.0.4": "852275d3c586653c1cf1f10b6bb239e301f77fba",
    "v1.0.1": "13cc2edd88f62f917a4bfc2148c5da27c956af27",
    "v1.0.0": "378697657dfca1537bd224488b63db6caaf87332",
}

# Review both the public commit and inspect_repository's clean build snapshot.
# Keep incompatible tags visible for diagnostics without authorizing a build.
_TAGS = {
    "core": {
        "v1.3.1": _Tag(
            "82e8db7676f92862a8d938c66e21939a2eb9f879",
            "931801f59ac6bcb4fb94096d312efd7ed2e0fd6be7208017cc6080ab9aa825bc",
            warning=(
                "Standalone notification setup requires a newer Core. "
                "Centralized alerts use Fleet Manager."
            ),
        ),
        **{tag: _Tag(commit, blocked=_CORE_BLOCK) for tag, commit in _LEGACY_CORE.items()},
    },
    "fleet": {
        "v0.2.0": _Tag(
            "371999f5217bebcc656f596ac614da845b289608",
            "e6d639f733145141612972f784af4ac0036ce687258a71eb4aa3280c5125caf5",
            warning=(
                "Hosted Control Plane access uses a separate connection stack after observer "
                "verification. A separate reporting stack can check rollout and drift. "
                "Native StackSet operation reports and centralized alerts need a newer version."
            ),
        ),
        "v0.1.1": _Tag("e139272ec2d789bf050049ec5ff661127aa3b7ac", blocked=_FLEET_BLOCK),
        "v0.1.0": _Tag("c00ada54d69b137e84a83a73810729aee92ea221", blocked=_FLEET_BLOCK),
    },
}


def tagged_releases(part):
    """Return stable tag decisions for the installer picker, newest first."""
    return {
        tag: {"commit": entry.commit, "blocked": entry.blocked, "warning": entry.warning}
        for tag, entry in _TAGS.get(part, {}).items()
    }


def source_pin(part):
    """Return the public commit to show before asking permission to download and build."""
    return _PINS[part][0] if part in _PINS else None


def _git(root, *args):
    # Keep URL rewrites, hooks, checkout filters and credential helpers out of this fetch.
    env = {
        key: os.environ[key]
        for key in ("PATH", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy")
        if key in os.environ
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="https",
    )
    try:
        return subprocess.run(
            [
                "git",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "http.followRedirects=false",
                "-c",
                "http.sslVerify=true",
                *args,
            ],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise FleetManagerError(
            "Could not fetch the pinned source. Check Git and HTTPS access to github.com, "
            "or choose another package source."
        ) from None


def build(part, target):
    """After operator consent, build only the exact snapshot pinned in this CLI."""
    commit = source_pin(part)
    if not commit:
        raise FleetManagerError("No compatible public source is pinned for this component.")
    return _build_pinned(part, target, commit, _PINS[part][1])


def build_tag(part, target, tag, commit):
    """Build an explicitly approved stable source tag after operator review."""
    entry = _TAGS.get(part, {}).get(tag) if isinstance(tag, str) else None
    if entry is None or commit != entry.commit:
        raise FleetManagerError("This stable release tag and commit are outside the reviewed list.")
    if entry.blocked:
        raise FleetManagerError(entry.blocked)
    if not entry.snapshot_sha256:
        raise FleetManagerError("This stable release has no verified source snapshot.")
    return _build_pinned(part, target, entry.commit, entry.snapshot_sha256, tag=tag)


def _build_pinned(part, target, commit, digest, *, tag=None):
    url = f"https://github.com/opencdr-io/{PRODUCTS[part]}.git"
    with TemporaryDirectory(prefix="ocdr-source-") as temporary:
        root = Path(temporary)
        _git(root, "init", "--quiet", "--template=", ".")
        requested = f"refs/tags/{tag}" if tag else commit
        _git(root, "fetch", "--depth=1", "--no-tags", "--no-recurse-submodules", url, requested)
        if _git(root, "rev-parse", "--verify", "FETCH_HEAD^{commit}") != commit.encode():
            raise FleetManagerError("Downloaded commit does not match the pinned source.")
        _git(root, "checkout", "--quiet", "--detach", commit, "--")
        source = local_release.inspect_repository(part, root)
        if source["dirty"] or source["commit"] != commit or source["snapshot_sha256"] != digest:
            raise FleetManagerError("Downloaded build files do not match the pinned source.")
        if tag and source["project_version"] != tag[1:]:
            raise FleetManagerError("The project version does not match the reviewed stable tag.")
        # The local builder snapshots again before executing any component code.
        tag_options = {"release_version": tag[1:]} if tag else {}
        return local_release.build_local_release(
            part, root, expected_snapshot_sha256=digest, **part_scope(target), **tag_options
        )
