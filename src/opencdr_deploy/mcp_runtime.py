"""Use an existing compatible MCP, or manage one isolated, user-owned environment."""

import os
import re
import shutil
import site
import stat
import subprocess
import sys
from importlib import metadata
from pathlib import Path

from . import mcp_clients as files
from .fleet_api import FleetManagerError
from .guided_install import require

PACKAGE = "opencdr-mcp>=0.4.1,<0.5"
_MARKER = ".ocdr-managed-runtime"
_UNSAFE = "Cannot verify the private MCP environment. Keep it and check its ownership."


def home():
    return Path.home() / ".config" / "opencdr" / "mcp"


def directory():
    return home() / "runtime"


def interpreter():
    return directory() / "bin" / "python"


def _ownership():
    info = directory().lstat()
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
        _UNSAFE,
    )
    return f"ocdr-mcp-v1 {info.st_dev} {info.st_ino}\n".encode()


def managed():
    files.check_parents(directory())
    try:
        receipt = _ownership()
    except FileNotFoundError:
        return False
    require(files.read_file(directory() / _MARKER) == receipt, _UNSAFE)
    return True


def _supported(version):
    return bool(re.fullmatch(r"0\.[34]\.[0-9]+", version or ""))


def private_version():
    """Read distribution metadata without starting an unverified interpreter."""
    if not managed() or not interpreter().is_file():
        return None
    sites = [str(p) for p in directory().glob("lib/python*/site-packages")]
    return _version(sites)


def _version(sites):
    distributions = list(metadata.distributions(path=sites))
    names = {dist.name.lower().replace("_", "-") for dist in distributions if dist.name}
    require(
        not {"opencdr-deploy", "ocdr"} <= names,
        "This Python environment contains both opencdr-deploy and ocdr. "
        "Use a fresh environment to avoid overlapping CLI files.",
    )
    versions = [
        dist.version
        for dist in distributions
        if dist.name and dist.name.lower().replace("_", "-") == "opencdr-mcp"
    ]
    return versions[0] if len(versions) == 1 and _supported(versions[0]) else None


def shared_version():
    # Clients use python -I, which excludes user-site and PYTHONPATH packages.
    return _version(site.getsitepackages())


def select():
    if managed():
        return interpreter(), private_version()
    version = shared_version()
    if _supported(version):
        return Path(sys.executable), version
    return interpreter(), None


def check(python):
    if python == interpreter():
        version = private_version()
    else:
        require(python == Path(sys.executable), "Python changed. Run ocdr mcp setup to reconnect.")
        version = shared_version()
    require(_supported(version), "MCP is missing or incompatible. Run ocdr install mcp.")
    return version


def _run(command):
    # A Python package installation never needs access to the caller's AWS credentials.
    env = {k: os.environ[k] for k in ("HOME", "PATH", "LANG", "TMPDIR") if k in os.environ}
    try:
        subprocess.run(
            command,
            cwd=directory(),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=300,
            check=True,
        )
    except (subprocess.SubprocessError, OSError):
        raise FleetManagerError(
            "MCP installation failed. Check Python venv support and access to PyPI. "
            "Retry ocdr install mcp or clean up with ocdr remove mcp."
        ) from None


def install():
    """Only install into a private environment created by this wizard."""
    if not managed():
        files.check_parents(directory(), create=True)
        directory().mkdir(mode=0o700)
        files.Change(directory() / _MARKER, None, _ownership()).apply()
    require(managed(), _UNSAFE)
    # venv reuses existing directories. Never overlay a partial legacy install.
    sites = [str(p) for p in directory().glob("lib/python*/site-packages")]
    require(
        not any(
            dist.name and dist.name.lower().replace("_", "-") == "opencdr-deploy"
            for dist in metadata.distributions(path=sites)
        ),
        "The private MCP environment still contains opencdr-deploy. "
        "Review it with ocdr remove mcp --dry-run before setting up a new environment.",
    )
    _run([sys.executable, "-I", "-m", "venv", str(directory())])
    _run(
        [
            str(interpreter()),
            "-I",
            "-m",
            "pip",
            "--isolated",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--index-url",
            "https://pypi.org/simple",
            PACKAGE,
        ]
    )
    return check(interpreter())


def uninstall():
    """Remove only a reviewed private venv, never the ocdr or system interpreter."""
    require(managed() and shutil.rmtree.avoids_symlink_attacks, _UNSAFE)
    shutil.rmtree(directory())
