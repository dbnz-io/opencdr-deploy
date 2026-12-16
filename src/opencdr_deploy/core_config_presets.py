"""Portable, data-only Core settings. No credentials, deployment targets or AWS actions."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import yaml

from . import core_config as config
from .fleet_api import FleetManagerError
from .guided_install import require

SCHEMA = "opencdr.core-settings/v1"
_MAX = 16384
_BAD = "Use a Core settings preset exported by ocdr. Check its fields and version."


class _Loader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        require(not self.check_event(yaml.AliasEvent), _BAD)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        require(len(result) == len(node.value) and all(isinstance(k, str) for k in result), _BAD)
        return result


def _read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= _MAX, _BAD)
        raw = f.read(_MAX + 1)
        require(len(raw) <= _MAX, _BAD)
        return raw


def load(path):
    try:
        raw = _read(Path(path).expanduser())
        doc = yaml.load(raw.decode(), Loader=_Loader)  # noqa: S506
        require(
            type(doc) is dict and set(doc) == {"schema", "settings"} and doc["schema"] == SCHEMA,
            _BAD,
        )
        return config.validate(doc["settings"], stackset=False)
    except (OSError, ValueError, yaml.YAMLError, RecursionError, TypeError):
        raise FleetManagerError(_BAD) from None


def save(path, settings):
    """Create a new private file. Never overwrite an existing preset or follow a link."""
    value = config.validate(settings, stackset=False)
    data = yaml.safe_dump({"schema": SCHEMA, "settings": value}, sort_keys=False).encode()
    require(len(data) <= _MAX, _BAD)
    path = Path(path).expanduser()
    try:
        with os.fdopen(
            os.open(path, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW, 0o600), "wb"
        ) as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except FileExistsError:
        raise FleetManagerError("That path already exists. Choose a new preset file.") from None
    except OSError:
        raise FleetManagerError(
            "Cannot write this preset. Choose a new path you can write."
        ) from None
    return path
