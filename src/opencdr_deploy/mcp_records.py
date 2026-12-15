"""Private MCP connection receipts and reversible edits across selected clients."""

import fcntl
import hashlib
import json
import os
import re
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from . import mcp_clients as clients
from . import mcp_probe, mcp_runtime, mcp_targets
from .fleet_api import FleetManagerError
from .guided_install import require
from .stackset_deploy import unique_fields

_INVALID = "Cannot verify the saved MCP connection. Check its private files before continuing."
_STALE = "MCP settings changed. Run ocdr list mcp and review again."


def _data(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def _file(path):
    raw = clients.read_file(path)
    if raw is not None:
        require(len(raw) <= 65536 and not path.stat().st_mode & 0o077, _INVALID)
    return raw


def valid_name(name):
    require(
        isinstance(name, str) and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}", name),
        "Choose a connection name with letters, digits, underscores and hyphens.",
    )
    return name


def _records():
    return mcp_runtime.home() / "records"


@contextmanager
def lock():
    """Serialize install, setup and removal separately from client file locks."""
    path = mcp_runtime.home() / "operations"
    clients.check_parents(path / "lock", create=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FleetManagerError("Another MCP setup is running. Try again shortly.") from None
        yield
    finally:
        os.close(fd)


@dataclass(frozen=True)
class Record:
    name: str
    target: mcp_targets.Target
    access: str
    paths: dict[str, str]
    python: Path

    @property
    def config(self):
        return mcp_targets.connection(self.target, self.access)

    @property
    def path(self):
        return _records() / f"{valid_name(self.name)}.json"

    @property
    def connection_file(self):
        # Never expose a pending access change through an existing client entry.
        pin = hashlib.sha256(_data(self.config)).hexdigest()[:24]
        return mcp_runtime.home() / "connections" / f"{valid_name(self.name)}-{pin}.json"

    @property
    def spec(self):
        env = {
            "OPENCDR_CONFIG_FILE": str(self.connection_file),
            "OPENCDR_MCP_PROFILE": self.access,
            "OPENCDR_CONNECTION_MODE": self.target.mode,
        }
        if self.target.mode == "fleet":
            fleet = self.config["fleet"]
            env.update({key: fleet[field] for key, field in mcp_probe._FLEET_ENV.items()})
        return {"command": str(self.python), "args": ["-I", "-m", "opencdr_mcp"], "env": env}

    def encode(self):
        return _data(
            {
                "version": 1,
                "name": self.name,
                "target": asdict(self.target),
                "access": self.access,
                "clients": self.paths,
                "python": str(self.python),
            }
        )

    def client_ok(self, key):
        return self.paths[key] == str(clients.client_path(key, self.name)) and clients.matches(
            key, self.name, self.spec
        )

    def verify(self):
        require(_file(self.connection_file) == _data(self.config), _INVALID)
        require(all(self.client_ok(key) for key in self.paths), _STALE)
        return mcp_runtime.check(self.python)


def load():
    folder = _records()
    clients.check_parents(folder / "entry")
    records = {}
    if not folder.exists():
        return records
    try:
        for path in sorted(folder.iterdir()):
            if path.suffix != ".json":
                continue
            raw = _file(path)
            doc = json.loads(raw, object_pairs_hook=unique_fields)
            record = Record(
                valid_name(doc["name"]),
                mcp_targets.Target(**doc["target"]),
                doc["access"],
                doc["clients"],
                Path(doc["python"]),
            )
            require(
                record.path == path
                and record.encode() == raw
                and record.python.is_absolute()
                and isinstance(record.paths, dict)
                and record.paths
                and all(
                    key in clients.CLIENTS and isinstance(value, str)
                    for key, value in record.paths.items()
                ),
                _INVALID,
            )
            record.target.validate()
            _ = record.config  # Validate the selected access against the saved ceiling.
            records[record.name] = record
    except (ValueError, TypeError, KeyError, RuntimeError, OSError, AttributeError):
        raise FleetManagerError(_INVALID) from None
    return records


def review(previous: Record | None, current: Record | None):
    """Return the private input, client edits, receipt, and obsolete input in apply order."""
    record = current or previous
    name = record.name
    old = previous.paths if previous else {}
    new = current.paths if current else {}
    require(_file(record.path) == (previous.encode() if previous else None), _STALE)
    edits = []
    if current:
        existing = _file(current.connection_file)
        content = _data(current.config)
        require(existing is None or existing == content, _STALE)
        edits.append(clients.Change(current.connection_file, existing, content))
    for key in sorted(old.keys() | new.keys()):
        if key in old:
            require(str(clients.client_path(key, name)) == old[key], _STALE)
        absent = clients.matches(key, name, None)
        require(key in old or absent, "Name in use. Try ocdr install mcp --name NAME.")
        edits.append(
            clients.plan(
                key,
                name,
                current.spec if key in new else None,
                previous=previous.spec if key in old and not absent else None,
            )
        )
    edits.append(
        clients.Change(
            record.path,
            previous.encode() if previous else None,
            current.encode() if current else None,
        )
    )
    if previous and (not current or previous.connection_file != current.connection_file):
        existing = _file(previous.connection_file)
        require(existing is None or existing == _data(previous.config), _STALE)
        if existing is not None:
            edits.append(clients.Change(previous.connection_file, existing, None))
    require(len({item.path for item in edits}) == len(edits), "MCP settings paths overlap.")
    return edits


def apply(edits, *, verify=None):
    """Probe the private connection before changing any AI client settings."""
    try:
        for i, item in enumerate(edits):
            item.apply()
            if i == 0 and verify:
                verify()
    except BaseException:
        failed = False
        for item in reversed(edits):
            try:
                item.rollback()
            except (FleetManagerError, OSError):
                failed = True
        if failed:
            raise FleetManagerError(
                "MCP setup stopped. Some files changed outside ocdr. "
                "Check client settings and ocdr list mcp before retrying."
            ) from None
        raise
