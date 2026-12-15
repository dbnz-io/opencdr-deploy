"""Reviewable MCP client edits. Never launch a client or display its configuration."""

import json
import os
import re
import stat
import sys
import tempfile
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .fleet_api import FleetManagerError

CLIENTS = {
    "codex": "Codex",
    "claude-code": "Claude Code",
    "claude-desktop": "Claude Desktop",
    "cursor": "Cursor",
    "other": "Other client (export JSON)",
}

_UNSAFE = "Use a regular MCP settings file you own, without links or shared write access."
_INVALID = "Cannot safely edit the MCP client settings. Check the file format or export JSON."
_CONFLICT = "This MCP entry is not the saved OpenCDR entry. Keep it and choose another name."
_STALE = "MCP client settings changed. Review the current settings before trying again."
_LIMIT = 16 * 1024 * 1024


def _check(condition, message=_INVALID):
    if not condition:
        raise FleetManagerError(message)


def client_path(client: str, name: str) -> Path:
    _check(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", name))
    home = Path.home()
    if client == "codex":
        return Path(os.environ.get("CODEX_HOME") or home / ".codex") / "config.toml"
    if client == "claude-code":
        return home / ".claude.json"
    if client == "claude-desktop":
        if sys.platform == "darwin":
            folder = home / "Library/Application Support/Claude"
        elif sys.platform == "win32" and os.environ.get("APPDATA"):
            folder = Path(os.environ["APPDATA"]) / "Claude"
        else:
            raise FleetManagerError("For Claude Desktop, use macOS or Windows, or export JSON.")
        return folder / "claude_desktop_config.json"
    if client == "cursor":
        return home / ".cursor/mcp.json"
    _check(client == "other")
    return home / ".config/opencdr/mcp" / f"{name}.json"


def _validate(spec):
    if spec is None:
        return
    _check(isinstance(spec, dict) and set(spec) == {"command", "args", "env"})
    _check(isinstance(spec["command"], str) and Path(spec["command"]).is_absolute())
    _check(isinstance(spec["args"], list) and isinstance(spec["env"], dict))
    for key in spec["env"]:
        _check(isinstance(key, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key))
    for value in [spec["command"], *spec["args"], *spec["env"].values()]:
        _check(isinstance(value, str) and not re.search(r"[\x00-\x1f\x7f]", value))


def check_parents(path: Path, create: bool = False) -> None:
    _check(path.is_absolute() and ".." not in path.parts and str(path).isprintable(), _UNSAFE)
    for folder in reversed(path.parents):
        try:
            meta = folder.lstat()
        except FileNotFoundError:
            if not create:
                return
            folder.mkdir(mode=0o700, exist_ok=True)
            meta = folder.lstat()
        _check(stat.S_ISDIR(meta.st_mode) and not getattr(meta, "st_reparse_tag", 0), _UNSAFE)
        if os.name == "posix":
            _check(meta.st_uid in {0, os.getuid()}, _UNSAFE)
            # A sticky system temp root is safe for a private hierarchy below it.
            sticky = meta.st_uid == 0 and meta.st_mode & stat.S_ISVTX and folder != path.parent
            _check(sticky or not meta.st_mode & 0o022, _UNSAFE)
            if folder == path.parent:
                _check(meta.st_uid == os.getuid(), _UNSAFE)


def read_file(path: Path) -> bytes | None:
    check_parents(path)
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    _check(
        stat.S_ISREG(meta.st_mode)
        and meta.st_nlink == 1
        and not getattr(meta, "st_reparse_tag", 0)
        and meta.st_size <= _LIMIT,
        _UNSAFE,
    )
    if os.name == "posix":
        _check(meta.st_uid == os.getuid() and not meta.st_mode & 0o022, _UNSAFE)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        _check(os.path.samestat(meta, os.fstat(source.fileno())), _STALE)
        data = source.read(_LIMIT + 1)
        _check(len(data) <= _LIMIT, _UNSAFE)
        return data


@contextmanager
def _directory_lock(path):
    # Serialize cooperating editors without leaving a lock or backup in the client directory.
    if os.name != "posix":
        yield
        return
    import fcntl

    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _write(path, expected, updated):
    _check(updated is None or len(updated) <= _LIMIT)
    try:
        if expected == updated:
            _check(read_file(path) == expected, _STALE)
            return
        check_parents(path, create=expected is None)
        with _directory_lock(path):
            if updated is None:
                _check(read_file(path) == expected, _STALE)
                path.unlink()
                return
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
                tmp = Path(stream.name)
                try:
                    stream.write(updated)
                    stream.flush()
                    os.fsync(stream.fileno())
                    stream.close()
                    _check(read_file(path) == expected, _STALE)
                    if expected is None:
                        os.link(tmp, path)
                    else:
                        os.replace(tmp, path)
                finally:
                    tmp.unlink(missing_ok=True)
    except OSError:
        raise FleetManagerError(
            "Cannot update MCP settings. Close the client and check access."
        ) from None


@dataclass(repr=False)
class Change:
    path: Path
    _before: bytes | None
    _after: bytes | None
    _applied: bool = field(default=False, init=False)

    def apply(self):
        _check(not self._applied, _STALE)
        _write(self.path, self._before, self._after)
        self._applied = True

    def rollback(self):
        if self._applied:
            _write(self.path, self._after, self._before)
            self._applied = False


def _unique(pairs):
    obj = dict(pairs)
    _check(len(obj) == len(pairs))
    return obj


def _parse(client, text):
    if client == "codex":
        data = tomllib.loads(text)
        key = "mcp_servers"
    else:
        data = json.loads(text, object_pairs_hook=_unique, parse_constant=lambda _: _check(False))
        key = "mcpServers"
    _check(isinstance(data, dict) and isinstance(data.get(key, {}), dict))
    return data, key


def _toml_block(name, spec):
    def quote(value):
        return json.dumps(value, ensure_ascii=False)

    env = ", ".join(f"{key} = {quote(value)}" for key, value in sorted(spec["env"].items()))
    return (
        f"# ocdr begin {name}\n"
        f"[mcp_servers.{name}]\n"
        f"command = {quote(spec['command'])}\n"
        f"args = {quote(spec['args'])}\n"
        f"env = {{ {env} }}\n"
        f"# ocdr end {name}\n"
    )


def _toml_edit(text, name, previous, spec):
    # Avoid heuristically rewriting arbitrary TOML tables or stripping user comments.
    if previous is not None:
        old = _toml_block(name, previous)
        _check(text.count(old) == 1, _CONFLICT)
        if spec is None and text.endswith("\n" + old):
            old = "\n" + old
        return text.replace(old, _toml_block(name, spec) if spec else "", 1)
    _check(f"# ocdr begin {name}\n" not in text, _CONFLICT)
    return text + ("\n" if text else "") + _toml_block(name, spec)


def _json_edit(text, name, previous, spec):
    """Splice a single entry so other client preferences retain their exact values."""
    decode = json.JSONDecoder().raw_decode

    def skip(index):
        while index < len(text) and text[index].isspace():
            index += 1
        return index

    def members(start):
        pos = skip(start + 1)
        fields = {}
        while text[pos] != "}":
            key, end = decode(text, pos)
            value = skip(skip(end) + 1)
            _, end = decode(text, value)
            fields[key] = (pos, value, end)
            pos = skip(end)
            if text[pos] == ",":
                pos = skip(pos + 1)
        return fields

    def insert(start, fields, key, value):
        pos = next(reversed(fields.values()))[2] if fields else start + 1
        item = ("," if fields else "") + json.dumps(key) + ": " + json.dumps(value)
        return text[:pos] + item + text[pos:]

    start = skip(0)
    root = members(start)
    if "mcpServers" not in root:
        return insert(start, root, "mcpServers", {name: spec})
    start = root["mcpServers"][1]
    entries = members(start)
    if previous is None:
        return insert(start, entries, name, spec)
    key, value, end = entries[name]
    if spec:
        return text[:value] + json.dumps(spec) + text[end:]
    names = list(entries)
    index = names.index(name)
    if index:
        key = entries[names[index - 1]][2]
    elif len(names) > 1:
        end = entries[names[1]][0]
    return text[:key] + text[end:]


def plan(client: str, name: str, spec: dict | None, previous: dict | None = None) -> Change:
    """Prepare a reversible edit. Replacements and removals need the exact saved entry."""
    try:
        path = client_path(client, name)
        _validate(spec)
        _validate(previous)
        before = read_file(path)
        text = before.decode() if before is not None else ("" if client == "codex" else "{}")
        data, key = _parse(client, text)
        servers = data.setdefault(key, {})
        if client == "other" and before is not None:
            _check(set(data) == {key} and set(servers) == {name}, _CONFLICT)
        if name in servers:
            if previous is None and spec is not None and servers[name] == spec:
                return Change(path, before, before)
            _check(previous is not None and servers[name] == previous, _CONFLICT)
            if spec == previous:
                return Change(path, before, before)
        else:
            if spec is None:
                return Change(path, before, before)
            _check(previous is None, _STALE)
        if spec is None:
            del servers[name]
        else:
            servers[name] = spec
        if client == "other":
            updated = (json.dumps(data, indent=2) + "\n").encode() if spec else None
        else:
            edit = _toml_edit if client == "codex" else _json_edit
            result = edit(text, name, previous, spec)
            actual, _ = _parse(client, result)
            if not servers:
                actual.setdefault(key, {})
            _check(actual == data, _INVALID)
            updated = result.encode()
        _check(updated is None or len(updated) <= _LIMIT)
        return Change(path, before, updated)
    except FleetManagerError:
        raise
    except (OSError, RuntimeError, ValueError, TypeError, IndexError, KeyError, OverflowError):
        raise FleetManagerError(_INVALID) from None


def matches(client: str, name: str, spec: dict | None) -> bool:
    """Check the exact entry without creating directories or exposing other settings."""
    try:
        change = plan(client, name, spec)
        return change._before == change._after
    except FleetManagerError:
        return False
