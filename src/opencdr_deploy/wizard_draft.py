"""A private, per-registry checkpoint for the guided installer."""

import fcntl
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .fleet_api import FleetManagerError

SCHEMA = "opencdr.install-draft/v1"
MAX_BYTES = 4_000_000


def _clean_text(value, limit):
    return (
        isinstance(value, str) and len(value) <= limit and not re.search(r"[\x00-\x1f\x7f]", value)
    )


def _is_private_file(file):
    info = os.fstat(file.fileno())
    return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077


def _valid_plan(plan):
    return (
        isinstance(plan, dict)
        and set(plan) == {"plan", "plan_sha256"}
        and _clean_text(plan["plan"], 4_096)
        and Path(plan["plan"]).is_absolute()
        and isinstance(plan["plan_sha256"], str)
        and re.fullmatch(r"[a-f0-9]{64}", plan["plan_sha256"]) is not None
    )


class Draft:
    def __init__(self, path, registry, answers, plan):
        self._path = path
        self._registry = registry
        self._answers = answers
        self._plan = plan

    @classmethod
    def _location(cls, registry_path, fleet):
        registry = Path(registry_path).expanduser().resolve()
        suffix = ".fleet-install-draft.json" if fleet else ".install-draft.json"
        return registry, registry.with_name(registry.name + suffix)

    @classmethod
    def has_progress(cls, registry_path, *, fleet=False):
        registry, path = cls._location(registry_path, fleet)
        answers, plan = cls._read(path, registry)
        return bool(answers or plan)

    @classmethod
    def saved_plan(cls, registry_path, *, fleet=False):
        registry, path = cls._location(registry_path, fleet)
        _, plan = cls._read(path, registry)
        return plan

    @classmethod
    @contextmanager
    def open(cls, registry_path, *, fleet=False):
        registry, path = cls._location(registry_path, fleet)
        lock_path = path.with_name(path.name + ".lock")
        try:
            registry.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            parent = registry.parent.stat()
            owner = os.geteuid()
            private_parent = parent.st_uid == owner and not parent.st_mode & 0o022
            sticky_parent = parent.st_uid in {0, owner} and parent.st_mode & stat.S_ISVTX
            if not (private_parent or sticky_parent):
                raise FleetManagerError("Use a private or sticky installer registry directory")
            lock = os.fdopen(
                os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600),
                "rb+",
            )
        except OSError as error:
            raise FleetManagerError(
                f"Could not open the private installer lock at {lock_path}"
            ) from error
        with lock:
            if not _is_private_file(lock):
                raise FleetManagerError(f"Use an owner-only installer lock at {lock_path}")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise FleetManagerError("Another installer is using this registry") from error
            except OSError as error:
                raise FleetManagerError(f"Could not lock the installer draft at {path}") from error
            answers, plan = cls._read(path, registry)
            yield cls(path, registry, answers, plan)

    @staticmethod
    def _read(path, registry):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return {}, None
        except OSError as error:
            raise FleetManagerError(
                f"Could not open the private installer draft at {path}"
            ) from error
        try:
            with os.fdopen(fd, "rb") as file:
                if not _is_private_file(file):
                    raise FleetManagerError(f"Use an owner-only installer draft at {path}")
                raw = file.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("installer draft too large")
            data = json.loads(raw)
        except (OSError, ValueError) as error:
            raise FleetManagerError(f"Could not read the installer draft at {path}") from error
        if (
            not isinstance(data, dict)
            or set(data) != {"schema", "registry", "answers", "plan"}
            or data["schema"] != SCHEMA
            or data["registry"] != str(registry)
            or not isinstance(data["answers"], dict)
            or any(
                not key or not _clean_text(key, 512) or not _clean_text(value, 16_384)
                for key, value in data["answers"].items()
            )
            or (data["plan"] is not None and not _valid_plan(data["plan"]))
        ):
            raise FleetManagerError(f"Invalid installer draft for this registry at {path}")
        return data["answers"], data["plan"]

    @property
    def answers(self):
        return self._answers.copy()

    @property
    def plan(self):
        return self._plan.copy() if self._plan else None

    def remember(self, key, value):
        if not key or not _clean_text(key, 512) or not _clean_text(value, 16_384):
            raise FleetManagerError("The installer answer exceeds the draft limits")
        if self._answers.get(key) != value:
            self._save({**self._answers, key: value}, self._plan)

    def forget(self, key):
        if key in self._answers:
            answers = self.answers
            del answers[key]
            self._save(answers, self._plan)

    def clear(self):
        if self._answers or self._plan:
            self._save({}, None)

    def revise_plan(self, *, updated_answers=None):
        """Detach a plan and save revised choices atomically. Keep the original evidence."""
        self._save({**self._answers, **(updated_answers or {})}, None)

    def set_plan(self, path, sha256):
        plan = {
            "plan": str(Path(path).expanduser().absolute()),
            "plan_sha256": sha256,
        }
        if not _valid_plan(plan):
            raise FleetManagerError("Use a private installation plan path and its exact SHA-256")
        self._save(self._answers, plan)

    def _save(self, answers, plan):
        data = {"schema": SCHEMA, "registry": str(self._registry), "answers": answers, "plan": plan}
        raw = (json.dumps(data, sort_keys=True) + "\n").encode()
        if len(raw) > MAX_BYTES:
            raise FleetManagerError("The installer draft exceeds the local size limit")
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=self._path.parent, prefix=".opencdr-install-draft-", delete=False
            ) as file:
                temporary = Path(file.name)
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            temporary.replace(self._path)
        except OSError as error:
            raise FleetManagerError(
                f"Could not save the installer draft at {self._path}"
            ) from error
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        self._answers, self._plan = answers, plan
