"""One private, atomic change record per physical Core, shared by all local routes."""

import fcntl
import os
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import guided_install as guide
from .detection_activation import digest
from .fleet_api import FleetManagerError

INVALID = (
    "This rule review belongs to a different connection or has changed. Check the original review."
)
FINAL = {"stored", "rejected", "withdrawn", "expired"}


class Review:
    def __init__(self, path, target, api, actor):
        self.path = path
        self.actor = actor
        self.binding = digest(
            [
                target.deployment,
                api.base,
                target.mode,
                target.name,
                target.fleet.name if target.fleet else None,
                actor,
                target.selection_sha256,
            ]
        )
        self.current = None
        try:
            record = guide.read_json(path, private=True)
        except FileNotFoundError:
            return
        sha = record.pop("sha256", None)
        guide.require(sha == digest(record) and record["schema"] == 1, INVALID)
        if record["state"] in FINAL:
            return
        guide.require(
            record["binding"] == self.binding and record["attempt"]["actor"] == actor, INVALID
        )
        self.current = record

    def save(self, attempt, state="open"):
        guide.require(self.current is not None and attempt["actor"] == self.actor, INVALID)
        record = {**self.current, "attempt": attempt, "state": state}
        output = {**record, "sha256": digest(record)}
        guide.require(len(guide.encode(output)) <= 4_000_000, "Choose fewer rules per review.")
        tmp = self.path.with_suffix(f".{uuid.uuid4().hex}.tmp")
        guide.private_write(tmp, output)
        os.replace(tmp, self.path)
        directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        self.current = record

    def begin(self, attempt, plan):
        guide.require(self.current is None, "Run ocdr rules resume before starting another change.")
        self.current = {
            "schema": 1,
            "binding": self.binding,
            "attempt": attempt,
            "summary": plan["summary"],
            "skipped": plan["skipped"],
        }


@contextmanager
def locked(registry, target, api, actor):
    path = Path(registry).parent / ("rules-" + digest(target.deployment) + ".json")
    fd = os.open(
        path.with_suffix(".lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600
    )
    try:
        mode = os.fstat(fd)
        guide.require(stat.S_ISREG(mode.st_mode) and mode.st_uid == os.geteuid(), INVALID)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FleetManagerError("Another rule review is open for this Core.") from None
        yield Review(path, target, api, actor)
    finally:
        os.close(fd)
