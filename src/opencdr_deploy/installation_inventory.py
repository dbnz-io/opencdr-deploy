"""Local installation evidence only. Never resolve a target by calling AWS."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import textwrap
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

from . import (
    detection_activation,
    fleet_installation,
    guided_registration,
    regional_install,
    sso_access,
    terminal_ui,
)
from . import guided_install as guide
from . import stackset_deploy as native
from .fleet_api import endpoint
from .wizard_draft import Draft

_INVALID = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    RuntimeError,  # Includes recursive JSON, symlink loops and FleetManagerError.
)
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_ATTEMPT = "apply attempted; unverified"


@dataclass(frozen=True)
class Installation:
    part: str
    name: str
    account_id: str | None
    region: str
    profile: str | None
    stage: str
    source: str
    status: str
    path: Path
    stack_id: str | None = None
    plan_sha256: str | None = None
    parent_path: Path | None = None


def _check(condition):
    if not condition:
        raise ValueError("Inconsistent local installation evidence")


def _warning():
    # Neither filesystem paths nor malformed input are safe terminal text.
    print(
        "Warning: skipped unreadable or inconsistent local installation evidence.", file=sys.stderr
    )


def _read(path, pin=None, *, registry=False):
    """Read once, checking the file itself before consuming any of its contents."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _check(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and not info.st_mode & (0o022 if registry else 0o077)
        )
        raw = stream.read(4_000_001)
    _check(len(raw) <= 4_000_000)
    digest = hashlib.sha256(raw).hexdigest()
    _check(pin is None or pin == digest)
    value = json.loads(raw, object_pairs_hook=native.unique_fields)
    _check(isinstance(value, dict))
    return value, digest


def _physical_stack(part, account, region, stage, stack, *, member=False):
    name = (
        "StackSet-[A-Za-z0-9-]{1,119}" if member else f"{guide.PRODUCTS[part]}-{re.escape(stage)}"
    )
    prefix = f"arn:{native.partition(region)}:cloudformation:{region}:{account}:stack/"
    _check(account and guide.matches(re.escape(prefix) + name + "/" + _UUID, stack))


def _named(path, part, name, item):
    account = item.get("security_account_id" if part == "fleet" else "expected_account_id")
    region, profile, stage = item["region"], item.get("aws_profile"), item["stage"]
    _check(
        guide.matches(_NAME, name)
        and item.get("name", name) == name
        and guide.matches(native.REGION, region)
        and guide.matches(_NAME, stage)
        and (account is None or guide.matches(native.ACCOUNT, account))
        and (profile is None or guide.matches(guide.PROFILE, profile))
    )
    stack, pin = item.get("observed_stack_id"), None
    status = "stack observed" if stack else "configured"
    if "prebuilt" in item:
        reference = item["prebuilt"]
        _check(
            all(
                guide.matches(guide.SHA, reference[k])
                for k in ("plan_sha256", "template_sha256", "release_sha256")
            )
            and stack in (None, reference["stack_id"])
        )
        stack, pin, status = reference["stack_id"], reference["plan_sha256"], "adopted"
        _check(stack and profile)
    if stack is not None:
        member = part == "core" and "/StackSet-" in stack
        _physical_stack(part, account, region, stage, stack, member=member)
    return Installation(
        part, name, account, region, profile, stage, "registry", status, path, stack, pin
    )


def _registry(path):
    try:
        data, _ = _read(path, registry=True)
    except FileNotFoundError:
        return
    _check(type(data["version"]) is int and data["version"] == 1)
    for part, key in (("core", "deployments"), ("fleet", "fleet_managers")):
        for name, item in data.get(key, {}).items():
            try:
                yield _named(path, part, name, item)
            except _INVALID:
                _warning()


def _plans(registry):
    """Discover custom wizard paths and retained siblings even after starting over."""
    plans = {}
    for fleet in (False, True):
        try:
            ref = Draft.saved_plan(registry, fleet=fleet)
            if ref:
                path = Path(ref["plan"])
                _check(path.parent.resolve() == path.parent)
                plans[path] = ref["plan_sha256"]
        except _INVALID:
            _warning()
    if registry.parent.is_dir():
        for file in registry.parent.iterdir():
            for part in guide.PRODUCTS:
                suffix = f".{part}.apply-started.json"
                if file.name.endswith(suffix) and file.name != suffix:
                    path = file.with_name(file.name.removesuffix(suffix))
                    # Never read a regional child outside its parent/receipt checks.
                    match = re.fullmatch(r"(.+)\.region\." + guide.REGION + r"\.json", path.name)
                    plans.setdefault(path.with_name(match[1]) if match else path, None)
    return plans


def _children(path, pin):
    plan, pin = _read(path, pin)
    if plan["schema"] == guide.PLAN_SCHEMA:
        config = plan["config"]
        _check(guide.validate_config(config, path.parent) == config)
        yield path, pin, config, None, {}
        return
    regional_install.validate(plan, path.parent)
    for cohort in plan["cohorts"]:
        child = guide.companion(path, "region", cohort["region"] + ".json")
        try:
            receipt, _ = _read(child.with_suffix(".receipt.json"))
        except FileNotFoundError:
            continue  # No regional child has been committed.
        except _INVALID:
            _warning()
            continue
        try:
            _check(receipt["parent_sha256"] == pin and guide.matches(guide.SHA, receipt["sha256"]))
            document, digest = _read(child, receipt["sha256"])
            config, expected = document["config"], cohort["config"]
            _check(document["schema"] == guide.PLAN_SCHEMA)
            # Later cohorts can reuse the first cohort's newly created Fleet.
            if (
                cohort is not plan["cohorts"][0]
                and guide.is_reused_fleet(config)
                and not guide.is_reused_fleet(expected)
            ):
                _check(guide.part_scope(config["fleet"]) == guide.part_scope(expected["fleet"]))
                expected = {**expected, "fleet": config["fleet"]}
            _check(guide.validate_config(config, child.parent) == config == expected)
            yield child, digest, config, path, cohort["members"]
        except _INVALID:
            _warning()


def _attempt(path, pin, config, part):
    target = config[part]
    try:
        claim, _ = _read(guide.companion(path, part, "apply-started.json"))
    except FileNotFoundError:
        return None
    review, digest = _read(guide.companion(path, part, "review.json"))
    _check(
        review["schema"] == guide.REVIEW_SCHEMA
        and review["plan_sha256"] == pin
        and review["part"] == part
        and review["target"] == guide.part_scope(target)
        and review["release_sha256"] == target["release_sha256"]
    )
    if part == "core" and config["mode"] == "organization":
        _check(
            review["kind"] == "stackset"
            and guide.matches(guide.SHA, review["native_plan_sha256"])
            and claim == {"review_sha256": digest, "kind": "stackset"}
        )
    else:
        _check(
            review["kind"] == "changeset"
            and review["change_set_name"] == guide.review_name(pin, part)
            and guide.matches(guide.SHA, review["template_sha256"])
            and claim == {"review_sha256": digest, "stack_id": review["stack_id"]}
        )
    return review


def _receipt(path, config, review):
    try:
        receipt, digest = _read(guide.companion(path, "core", "stackset-receipt.json"))
    except FileNotFoundError:
        return None
    plan, _ = _read(guide.companion(path, "core", "stackset.json"), review["native_plan_sha256"])
    roles = review["fleet_core_read_roles"]
    scope = native.scope_from(guide.scope_arguments(config, roles.values()))
    prefix = native.set_arn_prefix(scope)
    _check(
        plan["schema"] == native.SCHEMA
        and plan["operation"] == "create"
        and set(roles) == set(guide.FLEET_READ_ROLES)
        and plan["scope"] == scope
        and plan["artifact"]["manifest_sha256"] == config["core"]["release_sha256"]
        and guide.matches(r"[a-f0-9]{32}", plan["plan_id"])
        and receipt["operation_id"] == plan["plan_id"]
        and receipt["stack_set_arn"].startswith(prefix)
        and native.known_set_id(receipt["stack_set_arn"].removeprefix(prefix), scope)
    )
    if receipt["deployment_verified"] is False:
        # A manually exported observation can precede completion.
        return None
    _check(
        receipt["deployment_verified"] is True
        and receipt["runtime_verified"] is False
        and receipt["state"] == "succeeded"
        and receipt["targets"]
        == [
            {"account_id": acct, "region": scope["region"], "state": "succeeded"}
            for acct in scope["target_account_id"]
        ]
    )
    return digest


def _member(path, pin, target, account, profile, review, receipt):
    def read(suffix):
        return _read(guide.companion(path, "member", f"{account}.{suffix}.json"))[0]

    try:
        binding = read("profile")
    except FileNotFoundError:
        pass
    else:
        _check(
            binding["account_id"] == account
            and binding["plan_sha256"] == pin
            and guide.matches(guide.PROFILE, binding["profile"])
            and profile in (None, binding["profile"])
        )
        profile = binding["profile"]
    member = review["kind"] == "stackset"
    stack, status = review.get("stack_id"), _ATTEMPT
    if member:
        _check(stack is None)
        if not receipt:
            return profile, None, status
        status = "deployment receipt"
        try:
            registration = read("registration")
        except FileNotFoundError:
            pass
        else:
            body = registration["registration"]
            _check(
                registration["schema"] == guided_registration.SCHEMA
                and registration["plan_sha256"] == pin
                and registration["stackset_receipt_sha256"] == receipt
                and body["account_id"] == account
                and body["stage"] == target["stage"]
                and body["region"] == target["region"]
            )
            stack = registration["stack_id"]
    try:
        applied = read("activation-receipt")
    except FileNotFoundError:
        return profile, stack, status
    activation = read("activation")
    physical = activation["snapshot"]["stack_id"]
    _check(
        activation["schema"] == detection_activation.SCHEMA
        and activation["action"] == applied["action"] == "activate"
        and applied["applied"] is True
        and type(activation["expected_revision"]) is int
        and activation["expected_revision"] >= 0
        and type(applied["revision"]) is int
        and applied["revision"] == activation["expected_revision"] + 1
        and activation["account_id"] == account
        and activation["region"] == target["region"]
        and activation["release_sha256"] == target["release_sha256"]
        and "later_stackset" not in activation
        and applied["activation_sha256"] == detection_activation.digest(activation)
        and stack in (None, physical)
    )
    if member:
        refs = activation["stackset"]
        _check(
            activation["stack"] == physical
            and refs["receipt_sha256"] == receipt
            and refs["deployment_plan_sha256"] == review["native_plan_sha256"]
        )
    else:
        _check(
            "stackset" not in activation
            and activation["stack"] in (physical, "opencdr-" + target["stage"])
        )
    return profile, physical, "activation recorded"


def _guided(path, pin, config, parent, profiles):
    for part in guide.PRODUCTS:
        if part not in config:
            continue
        target = config[part]
        region, stage = target["region"], target["stage"]
        reused = part == "fleet" and guide.is_reused_fleet(config)
        members = part == "core" and config["mode"] == "organization"
        accounts = (
            config["organization"]["target_account_ids"] if members else [target["account_id"]]
        )
        try:
            review = None if reused else _attempt(path, pin, config, part)
            if not reused and not review:
                continue
            receipt = _receipt(path, config, review) if members else None
        except _INVALID:
            _warning()
            continue
        for account in accounts:
            try:
                source, status, profile = "guided", _ATTEMPT, target["profile"]
                if reused:
                    source, status, stack = "reused", "existing reference", target["stack_id"]
                elif part == "core":
                    if members:
                        source, profile = "stackset", profiles.get(account)
                    profile, stack, status = _member(
                        path, pin, target, account, profile, review, receipt
                    )
                else:
                    stack = review["stack_id"]
                    try:
                        saved, _ = _read(guide.companion(path, part, "installation.json"))
                    except FileNotFoundError:
                        pass
                    else:
                        fleet = saved["fleet"]
                        _check(
                            saved["schema"] == fleet_installation.SCHEMA
                            and saved["plan_sha256"] == pin
                            and guide.part_scope(fleet) == guide.part_scope(target)
                            and fleet["stack_id"] == stack
                            and endpoint(fleet["api_url"], region, stage)
                        )
                        status = "handoff recorded"
                if stack is not None or not members:
                    _physical_stack(part, account, region, stage, stack, member=members)
                name = f"{part}-{pin[:12]}-{account}"
                yield Installation(
                    part,
                    name,
                    account,
                    region,
                    profile,
                    stage,
                    source,
                    status,
                    path,
                    stack,
                    pin,
                    parent,
                )
            except _INVALID:
                _warning()


def inventory(registry_path: Path, *, include=None) -> list[Installation]:
    """List saved names and historical attempts; never infer current AWS state."""
    registry = Path(registry_path).expanduser().absolute()
    if registry.is_symlink():
        _warning()
        return []
    registry = registry.parent.resolve() / registry.name
    rows = []
    try:
        rows.extend(_registry(registry))
    except _INVALID:
        _warning()
    try:
        plans = _plans(registry)
    except _INVALID:
        _warning()
        plans = {}
    for path, pin in sorted(plans.items()):
        try:
            for child in _children(path, pin):
                rows.extend(_guided(*child))
        except _INVALID:
            _warning()

    # A link from a Core plan must not resurrect a forgotten Fleet installation.
    originals = {r.stack_id for r in rows if r.stack_id and r.source == "guided"}
    if include is not None:
        rows = [row for row in rows if include(row)]
    stacks = defaultdict(set)
    for row in rows:
        # A hidden Core link to an archived Fleet must not count as a second
        # physical stack when a new Fleet is installed in the same environment.
        if row.stack_id and not (row.source == "reused" and row.stack_id in originals):
            stacks[row.part, row.account_id, row.region, row.stage].add(row.stack_id)
    result, seen, guided = [], originals, set()
    # Keep operator aliases distinct from install profiles, but skip repeated reuse references.
    for row in sorted(rows, key=lambda r: r.source == "reused"):
        if row.source == "reused" and row.stack_id in seen:
            continue
        seen.add(row.stack_id)
        if row.source != "registry":
            key = row.part, row.plan_sha256, row.account_id, row.stack_id, row.profile, row.status
            if key in guided:
                continue
            guided.add(key)
        if len(stacks[row.part, row.account_id, row.region, row.stage]) > 1:
            row = replace(row, status="conflicting stack IDs", stack_id=None)
        result.append(row)
    return sorted(result, key=lambda r: (r.part, r.account_id or "", r.region, r.stage, r.name))


_EVIDENCE = {
    "handoff recorded": "Handoff saved",
    "configured": "Configured",
    "stack observed": "Stack observed",
    "adopted": "Imported",
    "deployment receipt": "Deployed",
    "activation recorded": "Activated",
    "existing reference": "Referenced",
    "retained data": "Fleet data only",
    "conflicting stack IDs": "ID conflict",
    _ATTEMPT: "Unverified",
}


def _list_row(record):
    kind = {"retained": "Data", "partial": "Rollout"}.get(record.source, record.part.title())
    status = record.status if record.source == "partial" else _EVIDENCE[record.status]
    return tuple(
        terminal_ui.clean(value)
        for value in (
            kind,
            record.account_id or "unknown",
            record.region,
            sso_access.display_profile(record.profile) or "unknown",
            record.stage,
            status,
            record.name,
        )
    )


def print_list(records, *, hidden=(), kind=None):
    """One table for local evidence. Preserve full names even in a narrow terminal."""
    labels = ("TYPE", "AWS ACCOUNT", "REGION", "AWS PROFILE", "STAGE", "LOCAL STATUS", "NAME")
    rows = [_list_row(record) for record in records]
    widths = [max(map(len, column)) for column in zip(labels, *rows, strict=True)]
    # Pipes get one unabridged line per entry regardless of the parent terminal.
    width = max(30, shutil.get_terminal_size().columns) if sys.stdout.isatty() else None

    def fits(sizes, padding):
        return width is None or sum(sizes) + padding * (len(sizes) - 1) <= width

    # Tighten column spacing before moving names to a second line.
    sizes = widths if fits(widths, 1) else widths[:-1]
    separator = "  " if fits(sizes, 2) else " "

    def line(values):
        cells = (v.ljust(size) for v, size in zip(values, sizes, strict=True))
        return separator.join(cells).rstrip()

    def wrap(text):
        return textwrap.fill(text, width, break_on_hyphens=False) if width else text

    if not rows:
        print(wrap("No matching installations." if hidden else "No matching local records found."))
    elif sizes == widths:
        print(terminal_ui.style(line(labels), "1;36"))
        for row in rows:
            print(line(row))
    elif fits(sizes, 1):
        print(terminal_ui.style(line(labels[:-1]), "1;36"))
        for row in rows:
            print(line(row[:-1]))
            print(terminal_ui.style(wrap("  " + row[-1]), "2"))
    else:
        for row in rows:
            print(terminal_ui.style(wrap(f"{row[0]}  {row[-1]}"), "1;36"))
            print(wrap(f"{row[1]}  {row[2]}  {row[4]}"))
            print(wrap(f"Profile  {row[3]}"))
            print(wrap(f"Status   {row[5]}"))

    note = "Current AWS state not checked."
    if hidden:
        command = f"ocdr list {kind} -a" if kind else "ocdr list -a"
        note += f"  {command} shows {' and '.join(hidden)}."
    print(terminal_ui.style(wrap(note), "2"))
