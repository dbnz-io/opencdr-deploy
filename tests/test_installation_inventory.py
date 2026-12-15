import hashlib

import pytest
from test_guided_adoption import UUID, installation
from test_guided_install import (
    ACCOUNT,
    FLEET_ACCOUNT,
    MEMBER_ACCOUNT,
    PIN,
    REGION,
    disallow_session,
    organization,
    standalone,
    target,
)

from opencdr_deploy import (
    detection_activation,
    fleet_installation,
    guided_registration,
    regional_install,
    stackset_deploy,
)
from opencdr_deploy import guided_install as guide
from opencdr_deploy.installation_inventory import inventory, print_list
from opencdr_deploy.wizard_draft import Draft


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(guide.boto3, "Session", disallow_session)
    monkeypatch.setattr(guide, "own_session", disallow_session)


def write(path, value):
    guide.private_write(path, value)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_no_state_or_unexecuted_plan_does_not_list_installations(tmp_path, capsys):
    registry = tmp_path / "deployments.json"
    assert not inventory(registry)
    assert not list(tmp_path.iterdir())
    path, pin, _ = installation(tmp_path, standalone(tmp_path), "core")
    guide.companion(path, "core", "apply-started.json").unlink()
    with Draft.open(registry) as draft:
        draft.set_plan(path, pin)
    assert not inventory(registry)
    print_list([])
    assert "No matching local records" in capsys.readouterr().out


def test_registry_is_redacted_and_legacy_missing_scope_is_unknown(tmp_path, capsys):
    path = tmp_path / "registry.json"
    stack = (
        f"arn:aws:cloudformation:{REGION}:{FLEET_ACCOUNT}:stack/opencdr-fleet-manager-blue/{UUID}"
    )
    common = {"region": REGION, "stage": "blue"}
    write(
        path,
        {
            "version": 1,
            "deployments": {
                "legacy": {
                    **common,
                    "repository": "hidden-path",
                    "parameters": {"token": "hidden-token"},
                },
                "managed": {
                    **common,
                    "aws_profile": "admin profile",
                    "expected_account_id": ACCOUNT,
                },
                "invalid": {**common, "aws_profile": "bad\nhidden-injection"},
            },
            "fleet_managers": {
                "central": {
                    **common,
                    "security_account_id": FLEET_ACCOUNT,
                    "aws_profile": "fleet-owner",
                    "observed_stack_id": stack,
                    "api_url": "hidden-url",
                },
                "stale": {**common, "security_account_id": ACCOUNT, "observed_stack_id": stack},
            },
        },
    )
    rows = inventory(path)
    assert [row.name for row in rows] == ["legacy", "managed", "central"]
    assert rows[0].profile is None and rows[0].account_id is None
    assert rows[-1].stack_id == stack
    print_list(rows)
    output = capsys.readouterr()
    for word in (
        "Core",
        "Fleet",
        ACCOUNT,
        FLEET_ACCOUNT,
        REGION,
        "blue",
        "admin profile",
        "fleet-owner",
        "unknown",
        "Configured",
        "Stack observed",
        "Current AWS state",
    ):
        assert word in output.out
    for word in ("hidden", str(tmp_path), stack):
        assert word not in output.out + output.err
    assert "Warning" in output.err


def test_read_only_inventory_uses_original_claim_even_after_start_over(tmp_path):
    registry = tmp_path / "registry.json"
    plan, pin, stack = installation(tmp_path, standalone(tmp_path), "core")
    with Draft.open(registry) as draft:
        draft.set_plan(plan, pin)
        saved = inventory(registry)
        draft.clear()
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    assert inventory(registry) == saved
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == before
    (row,) = saved
    assert row.stack_id == stack and row.name == f"core-{pin[:12]}-{ACCOUNT}"
    assert row.status == "apply attempted; unverified"
    activation = {
        "schema": detection_activation.SCHEMA,
        "action": "activate",
        "account_id": ACCOUNT,
        "region": REGION,
        "release_sha256": PIN,
        "stack": stack,
        "expected_revision": 1,
        "snapshot": {"stack_id": stack},
    }
    write(guide.companion(plan, "member", f"{ACCOUNT}.activation.json"), activation)
    write(
        guide.companion(plan, "member", f"{ACCOUNT}.activation-receipt.json"),
        {
            "action": "activate",
            "applied": True,
            "revision": 2,
            "activation_sha256": detection_activation.digest(activation),
        },
    )
    (row,) = inventory(registry)
    assert row.status == "activation recorded"
    assert row.path == plan and row.plan_sha256 == pin and row.profile == "core"
    plan.write_bytes(plan.read_bytes() + b" ")
    assert not inventory(registry)


def test_custom_fleet_draft_handoff_and_conflicting_observed_stack(tmp_path):
    registry = tmp_path / "registry.json"
    private = tmp_path / "elsewhere"
    private.mkdir()
    config = guide.validate_config(
        {"mode": "fleet", "fleet": target(FLEET_ACCOUNT, "fleet")}, private
    )
    path, pin, stack = installation(private, config, "fleet")
    write(
        guide.companion(path, "fleet", "installation.json"),
        {
            "schema": fleet_installation.SCHEMA,
            "plan_sha256": pin,
            "fleet": {
                **guide.part_scope(config["fleet"]),
                "stack_id": stack,
                "api_url": f"https://abcdefghij.execute-api.{REGION}.amazonaws.com/fleet",
            },
        },
    )
    with Draft.open(registry, fleet=True) as draft:
        draft.set_plan(path, pin)
    (row,) = inventory(registry)
    assert row.part == "fleet" and row.status == "handoff recorded" and row.stack_id == stack
    write(
        registry,
        {
            "version": 1,
            "deployments": {},
            "fleet_managers": {
                "older": {
                    "stage": "fleet",
                    "region": REGION,
                    "security_account_id": FLEET_ACCOUNT,
                    "aws_profile": "other",
                    "observed_stack_id": stack.replace(UUID, "1" * 8 + UUID[8:]),
                }
            },
        },
    )
    rows = inventory(registry)
    assert len(rows) == 2
    assert all(r.stack_id is None and r.status == "conflicting stack IDs" for r in rows)


def test_regional_member_profile_and_receipt_remain_bound_to_exact_parent(tmp_path):
    registry = tmp_path / "registry.json"
    config = organization(tmp_path)
    extra = "444444444444"
    config["organization"]["target_account_ids"].append(extra)
    profiles = {MEMBER_ACCOUNT: "logging", extra: "research"}
    parent = tmp_path / "custom.plan.json"
    regional_install.write_plan(
        parent,
        topology="regional",
        requested=[REGION],
        cohorts=[{"region": REGION, "config": config, "members": profiles}],
        forwarding=[],
        excluded=[],
    )
    child = guide.companion(parent, "region", REGION + ".json")
    pin = write(child, {"schema": guide.PLAN_SCHEMA, "config": config})
    write(
        child.with_suffix(".receipt.json"),
        {"parent_sha256": hashlib.sha256(parent.read_bytes()).hexdigest(), "sha256": pin},
    )
    roles = {key: f"arn:aws:iam::{FLEET_ACCOUNT}:role/{key}" for key in guide.FLEET_READ_ROLES}
    scope = stackset_deploy.scope_from(guide.scope_arguments(config, roles.values()))
    native_pin = write(
        guide.companion(child, "core", "stackset.json"),
        {
            "schema": stackset_deploy.SCHEMA,
            "operation": "create",
            "scope": scope,
            "artifact": {"manifest_sha256": PIN},
            "plan_id": "b" * 32,
        },
    )
    review = write(
        guide.companion(child, "core", "review.json"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "target": guide.part_scope(config["core"]),
            "part": "core",
            "plan_sha256": pin,
            "release_sha256": PIN,
            "kind": "stackset",
            "native_plan_sha256": native_pin,
            "fleet_core_read_roles": roles,
        },
    )
    write(
        guide.companion(child, "core", "apply-started.json"),
        {"kind": "stackset", "review_sha256": review},
    )
    write(
        guide.companion(child, "member", f"{MEMBER_ACCOUNT}.profile.json"),
        {"plan_sha256": pin, "account_id": MEMBER_ACCOUNT, "profile": "logging"},
    )
    assert {r.account_id: r.profile for r in inventory(registry)} == profiles
    receipt = write(
        guide.companion(child, "core", "stackset-receipt.json"),
        {
            "stack_set_arn": stackset_deploy.set_arn_prefix(scope)
            + scope["stack_set_name"]
            + ":"
            + UUID,
            "state": "succeeded",
            "deployment_verified": True,
            "runtime_verified": False,
            "operation_id": "b" * 32,
            "targets": [
                {"account_id": a, "region": REGION, "state": "succeeded"} for a in profiles
            ],
        },
    )
    stack = f"arn:aws:cloudformation:{REGION}:{MEMBER_ACCOUNT}:stack/StackSet-example/{UUID}"
    write(
        guide.companion(child, "member", f"{MEMBER_ACCOUNT}.registration.json"),
        {
            "schema": guided_registration.SCHEMA,
            "plan_sha256": pin,
            "stackset_receipt_sha256": receipt,
            "stack_id": stack,
            "registration": {"account_id": MEMBER_ACCOUNT, "region": REGION, "stage": "core"},
        },
    )
    original, other = inventory(registry)
    assert original.source == "stackset" and original.stack_id == stack and other.stack_id is None
    assert original.path == child and original.parent_path == parent
    assert original.status == "deployment receipt"
    write(
        guide.companion(child, "member", f"{extra}.profile.json"),
        {"plan_sha256": pin, "account_id": extra, "profile": "wrong"},
    )
    assert inventory(registry) == [original]
    parent.write_bytes(parent.read_bytes() + b" ")
    assert not inventory(registry)


@pytest.mark.parametrize("damage", ["symlink", "permissions", "duplicate", "corrupt", "wrong-pin"])
def test_damaged_review_or_untrusted_file_never_used(tmp_path, damage, capsys):
    registry = tmp_path / "registry.json"
    path, pin, _ = installation(tmp_path, standalone(tmp_path), "core")
    claim = guide.companion(path, "core", "apply-started.json")
    if damage == "symlink":
        secret = tmp_path / "secret-document"
        claim.rename(secret)
        claim.symlink_to(secret)
        registry.symlink_to(secret)
    elif damage == "permissions":
        path.chmod(0o644)
    elif damage == "duplicate":
        claim.write_bytes(b'{"review_sha256":"bad",' + claim.read_bytes()[1:])
    elif damage == "corrupt":
        claim.write_text("secret-document")
    else:
        with Draft.open(registry) as draft:
            draft.set_plan(path, "f" * 64)
    assert not inventory(registry)
    assert "secret-document" not in capsys.readouterr().err


def test_stackset_without_member_profile_never_inherits_admin(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "80")
    installation(tmp_path, organization(tmp_path), "core")
    (row,) = inventory(tmp_path / "registry.json")
    assert row.account_id == MEMBER_ACCOUNT
    assert row.profile is None and row.stack_id is None
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setenv("NO_COLOR", "1")
    print_list([row])
    output = capsys.readouterr().out
    assert "member" not in output and "unknown" in output
    assert max(map(len, output.splitlines())) <= 80
    assert any(
        all(s in line for s in (MEMBER_ACCOUNT, REGION, "unknown")) for line in output.splitlines()
    )


def test_guided_and_adopted_references_retain_distinct_profiles(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "80")
    plan, pin, stack = installation(tmp_path, standalone(tmp_path), "core")
    registry = tmp_path / "registry.json"
    write(
        registry,
        {
            "version": 1,
            "deployments": {
                "adopted": {
                    "aws_profile": "observer",
                    "expected_account_id": ACCOUNT,
                    "region": REGION,
                    "stage": "core",
                    "prebuilt": {
                        "plan_sha256": pin,
                        "stack_id": stack,
                        "release_sha256": PIN,
                        "template_sha256": "b" * 64,
                    },
                }
            },
        },
    )
    rows = inventory(registry)
    assert {r.profile: r.path for r in rows} == {"observer": registry, "core": plan}
    assert all(r.stack_id == stack for r in rows)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setenv("NO_COLOR", "1")
    print_list(rows)
    output = capsys.readouterr().out.splitlines()
    assert all(len(line) <= 80 for line in output)
    assert any(all(s in line for s in ("observer", ACCOUNT, REGION)) for line in output)
    assert any(rows[1].name in line for line in output)
    assert any("Unverified" in line for line in output)


def test_old_core_reference_cannot_conflict_with_reinstalled_fleet(tmp_path):
    registry = tmp_path / "registry.json"
    config = guide.validate_config(
        {"mode": "fleet", "fleet": target(FLEET_ACCOUNT, "fleet")}, tmp_path
    )
    original, _, stack = installation(tmp_path, config, "fleet")
    (old,) = inventory(registry)
    binding = {
        **guide.part_scope(config["fleet"]),
        "source": "existing",
        "api_url": f"https://abcdefghij.execute-api.{REGION}.amazonaws.com/fleet",
        "stack_id": stack,
        "principal_id": "AROAABCDEFGHIJKLMNOPQ",
        "read_roles": {
            key: f"arn:aws:iam::{FLEET_ACCOUNT}:role/{key}" for key in guide.FLEET_READ_ROLES
        },
        "role_ids": {
            key: f"AROAABCDEFGHIJKLMNOP{i}" for i, key in enumerate(guide.FLEET_READ_ROLES)
        },
    }
    linked = tmp_path / "linked-core.json"
    core = guide.validate_config({**standalone(tmp_path), "fleet": binding}, tmp_path)
    pin = write(linked, {"schema": guide.PLAN_SCHEMA, "config": core})
    with Draft.open(registry) as draft:
        draft.set_plan(linked, pin)

    replacement = tmp_path / "replacement.json"
    new_stack = stack.replace(UUID, "1" * 8 + UUID[8:])
    new_pin = write(replacement, {**guide.read_json(original), "attempt_id": "f" * 32})
    review = {
        **guide.read_json(guide.companion(original, "fleet", "review.json")),
        "stack_id": new_stack,
        "plan_sha256": new_pin,
        "change_set_name": guide.review_name(new_pin, "fleet"),
    }
    review_pin = write(guide.companion(replacement, "fleet", "review.json"), review)
    write(
        guide.companion(replacement, "fleet", "apply-started.json"),
        {"stack_id": new_stack, "review_sha256": review_pin},
    )
    # Two visible physical targets are a genuine conflict. Archiving the old one
    # must remove its Core alias from both the display and conflict calculation.
    rows = inventory(registry)
    assert len(rows) == 2 and all(row.stack_id is None for row in rows)
    (active,) = inventory(registry, include=lambda row: row != old)
    assert active.stack_id == new_stack and active.path == replacement
