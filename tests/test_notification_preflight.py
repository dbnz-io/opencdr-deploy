"""Check redacted setup hints against previous and current API shapes."""

import json
import time
from types import SimpleNamespace

import pytest

from opencdr_deploy import notification_api as service
from opencdr_deploy.fleet_api import FleetManagerError

FLAGS = ("global_enable_blocked", "legacy_webhook_migration_required")
PRIVATE = "https://example.invalid/never-print"


def inventory(mode="core", **hints):
    target = SimpleNamespace(mode=mode, account="123456789012", region="us-east-2", stage="prod")

    def request(method, path, body):
        assert method == "GET" and body is None
        assert path == ("/notifications" if mode == "core" else "/v1/notifications")
        return 200, {
            "version": 1,
            "deployment": {
                "account_id": target.account,
                "home_region": target.region,
                "stage": target.stage,
            },
            "revision": 3,
            "supported": ["slack", "webhook"],
            "channels": [],
            "review_setup": "configured",
            "legacy_channels": ["webhook"],
            "collection_enabled": True,
            "owner_review_required": False,
            "targets": [{"url": PRIVATE}],
            **hints,
        }

    return service.inventory(target, SimpleNamespace(request=request))


@pytest.mark.parametrize("hints", [{}, *({key: True} for key in FLAGS), dict.fromkeys(FLAGS, True)])
def test_optional_flags_are_independent_and_redacted(hints):
    result = inventory(**hints)
    for key in FLAGS:
        assert result[key] is hints.get(key, False)
    assert result["legacy_channels"] == ["webhook"]
    assert PRIVATE not in json.dumps(result)


@pytest.mark.parametrize("key", FLAGS)
@pytest.mark.parametrize("value", [None, 0, 1, PRIVATE, {"url": PRIVATE}])
def test_invalid_hint_rejected_without_echo(key, value):
    with pytest.raises(FleetManagerError) as exc:
        inventory(**{key: value})
    assert str(exc.value) == service.INVALID


def test_fleet_ignores_core_hints():
    result = inventory("fleet", **dict.fromkeys(FLAGS, True))
    assert set(FLAGS).isdisjoint(result)
    assert PRIVATE not in json.dumps(result)


@pytest.fixture(params=["core", "fleet"])
def recovery(request, tmp_path):
    mode = request.param
    target = SimpleNamespace(mode=mode, account="123456789012", region="us-east-2", stage="prod")
    deployment = service._deployment(target)
    owner = service.detection_packages.owner(deployment)
    change = {"resource": "settings", "id": "global", "action": "put", "expected_rev": 2}
    content = {"kind": "configuration.write", "changes": [{**change, "document": {"channels": {}}}]}
    record = {
        "mode": mode,
        "deployment": deployment,
        "action": "remove",
        "channel": "slack",
        "request_id": "a" * 32,
        "approval_id": "b" * 32,
        "expected_rev": 2,
        "actor": "original",
        "content_sha256": service.digest(content),
        "can_self_approve": False,
        "owner_review_required": True,
    }
    registry = tmp_path / "registry.json"
    service.guide.private_write(service._record_path(registry, target, "slack"), record)
    status = {
        "version": 1,
        "revision": 2,
        "channels": [],
        "supported": ["slack"],
        "review_setup": "configured",
        "owner_review_required": True,
        "collection_enabled": True,
    }
    binding = {
        "owner": owner,
        "proposer": record["actor"],
        "expires_at": int(time.time()) - 10,
        "material": {"content": content, "dependencies": {}},
        "plan": {
            "operation": "configuration.write",
            "response_required": False,
            "targets": [{"target_id": owner}],
            "content_sha256": record["content_sha256"],
            "dependencies_sha256": service.digest({}),
        },
    }
    review = {
        "owner": owner,
        "proposer": record["actor"],
        "approval_id": record["approval_id"],
        "rev": 2,
        "state": "approved",
    }
    calls = []

    def resume(*, review_code=200, execution_code=200, receipt=None):
        def read(method, path, body):
            assert method == "GET" and body is None
            route = path.removeprefix("/v1")
            calls.append(route)
            if route == "/notifications":
                return 200, {"deployment": deployment, **status}
            if route == "/reviews/" + record["approval_id"]:
                review.update(
                    expires_at=binding["expires_at"], binding_sha256=service.digest(binding)
                )
                return review_code, {"deployment": deployment, "review": review, "binding": binding}
            assert mode == "core" and route == "/reviews/" + record["approval_id"] + "/execution"
            return execution_code, {"deployment": deployment, "execution": receipt}

        def unexpected(*args):
            pytest.fail("Resuming this record must not prompt for consent or credentials")

        client = SimpleNamespace(request=read)
        return service.reconcile(registry, target, client, record, unexpected, unexpected)

    return SimpleNamespace(
        resume=resume,
        mode=mode,
        calls=calls,
        status=status,
        review=review,
        record=record,
        binding=binding,
        pending=lambda: service.pending(registry, target, "slack"),
        stop=lambda: service.stop_tracking(registry, target, record),
    )


@pytest.mark.parametrize("state", ["pending", "approved", "expired"])
def test_elapsed_review_keeps_original_until_explicit_stop(recovery, state):
    recovery.review["state"] = state
    assert recovery.resume() == "unknown"
    assert recovery.pending() == recovery.record
    recovery.stop()
    assert recovery.pending() is None


@pytest.mark.parametrize("code", [403, 404, 503])
def test_unavailable_review_never_repeats_or_discards(recovery, code):
    assert recovery.resume(review_code=code) == "unknown"
    assert len(recovery.calls) == 2
    assert recovery.pending() == recovery.record


def test_elapsed_review_with_exact_completed_receipt(recovery):
    record = recovery.record
    recovery.status["revision"] += 1
    receipt = {
        "approval_id": record["approval_id"],
        "binding_sha256": service.digest(recovery.binding),
        "state": "succeeded",
        "stored": True,
    }
    if recovery.mode == "fleet":
        recovery.status["last_change"] = {k: record[k] for k in ("action", "channel", "request_id")}
    assert recovery.resume(receipt=receipt) == "removed"
    assert recovery.pending() is None
    if recovery.mode == "fleet":
        assert recovery.calls == ["/notifications"]


def test_changed_settings_or_inaccessible_execution_never_apply(recovery):
    recovery.binding["expires_at"] += 600
    if recovery.mode == "core":
        assert recovery.resume(execution_code=404) == "unknown"
        assert recovery.pending() == recovery.record
    recovery.status["revision"] += 1
    assert recovery.resume() == "unknown"
    assert recovery.pending() == recovery.record


def test_current_peer_review_continues_waiting(recovery):
    recovery.binding["expires_at"] += 600
    recovery.review["state"] = "pending"
    assert recovery.resume() == "pending"
    assert recovery.pending() == recovery.record
