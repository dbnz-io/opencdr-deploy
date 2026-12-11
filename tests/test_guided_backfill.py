from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from test_detection_activation import system as runtime_fixture

from opencdr_deploy import detection_activation as activation
from opencdr_deploy.core_api import CoreAPI
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.guided_backfill import guided_backfill_step

system = runtime_fixture


@pytest.fixture
def backfill(system):
    url = "https://abcd.execute-api.us-east-1.amazonaws.com/dev"
    system.stack["Outputs"] = [{"OutputKey": "CoreApiUrl", "OutputValue": url}]
    core = CoreAPI(
        {
            "deployment": {
                "account_id": system.args.account_id,
                "home_region": system.args.region,
                "stage": "dev",
            },
            "url": url,
            "access": "administrator",
        },
        session=system.session,
    )
    core.verify = Mock(return_value={"capabilities": {"detection_backfill": "1.0.0"}})
    options = {
        "stack_arn": system.stack["StackId"],
        "plan_sha256": "c" * 64,
        "template_sha256": activation.digest(system.template),
        "runtime_sha256": "a" * 64,
    }
    job_id = (
        "first-install-"
        + activation.digest(
            [
                options["plan_sha256"],
                options["stack_arn"],
                options["runtime_sha256"],
            ]
        )[:32]
    )
    path = f"/detections/backfills/{job_id}"
    draft = {
        "job_id": job_id,
        "deployment": core.config["deployment"],
        "feed_table_id": "physical-feed",
        "source_table_id": "physical-signals",
        "rev": 1,
        "plan_digest": "d" * 64,
        "state": "planned",
        "created_at": "2026-01-01T01:00:00+00:00",
        "reason": f"Initial retained-source backfill for reviewed installation {job_id}",
    }
    missing = (404, {"code": "backfill_not_found"})
    return system, core, options, path, draft, missing


def test_backfill_writes_only_after_approval_and_resumes_original_after_lost_ack(backfill):
    _, core, options, path, draft, missing = backfill
    completed = {**draft, "rev": 2, "state": "completed", "retained_source_scan_complete": True}
    core.request = Mock(
        side_effect=[
            missing,
            missing,
            FleetManagerError("Lost acknowledgement"),
            (200, draft),
            (200, completed),
            (200, completed),
        ]
    )
    assert guided_backfill_step(core, **options)["state"] == "ready-to-start"
    assert guided_backfill_step(core, **options, allow_mutation=True)["state"] == "unconfirmed"
    assert guided_backfill_step(core, **options, allow_mutation=True)["retained_scan_verified"]
    assert guided_backfill_step(core, **options, allow_mutation=True)["state"] == "completed"
    assert [call.args for call in core.request.call_args_list] == [
        ("GET", path),
        ("GET", path),
        ("POST", path, {"reason": draft["reason"]}),
        ("GET", path),
        ("POST", path + "/step", {"expected_rev": 1, "plan_digest": "d" * 64, "limit": 10}),
        ("GET", path),
    ]


def test_backfill_waits_to_start_until_deployed_functions_have_drained(backfill):
    system, core, options, path, _, missing = backfill
    system.config["LastModified"] = datetime.now(UTC).isoformat()
    core.request = Mock(return_value=missing)
    assert guided_backfill_step(core, **options, allow_mutation=True)["state"] == "waiting"
    core.request.assert_called_once_with("GET", path)


def test_backfill_rejects_a_job_from_another_physical_feed(backfill):
    _, core, options, path, draft, _ = backfill
    core.request = Mock(return_value=(200, {**draft, "feed_table_id": "other-feed"}))
    with pytest.raises(FleetManagerError, match="differs from the reviewed target"):
        guided_backfill_step(core, **options, allow_mutation=True)
    core.request.assert_called_once_with("GET", path)
