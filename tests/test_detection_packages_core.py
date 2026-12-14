"""Exercise the guided package path against a sibling Core checkout, offline.

Run with Core's test dependencies. No catalog, review or mutation response is stubbed.
Only the deployment discovery, terminal answers and API Gateway boundary are fixtures.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
import zipfile
from argparse import Namespace
from importlib.util import find_spec
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest

DEPLOY = Path(__file__).resolve().parents[1]
CORE = DEPLOY.parent / "opencdr-internal"
ACCOUNT = "111111111111"
REGION = "us-east-1"
STAGE = "dev"
DEPLOYMENT = {"account_id": ACCOUNT, "home_region": REGION, "stage": STAGE}
ROLE_ID = "AROAABCDEFGHIJKLMNOP"
ACTOR = f"aws:{ACCOUNT}:{ROLE_ID}"
URL = f"https://fixture.execute-api.{REGION}.amazonaws.com/{STAGE}"
PROFILE_SIZES = {"aws-essential": 11, "aws-standard": 20, "aws-extended": 26}
CATALOG = CORE / "src/domain/detection_packages.json"
TABLES = {
    "CASE_TABLE_NAME": ("cases", ["pk", "sk"]),
    "DETECTION_RULES_TABLE_NAME": ("rules", ["rule_kind", "rule_id"]),
    "DETECTION_LISTS_TABLE_NAME": ("lists", ["list_id", "item_key"]),
    "SETTINGS_TABLE_NAME": ("settings", ["setting_id"]),
    "IR_ACCOUNT_ROLES_TABLE_NAME": ("roles", ["aws_account_id"]),
}


@pytest.mark.parametrize(
    ("initial_setup", "package", "lose_reply"),
    [
        ("configured", "aws-standard", "/detection-packages"),
        ("empty", "aws-standard", "/setup"),
        ("configured", "aws-essential", "/decisions"),
        ("empty", "aws-extended", "/execute"),
    ],
)
def test_guided_package_against_core(tmp_path, initial_setup, package, lose_reply):
    if not (CORE / "src/handlers/api.py").is_file():
        pytest.skip("Requires the sibling opencdr-internal checkout")
    for dependency in ("moto", "regex", "aws_xray_sdk"):
        if find_spec(dependency) is None:
            pytest.skip(f"Requires Core's optional test dependency {dependency}")
    # Core creates its table clients at import time. Isolate both module trees,
    # Moto and the complete process environment from the installer's test run.
    env = {
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "PYTHONPATH": os.pathsep.join((str(DEPLOY / "src"), str(CORE))),
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_XRAY_SDK_ENABLED": "false",
        "AWS_DEFAULT_REGION": REGION,
        "OPENCDR_ACCOUNT_ID": ACCOUNT,
        "OPENCDR_HOME_REGION": REGION,
        "STAGE": STAGE,
        "OPENCDR_MANAGEMENT_ACCESS": "administrator",
        "OPENCDR_REVIEW_ENFORCEMENT": "true",
        "OPENCDR_REVISION_TRACKING": "true",
        "OPENCDR_LEGACY_API_ENABLED": "false",
        **{key: name for key, (name, _) in TABLES.items()},
    }
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-s",
            str(Path(__file__).resolve()),
            initial_setup,
            package,
            lose_reply,
        ],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=90,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Verified joined Core package and read-only replay" in result.stdout


def _offline(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto", "subprocess.Popen"}:
        raise AssertionError(f"Unexpected external operation: {event}")


def _gateway(handler, calls, lose_reply):
    def send(request, *, timeout):
        assert request.full_url.startswith(URL + "/management/administrator/")
        assert request.get_header("Authorization").startswith("AWS4-HMAC-SHA256 ")
        assert request.get_header("X-api-key") is None
        url = urlsplit(request.full_url)
        path = unquote(url.path).removeprefix(f"/{STAGE}")
        body = request.data.decode() if request.data is not None else None
        event = {
            "httpMethod": request.method,
            "path": path,
            "queryStringParameters": dict(parse_qsl(url.query)),
            "requestContext": {
                "identity": {
                    "userArn": f"arn:aws:sts::{ACCOUNT}:assumed-role/owner/session",
                    "caller": ROLE_ID + ":session",
                }
            },
            "body": body,
        }
        result = handler(event, None)
        payload = json.loads(result["body"])
        route = path.removeprefix("/management/administrator")
        calls.append((request.method, route, json.loads(body) if body else None, payload))
        # Drop only a successful response, after the actual Core transaction.
        # Repeated writes would remain visible in the recorded sequence.
        if lose_reply and route.endswith(lose_reply) and request.method == "POST":
            assert result["statusCode"] == 200, payload
            raise TimeoutError("Lost Core response after commit")
        response = BytesIO(result["body"].encode())
        response.code = result["statusCode"]
        return response

    return send


def _grant(api):
    settings = {
        "grant": {
            "enabled": True,
            "expires_at": int(time.time()) + 3600,
            "permissions": ["read", "mutate", "approve", "policy_admin"],
            "target_ids": [f"{ACCOUNT}:{REGION}:{STAGE}"],
            "operations": ["package.apply"],
        },
        "policy": {
            "reviewers": [ACTOR],
            "allow_self_if_sole": True,
            "emergency_actors": [],
            "max_lifetime_seconds": 3600,
            "operations": ["package.apply"],
        },
    }
    for key, path in [("grant", "/review-grants/" + ACTOR), ("policy", "/review-policy")]:
        body = {
            "request_id": ("1" if key == "grant" else "2") * 32,
            "expected_rev": 0,
            "reason": "Authorize package.apply for the sole test owner",
            key: settings[key],
        }
        status, response = api.request("PUT", path, body)
        assert status == 200, response


def _exercise(initial_setup, package, lose_reply):
    import boto3
    from src.handlers import api as core
    from src.infra.detection_rules_repository import unpack_rule_body

    from opencdr_deploy import core_api, guided_packages, guided_wizard
    from opencdr_deploy.detection_activation import digest

    assert Path(core.__file__).resolve() == CORE / "src/handlers/api.py"
    assert (
        Path(guided_packages.__file__).resolve() == DEPLOY / "src/opencdr_deploy/guided_packages.py"
    )
    ddb = boto3.resource("dynamodb")
    for name, keys in TABLES.values():
        ddb.create_table(
            TableName=name,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in keys],
            KeySchema=[
                {"AttributeName": key, "KeyType": "HASH" if index == 0 else "RANGE"}
                for index, key in enumerate(keys)
            ],
        )

    # Archive the real asset so Deploy uses its pinned ZIP reader and Core uses
    # its own package loader. No Serverless build or AWS client discovery here.
    runtime = Path.cwd() / "runtime.zip"
    with zipfile.ZipFile(runtime, "w") as archive:
        archive.write(CATALOG, "src/domain/detection_packages.json")
    runtime_pin = hashlib.sha256(runtime.read_bytes()).hexdigest()

    client = core_api.CoreAPI(
        {"deployment": DEPLOYMENT, "access": "administrator", "url": URL},
        session=boto3.Session(region_name=REGION),
    )
    args = Namespace(plan=Path.cwd() / "parent.json", plan_sha256="a" * 64)
    plan = Namespace(plan=Path.cwd() / "child.json", plan_sha256="d" * 64)
    binding = {
        "deployment": DEPLOYMENT,
        "actor": ACTOR,
        "plan_sha256": plan.plan_sha256,
        "profile": "test",
        "profile_sha256": digest("test"),
        "activation_sha256": "e" * 64,
        "runtime_sha256": runtime_pin,
        "stack_id": (
            f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/opencdr-{STAGE}/"
            "11111111-1111-4111-8111-111111111111"
        ),
        "template_sha256": "c" * 64,
    }
    config = {"core": {"stage": STAGE, "region": REGION, "release_directory": str(runtime.parent)}}
    target = guided_packages.Target(plan, config, ACCOUNT)
    catalog = target.catalog(runtime_pin)
    profile = next(item for item in catalog["profiles"] if item["id"] == package)
    assert profile["rule_count"] == len(set(profile["rule_ids"])) == PROFILE_SIZES[package]
    calls = []
    with (
        patch.object(guided_packages.Target, "connect", return_value=(client, binding)),
        patch.object(core_api, "open_request", _gateway(core.lambda_handler, calls, lose_reply)),
        patch.object(guided_wizard, "choose", return_value=package) as choose,
        patch.object(guided_wizard, "confirm", return_value=None) as confirm,
    ):
        if initial_setup == "configured":
            _grant(client)
        status, inventory = client.request("GET", "/detection-packages")
        assert status == 200 and inventory["review_setup"] == initial_setup, inventory
        assert inventory["actor"] == ACTOR
        if initial_setup == "empty":
            effect = inventory["review_setup_effect"]
            assert effect["target_id"] == f"{ACCOUNT}:{REGION}:{STAGE}"
            assert effect["permissions"] == ["approve", "mutate", "read"]
            assert effect["operations"] == ["package.apply"]
            assert effect["grant_lifetime_seconds"] == 1800
            assert effect["selected_package_only"] is True
            assert effect["reviewers"] == [ACTOR] and effect["allow_self_if_sole"] is True
        else:
            assert inventory["review_setup_effect"] is None
        calls.clear()
        assert core.detection_rules_table.scan()["Items"] == []
        result = guided_packages.configure(args, [target])
        assert len(result) == 1 and result[0]["state"] == "stored", result
        assert result[0]["package_id"] == profile["id"]
        assert all(result[0][key] == value for key, value in DEPLOYMENT.items())
        assert result[0]["runtime_activation"] == "not_verified"
        choose.assert_called_once()
        confirmations = 2 if initial_setup == "empty" else 1
        assert confirm.call_count == confirmations
        writes = [(path, body, reply) for method, path, body, reply in calls if method != "GET"]
        assert all(method in {"GET", "POST"} for method, *_ in calls)
        if initial_setup == "empty":
            route, body, receipt = writes.pop(0)
            assert route == "/detection-packages/setup"
            assert (
                body["package_id"] == profile["id"] and body["manifest_sha256"] == profile["sha256"]
            )
            assert receipt["actor"] == ACTOR and receipt["idempotent"] is False
            grant = receipt["grant"]
            assert grant["actor"] == ACTOR and grant["permissions"] == effect["permissions"]
            assert grant["operations"] == effect["operations"]
            assert grant["target_ids"] == [f"{ACCOUNT}:{REGION}:{STAGE}"]
            assert grant["expires_at"] - grant["updated_at"] == 1800
            assert receipt["policy"]["policy"]["reviewers"] == [ACTOR]
        assert len(writes) == 3 and writes[0][0] == "/detection-packages"
        proposal = writes[0][1]
        assert (proposal["package_id"], proposal["manifest_sha256"]) == (
            profile["id"],
            profile["sha256"],
        )
        review = writes[0][2]["review"]
        assert review["state"] == "pending"
        path = "/reviews/" + review["approval_id"]
        assert [row[0] for row in writes[1:]] == [path + "/decisions", path + "/execute"]
        assert writes[1][1]["mode"] == "self_exception" and writes[1][1]["approve"] is True
        assert writes[1][2]["review"]["state"] == "approved"
        assert writes[2][2]["execution"]["stored"] is True
        assert any(
            method == "GET" and route == path + "/verification" for method, route, *_ in calls
        )
        status, verification = client.request("GET", path + "/verification")
        assert status == 200 and verification["stored_matches"], verification
        assert verification["request_id"] == result[0]["request_id"]
        assert verification["runtime_activation"] == "not_verified"
        status, inventory = client.request("GET", "/detection-packages")
        assert status == 200 and inventory["actor"] == ACTOR, inventory
        assert [p["id"] for p in inventory["packages"] if p["state"] == "stored"] == [profile["id"]]
        rows = core.detection_rules_table.scan(ConsistentRead=True)["Items"]
        signals = [unpack_rule_body(row) for row in rows if row["rule_kind"] == "signal"]
        assert {rule["rule_id"] for rule in signals} == set(profile["rule_ids"])
        assert all(
            rule["rev"] == 1 and rule["created_by"] == rule["updated_by"] == ACTOR
            for rule in signals
        )
        reviews = ddb.Table("cases").scan(ConsistentRead=True)["Items"]
        calls.clear()
        assert guided_packages.configure(args, [target]) == result
        assert confirm.call_count == confirmations
        choose.assert_called_once()
        assert any(route == "/detection-packages" for _, route, *_ in calls)
        assert all(method == "GET" for method, *_ in calls), calls
        assert core.detection_rules_table.scan(ConsistentRead=True)["Items"] == rows
        assert ddb.Table("cases").scan(ConsistentRead=True)["Items"] == reviews

        if initial_setup == "empty":
            # Once access expires, Core deliberately hides review details. The live
            # catalog plus our bound historical receipt remains usable for status.
            from src.management.approval_store import Reviews

            calls.clear()
            with patch.object(Reviews, "now", return_value=grant["expires_at"] + 1):
                (replay,) = guided_packages.configure(args, [target])
            assert replay["state"] == "stored" and replay["historical_receipt"]
            assert "runtime_activation" not in replay
            assert all(method == "GET" for method, *_ in calls)
            assert confirm.call_count == confirmations


if __name__ == "__main__":
    sys.addaudithook(_offline)
    from moto import mock_aws

    with mock_aws():
        _exercise(*sys.argv[1:])
    print("Verified joined Core package and read-only replay")
