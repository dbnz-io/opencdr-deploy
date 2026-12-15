"""No AWS credentials, boto3 sessions or network calls in these tests."""

from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.uninstall_safety import inspect_resources, verify_retained

ACCOUNT = "123456789012"
REGION = "us-east-1"
STACK = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/opencdr-test/123"
TABLE = "AWS::DynamoDB::Table"
BUCKET = "AWS::S3::Bucket"
ROLE = "AWS::IAM::Role"
QUEUE = "AWS::SQS::Queue"
URL = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/my-queue"


class Inventory:
    def __init__(self):
        self.stack = {"StackId": STACK}
        self.template = {"Resources": {}}
        self.page = []
        self.cfn = Mock()
        self.cfn.list_stack_resources.return_value = {"StackResourceSummaries": self.page}
        self.s3, self.ddb, self.sqs = Mock(), Mock(), Mock()
        clients = {"s3": self.s3, "dynamodb": self.ddb, "sqs": self.sqs}
        self.session = Mock(region_name=REGION)
        self.session.client.side_effect = lambda name, **kw: clients[name]
        self.ddb.describe_table.side_effect = lambda TableName: {
            "Table": {
                "TableName": TableName,
                "TableArn": f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{TableName}",
                "TableStatus": "ACTIVE",
            }
        }
        self.ddb.scan.return_value = {"Count": 0, "Items": []}
        self.s3.get_bucket_versioning.return_value = {}
        self.s3.get_object_lock_configuration.side_effect = ClientError(
            {"Error": {"Code": "ObjectLockConfigurationNotFoundError"}},
            "GetObjectLockConfiguration",
        )
        self.s3.list_object_versions.return_value = {"IsTruncated": False}
        self.s3.list_multipart_uploads.return_value = {"IsTruncated": False}

    def add(self, logical, kind, policy="Delete", **extra):
        self.template["Resources"][logical] = {"Type": kind, "DeletionPolicy": policy, **extra}
        self.page.append(
            {
                "ResourceType": kind,
                "LogicalResourceId": logical,
                "ResourceStatus": "CREATE_COMPLETE",
                "PhysicalResourceId": URL if kind == QUEUE else logical.lower(),
            }
        )

    def inspect(self, part="core"):
        return inspect_resources(self.session, self.cfn, self.stack, self.template, part)


def test_manifest_conditions_pages_and_retained_readback():
    env = Inventory()
    env.add("Zed", ROLE, Condition="Off")
    env.page.clear()
    env.add("RegistryTable", TABLE, "Retain")
    env.add("Evidence", BUCKET, "Retain")
    env.add("Schedule", "AWS::Events::Rule")
    env.template["Conditions"] = {"Off": {"Fn::Not": [{"Fn::Equals": [{"Ref": "Stage"}, "test"]}]}}
    env.stack["Parameters"] = [{"ParameterKey": "Stage", "ParameterValue": "test"}]
    env.cfn.list_stack_resources.side_effect = [
        {"StackResourceSummaries": env.page[:1], "NextToken": "next"},
        {"StackResourceSummaries": env.page[1:]},
    ]
    rows = env.inspect("fleet")
    assert rows == [
        {"logical_id": "Evidence", "type": BUCKET, "physical_id": "evidence", "action": "retain"},
        {
            "logical_id": "RegistryTable",
            "type": TABLE,
            "physical_id": "registrytable",
            "action": "retain",
        },
        {
            "logical_id": "Schedule",
            "type": "AWS::Events::Rule",
            "physical_id": "schedule",
            "action": "delete",
        },
    ]
    env.cfn.list_stack_resources.assert_called_with(StackName=STACK, NextToken="next")
    assert verify_retained(env.session, rows, ACCOUNT) is None
    env.s3.head_bucket.assert_called_with(Bucket="evidence", ExpectedBucketOwner=ACCOUNT)
    assert env.s3.head_bucket.call_count == env.ddb.describe_table.call_count == 2
    assert env.ddb.scan.call_count == 1
    with pytest.raises(FleetManagerError):
        verify_retained(env.session, rows, "555555555555")
    env.s3.head_bucket.side_effect = ClientError({"Error": {"Code": "NoSuchBucket"}}, "HeadBucket")
    with pytest.raises(FleetManagerError):
        verify_retained(env.session, rows, ACCOUNT)


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "duplicate",
        "aliased",
        "unexpected",
        "type",
        "transition",
        "cycle",
        "token",
        "recovery",
        "lease",
        "export",
        "custom",
        "unsupported",
        "condition",
        "nested",
    ],
)
def test_uncertain_inventory_fails_closed(fault):
    env = Inventory()
    env.add("Role", ROLE)
    if fault == "missing":
        env.page.clear()
    if fault == "duplicate":
        env.page.append(env.page[0])
    if fault == "aliased":
        env.add("AnotherRole", ROLE)
        env.page[1]["PhysicalResourceId"] = "role"
    if fault == "unexpected":
        env.template["Resources"].clear()
    if fault == "type":
        env.page[0]["ResourceType"] = "AWS::IAM::Policy"
    if fault == "transition":
        env.page[0]["ResourceStatus"] = "UPDATE_IN_PROGRESS"
    if fault == "cycle":
        env.template["Resources"]["Role"]["Condition"] = "A"
        env.template["Conditions"] = {"A": {"Condition": "A"}}
    if fault == "condition":
        env.template["Resources"]["Role"]["Condition"] = "Missing"
    if fault == "token":
        env.cfn.list_stack_resources.return_value = {"StackResourceSummaries": [], "NextToken": "x"}
    if fault == "recovery":
        env.template["Metadata"] = {"OpenCDRStorageRecovery": {}}
    if fault == "lease":
        env.stack["Parameters"] = [
            {"ParameterKey": "ArtifactBucket", "ParameterValue": "artifacts"}
        ]
        body = Mock()
        body.read.return_value = b'{"plan_sha256":"busy"}'
        env.s3.get_object.return_value = {"Body": body}
    if fault == "export":
        env.stack["Outputs"] = [{"ExportName": "shared"}]
        env.cfn.list_imports.return_value = {"Imports": ["other-stack"]}
    if fault == "custom":
        env.add("Data", "Custom::Setup")
    if fault == "nested":
        env.add("Sub", "AWS::CloudFormation::Stack")
    if fault == "unsupported":
        env.add("Queue", QUEUE, "Snapshot")
    with pytest.raises(FleetManagerError):
        env.inspect()


@pytest.mark.parametrize("outputs", [None, {}, "bad", ["bad"], [[]], [None]])
def test_invalid_stack_outputs_block_dependency_review(outputs):
    env = Inventory()
    env.add("Role", ROLE)
    env.stack["Outputs"] = outputs
    with pytest.raises(FleetManagerError, match="Cannot verify CloudFormation stack outputs"):
        env.inspect()
    env.cfn.list_imports.assert_not_called()
    env.cfn.list_stack_resources.assert_not_called()


def test_unused_owned_exports_allow_inventory_check():
    env = Inventory()
    env.add("Role", ROLE)
    env.stack["Outputs"] = [
        {"OutputKey": "Internal"},
        {"ExportName": "opencdr-test-RoleArn"},
        {"ExportName": "opencdr-test-Endpoint"},
    ]
    env.cfn.list_imports.side_effect = [
        ClientError(
            {
                "Error": {
                    "Code": "ValidationError",
                    "Message": "Export 'opencdr-test-RoleArn' is not imported by any stack.",
                }
            },
            "ListImports",
        ),
        {"Imports": [], "NextToken": None},
    ]
    assert env.inspect()[0]["logical_id"] == "Role"
    assert env.cfn.list_imports.call_args_list == [
        call(ExportName="opencdr-test-RoleArn"),
        call(ExportName="opencdr-test-Endpoint"),
    ]


@pytest.mark.parametrize(
    ("code", "message", "operation", "diagnostic"),
    [
        (
            "ValidationError",
            "Export 'another-export' is not imported by any stack.",
            "ListImports",
            "ListImports failed",
        ),
        ("ValidationError", "Unexpected private detail", "ListImports", "ListImports failed"),
        (
            "ValidationException",
            "Export 'owned-export' is not imported by any stack.",
            "ListImports",
            "ListImports failed",
        ),
        (
            "ValidationError",
            "Export 'owned-export' is not imported by any stack.",
            "DescribeStacks",
            "ListImports failed",
        ),
        (
            "AccessDenied",
            "Export 'owned-export' is not imported by any stack.",
            "ListImports",
            "cloudformation:ListImports permission",
        ),
    ],
)
def test_unrecognized_export_errors_fail_closed_without_exposing_aws_details(
    code, message, operation, diagnostic
):
    env = Inventory()
    env.add("Role", ROLE)
    env.stack["Outputs"] = [{"ExportName": "owned-export"}]
    env.cfn.list_imports.side_effect = ClientError(
        {"Error": {"Code": code, "Message": message}}, operation
    )
    with pytest.raises(FleetManagerError, match=diagnostic) as error:
        env.inspect()
    assert message not in str(error.value)
    assert error.value.__suppress_context__
    env.cfn.list_stack_resources.assert_not_called()


@pytest.mark.parametrize(
    "page", [None, {}, {"Imports": None}, {"Imports": [], "NextToken": "next"}]
)
def test_incomplete_export_inventory_blocks_uninstall(page):
    env = Inventory()
    env.add("Role", ROLE)
    env.stack["Outputs"] = [{"ExportName": "owned-export"}]
    env.cfn.list_imports.return_value = page
    with pytest.raises(FleetManagerError, match="incomplete import inventory"):
        env.inspect()
    env.cfn.list_imports.assert_called_once_with(ExportName="owned-export")
    env.cfn.list_stack_resources.assert_not_called()


def test_export_network_error_has_a_safe_actionable_diagnostic():
    env = Inventory()
    env.add("Role", ROLE)
    env.stack["Outputs"] = [{"ExportName": "owned-export"}]
    env.cfn.list_imports.side_effect = EndpointConnectionError(
        endpoint_url="https://private-endpoint.example.test"
    )
    with pytest.raises(FleetManagerError, match="Check AWS sign-in and connectivity") as error:
        env.inspect()
    assert "private-endpoint" not in str(error.value)
    assert error.value.__suppress_context__
    env.cfn.list_stack_resources.assert_not_called()


def test_only_dedicated_fleet_platform_secret_allowed():
    env = Inventory()
    env.add("PlatformConnectionInvokeRole", ROLE)
    env.add("PlatformConnectionSecret", "AWS::SecretsManager::Secret", Condition="Enabled")
    env.stack["Parameters"] = [
        {"ParameterKey": "PlatformExternalId", "ParameterValue": "****"},
        {"ParameterKey": "PlatformBootstrapRoleArn", "ParameterValue": "bootstrap"},
    ]
    env.template["Rules"] = {"PlatformConnectionInputPair": {}}
    env.template["Conditions"] = {
        "Enabled": {
            "Fn::And": [
                {"Fn::Not": [{"Fn::Equals": [{"Ref": key}, ""]}]}
                for key in ["PlatformExternalId", "PlatformBootstrapRoleArn"]
            ]
        }
    }
    assert [r["action"] for r in env.inspect("fleet")] == ["delete", "delete"]
    with pytest.raises(FleetManagerError):
        env.inspect("core")
    env.add("OtherSecret", "AWS::SecretsManager::Secret")
    with pytest.raises(FleetManagerError):
        env.inspect("fleet")


def test_non_retained_storage_requires_empty_and_unprotected():
    env = Inventory()
    env.add("LogsTableV2", TABLE)
    env.add("ServerlessDeploymentBucket", BUCKET)
    assert len(env.inspect()) == 2
    env.ddb.scan.assert_called_once_with(
        TableName="logstablev2", ConsistentRead=True, Limit=1, Select="COUNT"
    )
    env.ddb.scan.return_value = {"Count": 1}
    with pytest.raises(FleetManagerError, match="Retain"):
        env.inspect()
    env.ddb.scan.return_value = {"Count": 0}
    info = env.ddb.describe_table(TableName="logstablev2")
    info["Table"]["DeletionProtectionEnabled"] = True
    env.ddb.describe_table.side_effect = None
    env.ddb.describe_table.return_value = info
    with pytest.raises(FleetManagerError, match="Retain"):
        env.inspect()


@pytest.mark.parametrize("key", ["Versions", "DeleteMarkers", "Uploads", "MFADelete", "lock"])
def test_bucket_contents_and_protection(key):
    env = Inventory()
    env.add("ArchiveBucket", BUCKET)
    if key == "MFADelete":
        env.s3.get_bucket_versioning.return_value[key] = "Enabled"
    elif key == "lock":
        env.s3.get_object_lock_configuration.side_effect = None
        env.s3.get_object_lock_configuration.return_value = {"ObjectLockConfiguration": {}}
    elif key == "Uploads":
        env.s3.list_multipart_uploads.return_value[key] = [{}]
    else:
        env.s3.list_object_versions.return_value[key] = [{}]
    with pytest.raises(FleetManagerError, match="Retain"):
        env.inspect()


@pytest.mark.parametrize("index", [0, 1, 2])
def test_queues(index):
    env = Inventory()
    env.add("DeadLetterQueue", QUEUE)
    attrs = {
        "ApproximateNumberOfMessages": "0",
        "ApproximateNumberOfMessagesDelayed": "0",
        "ApproximateNumberOfMessagesNotVisible": "0",
    }
    env.sqs.get_queue_attributes.return_value = {"Attributes": attrs}
    assert env.inspect()[0]["action"] == "delete"
    attrs[list(attrs)[index]] = "1"
    with pytest.raises(FleetManagerError, match="Drain"):
        env.inspect()
    env.sqs.receive_message.assert_not_called()


def test_disabled_fleet_only_and_no_incomplete_scans():
    env = Inventory()
    env.add("RegistryTable", TABLE, "Retain")
    agent = {"id": {"S": "AGENT#one"}, "record_type": {"S": "AGENT"}, "enabled": {"BOOL": False}}
    first = {"Items": [{"id": {"S": "IDENTITY#one"}}], "LastEvaluatedKey": {"id": {"S": "key"}}}
    env.ddb.scan.side_effect = [first, {"Items": [agent]}]
    assert env.inspect("fleet")[0]["action"] == "retain"
    assert env.ddb.scan.call_args.kwargs["ConsistentRead"]
    assert env.ddb.scan.call_args.kwargs["ExclusiveStartKey"] == first["LastEvaluatedKey"]
    env.ddb.scan.side_effect = [first, first]
    with pytest.raises(FleetManagerError, match="Incomplete"):
        env.inspect("fleet")
    env.ddb.scan.side_effect = None
    for change in ({"enabled": {"BOOL": True}}, {"poll_token": {"S": "busy"}}):
        env.ddb.scan.return_value = {"Items": [agent | change]}
        with pytest.raises(FleetManagerError, match="Disable"):
            env.inspect("fleet")


@pytest.mark.parametrize(
    ("logical", "record"),
    [
        ("OutboxTable", {"status": "PENDING"}),
        ("DeliveryStateTable", {"status": "IN_FLIGHT"}),
        ("DetectionFeedTable", {"pending": "yes"}),
        ("DetectionTable", {"consumer_receipt_id": "pending"}),
        ("RolloutTable", {"sk": "TARGET#one", "state": "sending"}),
        ("IngestionTable", {"status": "PROCESSING"}),
        ("irActionsTable", {"rollback_status": "pending"}),
        ("CaseTable", {"pk": "REVIEW_EXECUTION#123", "sk": "META", "state": "queued"}),
    ],
)
def test_incomplete_work(logical, record):
    env = Inventory()
    env.add(logical, TABLE, "Retain")
    env.ddb.scan.return_value = {"Items": [{key: {"S": v} for key, v in record.items()}]}
    with pytest.raises(FleetManagerError, match="Reconcile"):
        env.inspect()


def test_provider_claim_requires_matching_known_terminal_result():
    env = Inventory()
    env.add("CaseTable", TABLE, "Retain")
    claim = {
        k: {"S": v}
        for k, v in {
            "pk": "EFFECT#1",
            "sk": "CLAIM",
            "case_id": "case",
            "effect_id": "effect",
            "attempt_id": "attempt",
        }.items()
    }
    items = [claim]
    env.ddb.scan.return_value = {"Items": items}
    with pytest.raises(FleetManagerError, match="provider claims"):
        env.inspect()
    items.append({**claim, "sk": {"S": "RESULT"}, "state": {"S": "unknown"}})
    with pytest.raises(FleetManagerError, match="Reconcile"):
        env.inspect()
    items[1]["state"]["S"] = "completed"
    assert env.inspect()[0]["action"] == "retain"
    items[1]["attempt_id"] = {"S": "wrong"}
    with pytest.raises(FleetManagerError, match="provider claims"):
        env.inspect()


def test_member_admin_recovery_proof_cannot_bypass_standalone_or_fleet_lock():
    env = Inventory()
    env.add("Worker", ROLE)

    def reviewed(part):
        return inspect_resources(
            env.session, env.cfn, env.stack, env.template, part, stackset_recovery_verified=True
        )

    with pytest.raises(FleetManagerError):
        reviewed("core")
    env.stack["StackId"] = (
        f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/StackSet-core-abc/"
        "12acba34-1234-5678-abcd-123456789abc"
    )
    env.stack["Parameters"] = [{"ParameterKey": "ArtifactBucket", "ParameterValue": "shared"}]
    with pytest.raises(FleetManagerError):
        env.inspect("core")
    with pytest.raises(FleetManagerError):
        reviewed("fleet")
    assert reviewed("core")[0]["logical_id"] == "Worker"
    env.s3.get_object.assert_not_called()


def test_null_fleet_receipt_is_an_acknowledged_checkpoint():
    env = Inventory()
    env.add("DetectionTable", TABLE, "Retain")
    env.ddb.scan.return_value = {"Items": [{}, {"consumer_receipt_id": {"NULL": True}}]}
    assert env.inspect("fleet")[0]["action"] == "retain"


@pytest.mark.parametrize("field", ["pending", "deployment_pending", "lease_token", "state"])
def test_active_core_feed(field):
    env = Inventory()
    env.add("DetectionFeedTable", TABLE, "Retain")
    env.ddb.scan.return_value = {"Items": [{field: {"S": "running"}}]}
    with pytest.raises(FleetManagerError, match="Reconcile"):
        env.inspect()


def test_unexpired_provider_request_requires_wait():
    env = Inventory()
    env.add("CaseTable", TABLE, "Retain")
    request = {"pk": {"S": "PROVIDER_REQUEST#case"}, "expires_at": {"N": "9999999999"}}
    env.ddb.scan.return_value = {"Items": [request]}
    with pytest.raises(FleetManagerError, match="Reconcile"):
        env.inspect()
    request["expires_at"] = {"N": "1"}
    assert env.inspect()[0]["action"] == "retain"


def _wire(pk, sk, **columns):
    return {
        "pk": {"S": pk},
        "sk": {"S": sk},
        **{key: {"S": value} for key, value in columns.items()},
    }


@pytest.mark.parametrize("state", ["unknown", "pending", "queued", "sending", "future-state"])
def test_pending_and_uncertain_notification_claims_block_uninstall(state):
    from opencdr_deploy import uninstall_safety as safety

    ddb = Mock()
    ddb.scan.return_value = {
        "Items": [_wire("ATTEMPT#email", "id", kind="delivery", request_id="id", state=state)]
    }
    with pytest.raises(FleetManagerError, match="uncertain Fleet notifications"):
        safety._check_work(ddb, "table", "NotificationTable", stack_id=STACK)


def test_notification_review_and_latest_pointers_require_closed_work_across_pages():
    from opencdr_deploy import uninstall_safety as safety

    ddb = Mock()
    review = _wire("REVIEW", "token") | {"expires_at": {"N": "9999999999"}}
    first = [_wire("LATEST#slack", "delivery", request_id="one"), review]
    second = [
        _wire("ATTEMPT#slack", "one", kind="delivery", request_id="one", state="accepted"),
        _wire("ATTEMPT#slack", "two", kind="test", request_id="two", state="failed"),
        _wire("NOTIFICATIONS", "CONFIG", stack_id=STACK) | {"targets": {"M": {}}},
        _wire("CHANGE", "three")
        | {"result": {"M": {"state": {"S": "removed"}, "request_id": {"S": "three"}}}},
    ]
    ddb.scan.return_value = {"Items": first}
    with pytest.raises(FleetManagerError, match="reviews to expire"):
        safety._check_work(ddb, "table", "NotificationTable", stack_id=STACK)
    review["expires_at"]["N"] = "1"
    with pytest.raises(FleetManagerError, match="uncertain Fleet notifications"):
        safety._check_work(ddb, "table", "NotificationTable", stack_id=STACK)
    ddb.scan.side_effect = [
        {"Items": first, "LastEvaluatedKey": {"cursor": {"N": "1"}}},
        {"Items": second},
    ]
    safety._check_work(ddb, "table", "NotificationTable", stack_id=STACK)


def test_active_owner_policy_notification_approval_blocks_uninstall():
    env = Inventory()
    env.add("CaseTable", TABLE, "Retain")
    kind = {"S": "fleet.notifications.setup"}
    for key in ("kind", "content", "material"):
        kind = {"M": {key: kind}}
    rows = [
        _wire("REVIEW#1", "PLAN") | {"binding": kind},
        _wire("REVIEW#1", "META", state="approved") | {"expires_at": {"N": "9999999999"}},
    ]
    env.ddb.scan.return_value = {"Items": rows}
    with pytest.raises(FleetManagerError, match="notification approvals"):
        env.inspect("fleet")
    rows[1]["state"] = {"S": "withdrawn"}
    assert env.inspect("fleet")[0]["action"] == "retain"


def test_native_fleet_stream_and_table_are_reviewed_without_tearing_down_credentials():
    from test_artifacts import fleet_notifications

    env = Inventory()
    stack = "opencdr-fleet-manager-prod"
    env.stack["StackId"] = STACK.replace("opencdr-test", stack)
    name = stack + "-notifications"
    resources = fleet_notifications()
    resources["DetectionTable"]["DeletionPolicy"] = "Retain"
    worker = resources["NotificationDeliveryLambdaFunction"]["Properties"]
    worker["Environment"]["Variables"]["DETECTION_POLLING_ENABLED"] = {
        "Ref": "DetectionPollingEnabled"
    }
    resources["NotificationStreamMapping"]["Properties"]["Enabled"] = {
        "Fn::If": ["DetectionPollingEnabled", True, False]
    }
    for logical, resource in resources.items():
        env.add(logical, resource["Type"])
        if logical == "NotificationTable":
            env.page[-1]["PhysicalResourceId"] = name
    env.template["Resources"] = resources

    ssm = Mock()
    ssm.describe_parameters.return_value = {"Parameters": []}
    previous = env.session.client.side_effect
    env.session.client.side_effect = lambda service, **kw: (
        ssm if service == "ssm" else previous(service, **kw)
    )
    original = env.ddb.describe_table.side_effect

    def describe(TableName):
        response = original(TableName)
        if TableName == name:
            response["Table"].update(
                AttributeDefinitions=[
                    {"AttributeName": key, "AttributeType": "S"} for key in ("pk", "sk")
                ],
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
            )
        return response

    env.ddb.describe_table.side_effect = describe
    env.ddb.describe_time_to_live.return_value = {
        "TimeToLiveDescription": {"TimeToLiveStatus": "ENABLED", "AttributeName": "expires_at"}
    }
    rows = env.inspect("fleet")
    actions = {row["logical_id"]: row["action"] for row in rows}
    assert actions == {
        "DetectionTable": "retain",
        "NotificationTable": "retain",
        "NotificationDeliveryLambdaFunction": "delete",
        "NotificationStreamMapping": "delete",
    }
    ssm.describe_parameters.assert_called_once()
    ssm.describe_parameters.return_value = {"Parameters": [{"Name": "redacted"}]}
    with pytest.raises(FleetManagerError, match="Parameter Store"):
        env.inspect("fleet")
    resources["NotificationTable"]["DeletionPolicy"] = "Delete"
    with pytest.raises(FleetManagerError, match="notification delivery"):
        env.inspect("fleet")
    env.ddb.delete_table.assert_not_called()
    ssm.delete_parameter.assert_not_called()
