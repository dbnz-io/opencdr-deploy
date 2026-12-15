"""Offline member IMPORT and UPDATE, using the actual ownership and receipt readers."""

import json
from copy import deepcopy
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import core_recovery_import as recovery
from opencdr_deploy.deployment_template import digest
from opencdr_deploy.fleet_api import FleetManagerError

REGION = "us-east-1"
ACCOUNT = "111122223333"
ARN = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:"
ORIGINAL = f"{ARN}stack/StackSet-core-original/{UUID(int=1)}"
QUEUE = f"arn:aws:sqs:{REGION}:{ACCOUNT}:"
OK = {"ResponseMetadata": {"HTTPStatusCode": 200}}
BUCKETS = ["IngestionBucket", "ArchiveBucket", "LibraryBucket", "CaseBucket"]


def _fixtures():
    inventory, resources = [], {}
    for i, key in enumerate([*BUCKETS, *(f"Table{x}" for x in range(14))], start=1):
        bucket = key in BUCKETS
        fixed = key not in BUCKETS[2:]
        name = "reviewed-" + key.lower()
        kind = recovery._BUCKET if bucket else recovery._TABLE
        inventory.append(
            {
                "logical_id": key,
                "type": kind,
                "name": name,
                "fixed": fixed,
                "exists": True,
                "identity": name if bucket else str(UUID(int=i)),
                "tags": "match",
            }
        )
        resources[key] = {
            "Type": kind,
            "DeletionPolicy": "Retain",
            "UpdateReplacePolicy": "Retain",
            "Properties": {recovery._IDS[kind]: name} if fixed else {},
        }
    inventory.sort(key=lambda row: row["logical_id"])
    ingestion = resources["IngestionBucket"]
    ingestion["DependsOn"] = ["IngestionQueuePolicy"]
    ingestion["Properties"]["NotificationConfiguration"] = {
        "QueueConfigurations": [
            {
                "Event": "s3:ObjectCreated:*",
                "Queue": {"Fn::GetAtt": ["IngestionQueue", "Arn"]},
                "Filter": {"S3Key": {"Rules": [{"Name": "prefix", "Value": "ingest/"}]}},
            }
        ]
    }
    resources.update(
        {
            "IngestionQueue": {"Type": "AWS::SQS::Queue"},
            "IngestionQueuePolicy": {"Type": "AWS::SQS::QueuePolicy"},
            "Runtime": {"Type": "AWS::Lambda::Function"},
            "Disabled": {"Type": "AWS::SNS::Subscription", "Condition": "NotEnabled"},
        }
    )
    template = {
        "Resources": resources,
        "Conditions": {"NotEnabled": {"Fn::Equals": ["false", "true"]}},
        "Parameters": {"Stage": {"Type": "String"}, "ArtifactBucket": {"Type": "String"}},
    }
    pin = digest(template)
    plan = {
        "scope": {
            "region": REGION,
            "stage": "prod",
            "target_account_id": [ACCOUNT],
            "stack_set_name": "opencdr-prod",
            "artifact_bucket": "admin-artifacts",
        },
        "operation": "create",
        "artifact": {
            "parameters": {"Stage": "prod", "ArtifactBucket": "admin-artifacts"},
            "template_sha256": pin,
            "manifest_sha256": recovery.RELEASE,
            "template_key": (
                f"opencdr-stacksets/opencdr/1.3.1/{recovery.RELEASE}/templates/{pin}.json"
            ),
        },
    }
    return {
        "plan": plan,
        "account": ACCOUNT,
        "inventory": inventory,
        "template": template,
        "review_sha256": "a" * 64,
        "stack_id": ORIGINAL,
    }


def _error(code, operation, message="private"):
    return ClientError({"Error": {"Code": code, "Message": message}}, operation)


def _route(queue):
    return {
        "QueueConfigurations": [
            {
                "Id": "cfn",
                "QueueArn": QUEUE + queue,
                "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "ingest/"}]}},
            }
        ]
    }


def _change(key, kind, action, **other):
    return {
        "Type": "Resource",
        "ResourceChange": {
            "LogicalResourceId": key,
            "ResourceType": kind,
            "Action": action,
            **other,
        },
    }


class Member:
    """Only CreateChangeSet and ExecuteChangeSet may make writes in this fake."""

    def __init__(self, journal):
        self.inputs = _fixtures()
        self.spec = recovery.spec(**self.inputs)
        self.template = self.inputs["template"]
        self.inventory = self.spec["inventory"]
        self.names = {row["name"]: row for row in self.inventory}
        self.stack_id = f"{ARN}stack/{self.spec['stack_name']}/{UUID(int=2)}"
        self.journal = journal
        self.approve, self.recheck = Mock(return_value=True), Mock(return_value=None)
        self.writes, self.drift = [], []
        self.stack, self.lose, self.route = None, None, {}
        self.s3 = Mock(
            spec_set=[
                "get_bucket_tagging",
                "get_bucket_location",
                "get_bucket_notification_configuration",
                "get_bucket_policy",
            ]
        )
        self.s3.get_bucket_tagging.side_effect = lambda Bucket, **kw: {"TagSet": self.tags(Bucket)}
        self.s3.get_bucket_location.return_value = {"LocationConstraint": None}
        self.s3.get_bucket_notification_configuration.side_effect = lambda **kw: {
            **OK,
            **self.route,
        }
        self.s3.get_bucket_policy.side_effect = _error("NoSuchBucketPolicy", "GetBucketPolicy")
        self.sqs = Mock(spec_set=["list_queues"])
        self.sqs.list_queues.return_value = OK
        self.ddb = Mock(spec_set=["describe_table", "list_tags_of_resource"])
        self.ddb.describe_table.side_effect = lambda TableName: {
            "Table": {
                "TableId": self.names[TableName]["identity"],
                "TableName": TableName,
                "TableStatus": "ACTIVE",
                "TableArn": f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{TableName}",
            }
        }
        self.ddb.list_tags_of_resource.side_effect = lambda ResourceArn: {
            "Tags": self.tags(ResourceArn.split("/")[1])
        }
        sts = Mock(spec_set=["get_caller_identity"])
        sts.get_caller_identity.return_value = {
            "Account": ACCOUNT,
            "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/operator/test",
        }
        clients = {
            "sts": sts,
            "cloudformation": self,
            "s3": self.s3,
            "sqs": self.sqs,
            "dynamodb": self.ddb,
        }
        self.session = SimpleNamespace(
            region_name=REGION, client=lambda name, config: clients[name]
        )

    def tags(self, name):
        return [
            {"Key": "aws:cloudformation:stack-name", "Value": self.spec["stack_name"]},
            {"Key": "aws:cloudformation:stack-id", "Value": self.stack_id},
            {"Key": "aws:cloudformation:logical-id", "Value": self.names[name]["logical_id"]},
        ]

    def next(self):
        return recovery.advance(
            self.session,
            self.spec,
            template=self.template,
            journal=self.journal,
            approve=self.approve,
            recheck=self.recheck,
        )

    def through_import(self):
        for _ in range(3):
            assert self.next()["state"] == "pending"
        assert recovery.imported_stack(self.journal, self.spec) == self.stack_id
        assert recovery.updated_stack(self.journal, self.spec) is None

    def describe_stacks(self, *, StackName):
        assert StackName in (self.spec["stack_name"], self.stack_id)
        if self.stack is None:
            raise _error(
                "ValidationError", "DescribeStacks", f"Stack with id {StackName} does not exist"
            )
        return {"Stacks": [deepcopy(self.stack)]}

    def describe_stack_resource(self, *, StackName, LogicalResourceId):
        assert StackName in (ORIGINAL, self.stack_id) and LogicalResourceId == "IngestionQueue"
        old = StackName == ORIGINAL
        name = "retired" if old else "new"
        return {
            "StackResourceDetail": {
                "StackId": StackName,
                "LogicalResourceId": LogicalResourceId,
                "PhysicalResourceId": f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/{name}",
                "ResourceType": "AWS::SQS::Queue",
                "ResourceStatus": "DELETE_COMPLETE" if old else "CREATE_COMPLETE",
            }
        }

    def list_stack_resources(self, *, StackName):
        assert StackName == self.stack_id
        return {"StackResourceSummaries": self.resources}

    def detect_stack_resource_drift(self, *, StackName, LogicalResourceId):
        assert StackName == self.stack_id
        self.drift.append(LogicalResourceId)
        self.stack["DriftInformation"] = {"LastCheckTimestamp": datetime.now(UTC)}
        item = next(r for r in self.resources if r["LogicalResourceId"] == LogicalResourceId)
        return {
            "StackResourceDrift": {
                **item,
                "StackId": self.stack_id,
                "StackResourceDriftStatus": "IN_SYNC",
                **getattr(self, "drift_fault", {}),
            }
        }

    def get_template(self, *, StackName, TemplateStage, ChangeSetName=None):
        assert StackName == self.stack_id and TemplateStage == "Original"
        return {"TemplateBody": self.change_template if ChangeSetName else self.live}

    def list_change_sets(self, *, StackName):
        assert StackName == self.stack_id
        return {"Summaries": [self.info, *getattr(self, "other_changes", [])]}

    def describe_change_set(self, *, StackName, ChangeSetName, NextToken=None):
        assert StackName in (self.stack_id, self.spec["stack_name"])
        assert ChangeSetName in (self.info["ChangeSetId"], self.info["ChangeSetName"])
        if NextToken:
            assert NextToken == "page-two"
            return {**self.info, "Changes": self.changes[1:]}
        return {**self.info, "Changes": self.changes[:1], "NextToken": "page-two"}

    def create_change_set(self, **request):
        phase = request["ChangeSetType"].lower()
        assert recovery._load(self.journal, self.spec, phase, "create")
        self.writes.append(request)
        name = request["ChangeSetName"]
        self.info = {
            "StackId": self.stack_id,
            "StackName": self.spec["stack_name"],
            "Description": request["Description"],
            "Status": "CREATE_COMPLETE",
            "ChangeSetId": f"{ARN}changeSet/{name}/{UUID(int=len(self.writes))}",
            "ChangeSetName": name,
            "ExecutionStatus": "AVAILABLE",
            "Parameters": request["Parameters"],
            "Capabilities": request.get("Capabilities", []),
        }
        if phase == "import":
            assert not self.stack and request["StackName"] == self.spec["stack_name"]
            self.stack = {
                "StackId": self.stack_id,
                "StackName": request["StackName"],
                "StackStatus": "REVIEW_IN_PROGRESS",
            }
            self.change_template = json.loads(request["TemplateBody"])
            self.changes = [
                _change(row["logical_id"], row["type"], "Import", PhysicalResourceId=row["name"])
                for row in self.inventory
            ]
        else:
            assert request["StackName"] == self.stack_id
            self.change_template = deepcopy(self.template)
            self.changes = [
                _change(k, row["Type"], "Add")
                for k, row in self.template["Resources"].items()
                if not row.get("Condition") and "DeletionPolicy" not in row
            ]
            self.changes.append(
                _change(
                    "IngestionBucket",
                    recovery._BUCKET,
                    "Modify",
                    PhysicalResourceId="reviewed-ingestionbucket",
                    Replacement="False",
                    Scope=["Properties"],
                    Details=[
                        {
                            "Target": {
                                "Name": "NotificationConfiguration",
                                "Attribute": "Properties",
                                "RequiresRecreation": "Never",
                            }
                        }
                    ],
                )
            )
        if self.lose == "create":
            raise TimeoutError
        return {"Id": self.info["ChangeSetId"], "StackId": self.stack_id}

    def execute_change_set(self, **request):
        assert request["ChangeSetName"] == self.info["ChangeSetId"]
        assert request["StackName"] == self.stack_id
        phase = self.writes[-1]["ChangeSetType"].lower()
        assert recovery._load(self.journal, self.spec, phase, "execute")
        self.writes.append(request)
        if self.lose == "before":
            raise TimeoutError
        self.info["ExecutionStatus"] = "EXECUTE_COMPLETE"
        self.live = deepcopy(self.change_template)
        self.stack.update(
            StackStatus=phase.upper() + "_COMPLETE",
            ChangeSetId=self.info["ChangeSetId"],
            Parameters=self.info["Parameters"],
            LastUpdatedTime=datetime.now(UTC),
        )
        self.resources = [
            {
                "LogicalResourceId": r["logical_id"],
                "ResourceType": r["type"],
                "PhysicalResourceId": r["name"],
                "ResourceStatus": "IMPORT_COMPLETE",
            }
            for r in self.inventory
        ]
        if phase == "update":
            self.route = _route("new")
            self.resources.extend(
                {
                    "LogicalResourceId": k,
                    "ResourceType": row["Type"],
                    "PhysicalResourceId": k,
                    "ResourceStatus": "CREATE_COMPLETE",
                }
                for k, row in self.template["Resources"].items()
                if not row.get("Condition") and "DeletionPolicy" not in row
            )
        if self.lose == "execute":
            raise TimeoutError


@pytest.fixture
def member(tmp_path):
    return Member(tmp_path / "member")


def test_aws_returns_title_case_prefix(member):
    member.route = _route("retired")
    member.route["QueueConfigurations"][0]["Filter"]["Key"]["FilterRules"][0]["Name"] = "Prefix"
    member.next()
    assert member.writes


def test_storage_only_then_original_runtime_and_permanent_read_only_resume(member):
    m = member
    m.route = _route("retired")
    m.through_import()
    assert len(m.drift) == 18
    request = m.writes[0]
    assert len(request["ResourcesToImport"]) == 18
    assert request["Parameters"] == [{"ParameterKey": "Stage", "ParameterValue": "prod"}]
    imported = json.loads(request["TemplateBody"])
    assert len(imported["Resources"]) == 18 and "Outputs" not in imported
    assert "DependsOn" not in imported["Resources"]["IngestionBucket"]
    assert "NotificationConfiguration" not in imported["Resources"]["IngestionBucket"]["Properties"]
    assert "NotificationConfiguration" in m.template["Resources"]["IngestionBucket"]["Properties"]
    assert all(
        row["DeletionPolicy"] == row["UpdateReplacePolicy"] == "Retain"
        for row in imported["Resources"].values()
    )
    assert m.next()["phase"] == "update"
    assert (
        m.writes[2]["TemplateURL"] == m.spec["template_url"] and "?" not in m.spec["template_url"]
    )
    assert m.next()["state"] == "pending"
    result = m.next()
    assert result["state"] == "verified" and result["stack_id"] == m.stack_id
    assert recovery.updated_at(m.journal, m.spec) == m.stack["LastUpdatedTime"].isoformat()
    assert m.next() == result and len(m.writes) == 4
    assert m.recheck.call_count == m.approve.call_count == 4
    assert [item.args[0]["action"] for item in m.approve.call_args_list] == [
        "prepare",
        "execute",
    ] * 2
    assert all("RoleARN" not in x for x in m.writes)
    m.stack["LastUpdatedTime"] = datetime(2010, 1, 1, tzinfo=UTC)
    with pytest.raises(FleetManagerError):
        m.next()
    assert len(m.writes) == 4


@pytest.mark.parametrize("phase", ["import", "update"])
@pytest.mark.parametrize("lost", ["create", "before", "execute"])
def test_lost_ack_is_never_resubmitted(member, phase, lost):
    if phase == "update":
        member.through_import()
    if lost != "create":
        member.next()
    member.lose = lost
    with pytest.raises(TimeoutError):
        member.next()
    count = len(member.writes)
    if lost == "create":
        # Even the exact visible change set must never be adopted by name.
        member.describe_change_set = Mock(wraps=member.describe_change_set)
        for _ in range(2):
            with pytest.raises(
                FleetManagerError, match="Original CreateChangeSet response missing"
            ):
                member.next()
        member.describe_change_set.assert_not_called()
        assert recovery._load(member.journal, member.spec, phase, "prepared") is None
    elif lost == "before":
        assert member.next()["state"] == member.next()["state"] == "pending"
    else:
        result = member.next()
        assert recovery.imported_stack(member.journal, member.spec) == member.stack_id
        if phase == "update":
            assert result["state"] == "verified"
            assert recovery.updated_stack(member.journal, member.spec) == member.stack_id
        else:
            assert result["state"] == "pending" and result["phase"] == "update"
    assert len(member.writes) == count


@pytest.mark.parametrize(
    "issue",
    [
        "approval",
        "recheck",
        "existing",
        "other-policy",
        "live-queue",
        "extra-route",
        "wrong-queue",
        "wrong-prefix",
        "denied",
    ],
)
def test_refuse_unsafe_preparation_without_claim(member, issue):
    m = member
    if issue == "approval":
        m.approve.return_value = False
    elif issue == "recheck":
        m.recheck.side_effect = FleetManagerError("changed")
    elif issue == "existing":
        m.stack = {"StackId": ORIGINAL}
    elif issue == "other-policy":
        m.s3.get_bucket_policy.side_effect = None
    elif issue == "denied":
        m.s3.get_bucket_policy.side_effect = _error("AccessDenied", "GetBucketPolicy")
    else:
        m.route = _route("retired")
        if issue == "live-queue":
            m.sqs.list_queues.return_value = {**OK, "QueueUrls": ["present"]}
        elif issue == "extra-route":
            m.route["EventBridgeConfiguration"] = {}
        elif issue == "wrong-queue":
            m.route = _route("wrong")
        else:
            m.route["QueueConfigurations"][0]["Filter"]["Key"]["FilterRules"][0]["Value"] = "other/"
    with pytest.raises((FleetManagerError, ClientError)):
        m.next()
    assert not m.writes and not list(m.journal.parent.iterdir())


@pytest.mark.parametrize(
    "issue",
    [
        "duplicate",
        "other-physical",
        "other-action",
        "other-template",
        "wrong-parameter",
        "missing",
        "other-stack",
        "other-operation",
        "role",
        "changed-during-approval",
    ],
)
def test_exact_import_only_including_second_page(member, issue):
    m = member
    m.next()
    row = m.changes[-1]["ResourceChange"]
    if issue == "duplicate":
        m.changes.append(m.changes[0])
    elif issue == "other-physical":
        row["PhysicalResourceId"] = "wrong"
    elif issue == "other-action":
        row["Action"] = "Add"
    elif issue == "other-template":
        m.change_template["Outputs"] = {}
    elif issue == "wrong-parameter":
        m.info["Parameters"][0]["ParameterValue"] = "dev"
    elif issue == "missing":
        m.changes.pop()
    elif issue == "other-stack":
        m.info["StackId"] = ORIGINAL
    elif issue == "other-operation":
        m.other_changes = [{"ChangeSetId": "another", "ExecutionStatus": "AVAILABLE"}]
    elif issue == "role":
        m.stack["RoleARN"] = "unexpected"
    else:

        def alter(_):
            row["PhysicalResourceId"] = "substituted"
            return True

        m.approve.side_effect = alter
    with pytest.raises(FleetManagerError):
        m.next()
    assert len(m.writes) == 1


@pytest.mark.parametrize(
    "issue",
    ["drift", "physical", "missing", "table-id", "tag", "unconfirmed", "rollback", "superseded"],
)
def test_import_must_be_fully_verified_before_update(member, issue):
    m = member
    m.next()
    m.next()
    if issue == "drift":
        m.drift_fault = {"StackResourceDriftStatus": "MODIFIED"}
    elif issue == "physical":
        m.drift_fault = {"PhysicalResourceId": "other"}
    elif issue == "missing":
        m.resources.pop()
    elif issue == "table-id":
        m.names["reviewed-table1"] = {**m.names["reviewed-table1"], "identity": str(UUID(int=98))}
    elif issue == "tag":
        m.s3.get_bucket_tagging.side_effect = lambda **kwargs: {"TagSet": []}
    elif issue == "unconfirmed":
        m.drift_fault = {"StackResourceDriftStatus": "NOT_CHECKED"}
    elif issue == "rollback":
        m.stack["StackStatus"] = "IMPORT_ROLLBACK_COMPLETE"
    else:
        m.stack["ChangeSetId"] = "another"
    with pytest.raises(FleetManagerError):
        m.next()
    assert recovery.imported_stack(m.journal, m.spec) is None and len(m.writes) == 2


@pytest.mark.parametrize(
    "issue",
    [
        "replace",
        "conditional",
        "remove",
        "modify-table",
        "policy-action",
        "bucket-name",
        "settings",
        "other-route",
        "missing-notification",
        "new-queue",
        "new-policy",
        "drift",
    ],
)
def test_update_allows_only_runtime_add_and_exact_notification(member, issue):
    m = member
    m.through_import()
    m.next()
    change = m.changes[-1]["ResourceChange"]
    if issue == "replace":
        change["Replacement"] = "True"
    elif issue == "conditional":
        change["Replacement"] = "Conditional"
    elif issue == "remove":
        m.changes[0]["ResourceChange"]["Action"] = "Remove"
    elif issue == "modify-table":
        m.changes.append(_change("Table1", recovery._TABLE, "Modify"))
    elif issue == "policy-action":
        m.changes[0]["ResourceChange"]["PolicyAction"] = "ReplaceAndRetain"
    elif issue == "bucket-name":
        change["Details"][0]["Target"]["Name"] = "BucketName"
    elif issue == "settings":
        change["Scope"].append("Tags")
    elif issue == "other-route":
        m.route = {"LambdaFunctionConfigurations": [{}]}
    elif issue == "missing-notification":
        m.changes.pop()
    elif issue == "new-queue":
        m.route = _route("retired")
        m.sqs.list_queues.return_value = {**OK, "QueueUrls": ["present"]}
    elif issue == "new-policy":
        m.s3.get_bucket_policy.side_effect = None
    else:
        m.drift_fault = {"StackResourceDriftStatus": "DELETED"}
    with pytest.raises(FleetManagerError):
        m.next()
    assert len(m.writes) == 3 and recovery.updated_stack(m.journal, m.spec) is None


@pytest.mark.parametrize(
    "issue", ["wrong-scope", "other-release", "retention", "unowned", "missing"]
)
def test_reject_unknown_spec(member, issue):
    value = member.inputs
    if issue == "wrong-scope":
        value["plan"]["scope"]["stage"] = "dev"
    elif issue == "other-release":
        value["plan"]["artifact"]["manifest_sha256"] = "f" * 64
    elif issue == "retention":
        value["template"]["Resources"]["Table2"]["DeletionPolicy"] = "Delete"
    elif issue == "unowned":
        value["inventory"][1]["tags"] = "unconfirmed"
    else:
        value["inventory"].pop()
    with pytest.raises(FleetManagerError):
        recovery.spec(**value)


@pytest.mark.parametrize(
    "phase,step,key,value",
    [
        ("import", "prepared", "stack_id", ORIGINAL),
        ("import", "execute", "changes_sha256", "e" * 64),
        ("update", "verified", "last_updated", ""),
        ("update", "verified", "last_updated", None),
        ("update", "verified", "change_set_id", ORIGINAL),
        ("update", "create", "spec_sha256", "a" * 64),
    ],
)
def test_completed_journal_requires_consistent_immutable_chain(member, phase, step, key, value):
    for _ in range(6):
        result = member.next()
    assert result["state"] == "verified"
    path = recovery._path(member.journal, phase, step)
    record = json.loads(path.read_text())
    record[key] = value
    path.write_text(json.dumps(record))
    with pytest.raises(FleetManagerError):
        recovery.updated_stack(member.journal, member.spec)
    assert len(member.writes) == 4


@pytest.mark.parametrize(
    "control",
    [
        {"DeploymentMode": "REVERT_DRIFT"},
        {"DeploymentConfig": {"Mode": "recovery"}},
        {"OnStackFailure": "DELETE"},
        {"ImportExistingResources": True},
    ],
)
def test_refuse_unreviewed_deployment_controls(member, control):
    member.next()
    member.info.update(control)
    with pytest.raises(FleetManagerError):
        member.next()
    assert len(member.writes) == 1
