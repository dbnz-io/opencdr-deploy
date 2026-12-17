"""Synthetic CloudFormation and IAM checks. No AWS session or real workspace."""

import json
from copy import deepcopy
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import fleet_reporting_stack as stack
from opencdr_deploy.core_console_observer import _trust
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.fleet_reporting_template import build

OWNER = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "test"}
TARGET = {
    "account_id": OWNER["account_id"],
    "stage": OWNER["stage"],
    "region": OWNER["home_region"],
    "profile": "fixture",
}
OBSERVER = "arn:aws:iam::111111111111:role/FleetObserver"
BOOTSTRAP = "arn:aws:iam::222222222222:role/Bootstrap"
EXTERNAL = "opencdr-v1-" + "a" * 64
PREFIX = "arn:aws:cloudformation:us-east-1:111111111111:"
NAME = stack.reporting_stack_name(OBSERVER, EXTERNAL)
ID = PREFIX + "stack/" + NAME + "/00000000-0000-4000-8000-000000000001"


def manifest(n=1):
    return {
        "deployment": OWNER,
        "sets": [
            {
                "arn": "arn:aws:cloudformation:us-east-1:333333333333:stackset/"
                f"Fixture{i}:00000000-0000-4000-8000-{i:012}",
                "region": OWNER["home_region"],
                "accounts": [f"{400000000000 + i:012}"],
                "version": "1.2.3",
                "release_sha256": "b" * 64,
                "template_sha256": "c" * 64,
            }
            for i in range(n)
        ],
    }


def desired(n=1):
    return build(manifest(n), BOOTSTRAP, OBSERVER, EXTERNAL)


class Fake:
    region_name = TARGET["region"]

    def __init__(self, journal):
        self.journal = journal
        self.current = self.live = self.next = self.change = None
        self.observer = {
            "Arn": OBSERVER,
            "RoleId": "fixture-role",
            "AssumeRolePolicyDocument": _trust(BOOTSTRAP, EXTERNAL),
        }
        self.writes = []
        self.mutate = lambda _: None

    def client(self, service, **kwargs):
        assert service in ("iam", "sts", "cloudformation")
        return self

    def get_caller_identity(self):
        return {"Account": OWNER["account_id"]}

    def get_role(self, RoleName):
        assert RoleName == "FleetObserver"
        return {"Role": deepcopy(self.observer)}

    def describe_stacks(self, StackName):
        assert StackName == NAME
        if not self.current:
            raise ClientError(
                {
                    "Error": {
                        "Code": "ValidationError",
                        "Message": f"Stack with id {NAME} does not exist",
                    }
                },
                "DescribeStacks",
            )
        return {"Stacks": [deepcopy(self.current)]}

    def get_template(self, TemplateStage, **kwargs):
        assert TemplateStage == "Original"
        if "StackName" in kwargs:
            assert kwargs["StackName"] == ID
            return {"TemplateBody": deepcopy(self.live)}
        assert kwargs["ChangeSetName"] == self.change["ChangeSetId"]
        return {"TemplateBody": json.dumps(self.next)}

    def describe_stack_resources(self, StackName):
        assert StackName == ID
        return {
            "StackResources": [
                {
                    "StackId": ID,
                    "LogicalResourceId": key,
                    "ResourceType": resource["Type"],
                    "ResourceStatus": "CREATE_COMPLETE",
                    "PhysicalResourceId": self.ids.get(key, key),
                }
                for key, resource in self.live["Resources"].items()
            ]
        }

    def create_change_set(self, **params):
        create = not self.current
        assert params["StackName"] == (NAME if create else ID)
        assert params["ChangeSetType"] == ("CREATE" if create else "UPDATE")
        assert params["Capabilities"] == ["CAPABILITY_IAM"]
        assert EXTERNAL not in json.dumps(params)
        self.writes.append(params["ChangeSetType"])
        if create:
            self.current = {
                "StackId": ID,
                "StackName": NAME,
                "CreationTime": "initial",
                "StackStatus": "REVIEW_IN_PROGRESS",
            }
        self.next = json.loads(params["TemplateBody"])
        name = params["ChangeSetName"]
        change_id = PREFIX + f"changeSet/{name}/00000000-0000-4000-8000-000000000002"
        self.change = {
            "StackId": ID,
            "ChangeSetName": name,
            "ChangeSetId": change_id,
            "Status": "CREATE_COMPLETE",
            "ExecutionStatus": "AVAILABLE",
            "Capabilities": ["CAPABILITY_IAM"],
            "Changes": [
                {
                    "Type": "Resource",
                    "ResourceChange": {
                        "LogicalResourceId": k,
                        "ResourceType": v["Type"],
                        **(
                            {"Action": "Add"}
                            if create
                            else {"Action": "Modify", "Replacement": "False"}
                        ),
                    },
                }
                for k, v in self.next["Resources"].items()
                if create or self.live["Resources"].get(k) != v
            ],
        }
        self.mutate(self.change)
        return {"Id": change_id, "StackId": ID}

    def describe_change_set(self, ChangeSetName):
        assert ChangeSetName == self.change["ChangeSetId"]
        return deepcopy(self.change)

    def execute_change_set(self, ChangeSetName, StackName, ClientRequestToken):
        assert StackName == ID and ChangeSetName == self.change["ChangeSetId"]
        assert ClientRequestToken == self.change["ChangeSetName"]
        self.writes.append("EXECUTE")
        status = "UPDATE_COMPLETE" if self.live else "CREATE_COMPLETE"
        self.live = self.next
        bucket = self.live["Resources"]["ReportBucket"]["Properties"]["BucketName"]
        self.ids = {"ReportBucket": bucket, "Collector": "fixture-collector"}
        self.current.update(
            StackStatus=status,
            ChangeSetId=ChangeSetName,
            LastUpdatedTime=str(len(self.writes)),
            Outputs=[
                {"OutputKey": k, "OutputValue": v}
                for k, v in {
                    "CollectorName": "fixture-collector",
                    "FleetObserverArn": OBSERVER,
                    "BucketName": bucket,
                }.items()
            ],
        )

    def run(self, template=None, approve=None, dry=False):
        return stack.run_reporting_stack(
            TARGET,
            template or desired(),
            EXTERNAL,
            self.journal,
            bootstrap_arn=BOOTSTRAP,
            approve=approve,
            session=self,
            dry_run=dry,
        )

    def manifest(self):
        return stack.existing_manifest(
            TARGET, OBSERVER, BOOTSTRAP, EXTERNAL, self.journal, session=self
        )


@pytest.fixture
def aws(tmp_path):
    return Fake(tmp_path / "fleet")


def test_explicit_approval_and_dry_run(aws, tmp_path):
    assert aws.manifest() is None
    approve = Mock(return_value=True)
    assert aws.run(approve=approve, dry=True)["state"] == "planned"
    approve.assert_not_called()
    for decision in (None, lambda _: False, lambda _: "yes"):
        assert aws.run(approve=decision)["state"] == "paused"
    assert aws.writes == [] and not list(tmp_path.iterdir())


def test_create_expand_and_noop(aws, tmp_path):
    approve = Mock(return_value=True)
    assert aws.run(approve=approve)["state"] == "applying"
    assert aws.manifest() == manifest()
    assert aws.run(approve=approve)["outputs"]["FleetObserverArn"] == OBSERVER
    assert aws.run(desired(2), approve)["state"] == "applying"
    assert aws.manifest() == manifest(2)
    assert aws.run(desired(2))["state"] == "ready"
    assert [c.args[0]["action"] for c in approve.call_args_list] == ["CREATE", "UPDATE"]
    assert EXTERNAL not in str(approve.call_args_list)
    for path in tmp_path.iterdir():
        assert not path.stat().st_mode & 0o077
        assert EXTERNAL not in path.read_text()
    with pytest.raises(FleetManagerError):
        aws.run(desired(), approve)
    assert aws.writes == ["CREATE", "EXECUTE", "UPDATE", "EXECUTE"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda x: x.update(NextToken="more"),
        lambda x: x.update(ExecutionStatus="OBSOLETE"),
        lambda x: x.update(StackId=ID + "other"),
        lambda x: x.update(Parameters=[{"ParameterKey": "X"}]),
        lambda x: x["Changes"].pop(),
        lambda x: x["Changes"].append(x["Changes"][0]),
        lambda x: x["Changes"][0]["ResourceChange"].update(Action="Remove"),
        lambda x: x["Changes"][0]["ResourceChange"].update(ResourceType="AWS::IAM::User"),
    ],
)
def test_invalid_change_sets_never_execute(aws, mutate):
    aws.mutate = mutate
    with pytest.raises(FleetManagerError):
        aws.run(approve=lambda _: True)
    assert aws.writes == ["CREATE"]


@pytest.mark.parametrize("replacement", [None, "True", "Conditional"])
def test_never_replace(aws, replacement):
    aws.run(approve=lambda _: True)
    aws.mutate = lambda x: x["Changes"][0]["ResourceChange"].update(Replacement=replacement)
    with pytest.raises(FleetManagerError):
        aws.run(desired(2), lambda _: True)
    assert aws.writes[-1] == "UPDATE"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a: a.current.update(StackId=ID[:-1] + "2"),
        lambda a: a.current.update(ChangeSetId="unrecognized"),
        lambda a: a.current["Outputs"].pop(),
        lambda a: a.ids.update(Collector="other"),
        lambda a: a.live.update(Description="untrusted"),
        lambda a: a.observer.update(RoleId="other"),
        lambda a: a.observer.update(
            AssumeRolePolicyDocument=_trust(BOOTSTRAP, EXTERNAL[:-1] + "f")
        ),
        lambda a: setattr(a, "journal", a.journal.with_name("elsewhere")),
    ],
)
def test_refuse_adoption_or_changed_workspace(aws, mutate):
    aws.run(approve=lambda _: True)
    mutate(aws)
    with pytest.raises(FleetManagerError):
        aws.manifest()
    with pytest.raises(FleetManagerError):
        aws.run(desired(2), lambda _: True)
    assert aws.writes == ["CREATE", "EXECUTE"]


def test_no_stale_or_substituted_template(aws):
    forged = desired()
    forged["Resources"]["Collector"]["Properties"]["Timeout"] = 121
    with pytest.raises(FleetManagerError):
        aws.run(forged, lambda _: True)
    assert aws.writes == []
    aws.mutate = lambda _: aws.next.update(Description="changed after approval")
    with pytest.raises(FleetManagerError):
        aws.run(approve=lambda _: True)
    assert aws.writes == ["CREATE"]


def test_reverify_after_decision(aws):
    aws.run(approve=lambda _: True)

    def stale(_):
        aws.current["LastUpdatedTime"] = "concurrent-update"
        return True

    with pytest.raises(FleetManagerError):
        aws.run(desired(2), stale)
    assert aws.writes == ["CREATE", "EXECUTE"]


def test_reopen_only_the_same_prepared_change_set(aws, monkeypatch):
    monkeypatch.setattr(stack.time, "sleep", lambda _: None)
    aws.mutate = lambda info: info.update(Status="CREATE_PENDING")
    assert aws.run(approve=lambda _: True)["state"] == "preparing"
    aws.change["Status"] = "CREATE_COMPLETE"
    assert aws.run()["state"] == "paused"
    with pytest.raises(FleetManagerError):
        aws.run(desired(2), lambda _: True)
    assert aws.run(approve=lambda _: True)["state"] == "applying"
    assert aws.writes == ["CREATE", "EXECUTE"]


@pytest.mark.parametrize("method", ["create_change_set", "execute_change_set"])
def test_uncertain_write_never_submits_twice(aws, method):
    failed = Mock(side_effect=OSError(EXTERNAL))
    setattr(aws, method, failed)
    with pytest.raises(FleetManagerError) as error:
        aws.run(approve=lambda _: True)
    assert EXTERNAL not in str(error.value)
    assert aws.run(approve=lambda _: True)["state"] == "unconfirmed"
    failed.assert_called_once()


def test_update_new_release_only_with_same_targets(aws):
    aws.run(approve=lambda _: True)
    incoming = manifest()
    incoming["sets"][0].update(accounts=["555555555555"])
    with pytest.raises(FleetManagerError):
        aws.run(build(incoming, BOOTSTRAP, OBSERVER, EXTERNAL), lambda _: True)
    assert aws.writes == ["CREATE", "EXECUTE"]
    upgrade = manifest()
    upgrade["sets"][0].update(version="1.2.4", release_sha256="d" * 64, template_sha256="e" * 64)
    assert (
        aws.run(build(upgrade, BOOTSTRAP, OBSERVER, EXTERNAL), lambda _: True)["state"]
        == "applying"
    )
    assert aws.manifest() == upgrade
    assert aws.writes == ["CREATE", "EXECUTE", "UPDATE", "EXECUTE"]


def test_same_workspace_requires_matching_profile_account_and_region(aws):
    aws.region_name = "us-west-2"
    with pytest.raises(FleetManagerError):
        aws.run(approve=lambda _: True)
    aws.region_name = TARGET["region"]
    aws.get_caller_identity = lambda: {"Account": "999999999999"}
    with pytest.raises(FleetManagerError):
        aws.run(approve=lambda _: True)
    assert not aws.writes


def test_async_stack_stays_read_only_until_stable(aws):
    aws.run(approve=lambda _: True)
    aws.current["StackStatus"] = "CREATE_IN_PROGRESS"
    approve = Mock(return_value=True)
    assert aws.run(approve=approve)["state"] == "applying"
    with pytest.raises(FleetManagerError):
        aws.manifest()
    aws.current["StackStatus"] = "ROLLBACK_COMPLETE"
    with pytest.raises(FleetManagerError):
        aws.run(approve=approve)
    approve.assert_not_called()
    assert aws.writes == ["CREATE", "EXECUTE"]


def test_self_uses_same_verified_observer_with_no_delegation(aws):
    local = manifest()
    cohort = local["sets"][0]
    cohort["arn"] = cohort["arn"].replace("333333333333", OWNER["account_id"])
    template = build(local, BOOTSTRAP, OBSERVER, EXTERNAL)
    env = template["Resources"]["Collector"]["Properties"]["Environment"]["Variables"]
    assert env["CALL_AS"] == "SELF"
    role = template["Resources"]["CollectorRole"]["Properties"]
    assert "organizations:ListDelegatedAdministrators" not in json.dumps(role)
    assert aws.run(template, lambda _: True)["state"] == "applying"
    assert aws.manifest() == local
    assert aws.run(template)["state"] == "ready"
    aws.observer.update(AssumeRolePolicyDocument=_trust(BOOTSTRAP + "Other", EXTERNAL))
    with pytest.raises(FleetManagerError):
        aws.run(template)
    assert aws.writes == ["CREATE", "EXECUTE"]


@pytest.mark.parametrize("stale", [False, True])
def test_pause_and_resume_update_for_a_new_member_stackset(aws, monkeypatch, stale):
    monkeypatch.setattr(stack.time, "sleep", lambda _: None)
    aws.run(approve=lambda _: True)
    update = desired(2)
    assert aws.run(update, lambda _: False)["state"] == "paused"
    assert aws.writes == ["CREATE", "EXECUTE"]
    aws.mutate = lambda info: info.update(Status="CREATE_IN_PROGRESS")
    assert aws.run(update, lambda _: True)["state"] == "preparing"
    assert aws.manifest() == manifest()
    arn = aws.change["ChangeSetId"]
    aws.change["Status"] = "CREATE_COMPLETE"
    assert aws.run(update)["state"] == "paused"
    assert aws.writes == ["CREATE", "EXECUTE", "UPDATE"]
    if stale:
        aws.current["LastUpdatedTime"] = "external-update"
        with pytest.raises(FleetManagerError):
            aws.run(update, lambda _: True)
        assert aws.writes == ["CREATE", "EXECUTE", "UPDATE"]
    else:
        assert aws.run(update, lambda _: True)["state"] == "applying"
        assert aws.change["ChangeSetId"] == arn
        assert aws.manifest() == manifest(2)
        assert aws.writes == ["CREATE", "EXECUTE", "UPDATE", "EXECUTE"]
