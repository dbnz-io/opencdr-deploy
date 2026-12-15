"""Synthetic member profiles only. Every client is restricted to metadata reads."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock, call
from uuid import UUID

import pytest
from botocore.exceptions import ClientError
from test_stackset_deploy import ACCOUNT, REGION, args_for, release

from opencdr_deploy import cohort_members
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

OTHER = "444444444444"
ACCOUNTS = [ACCOUNT, OTHER]
PROFILES = {ACCOUNT: "first", OTHER: "second"}
GENERATED = "StackSet-opencdr-prod-scope-Aa01"
RETAIN = {"DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain"}


def _error(method, code, status):
    return ClientError(
        {
            "Error": {"Code": code, "Message": "private service detail"},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        method,
    )


def _session(account):
    sts = Mock(spec_set=["get_caller_identity"])
    cfn = Mock(spec_set=["list_stacks", "describe_stacks"])
    ddb = Mock(spec_set=["describe_table"])
    s3 = Mock(spec_set=["get_bucket_tagging"])
    clients = {"sts": sts, "cloudformation": cfn, "s3": s3, "dynamodb": ddb}

    def client(service, *, config):
        assert config.ignore_configured_endpoint_urls is True
        return clients[service]

    sts.get_caller_identity.return_value = {
        "Account": account,
        "Arn": f"arn:aws:sts::{account}:assumed-role/operator/test",
    }
    cfn.list_stacks.return_value = {"StackSummaries": []}
    ddb.describe_table.side_effect = _error("DescribeTable", "ResourceNotFoundException", 400)
    s3.get_bucket_tagging.side_effect = _error("GetBucketTagging", "NoSuchBucket", 404)
    return SimpleNamespace(region_name=REGION, client=client, sts=sts, cfn=cfn, s3=s3, ddb=ddb)


@pytest.fixture
def aws(monkeypatch):
    sessions = {PROFILES[a]: _session(a) for a in ACCOUNTS}

    def session(*, profile_name, region_name):
        assert region_name == REGION
        return sessions[profile_name]

    opened = Mock(side_effect=session)
    monkeypatch.setattr(deploy, "open_session", opened)
    return SimpleNamespace(first=sessions["first"], second=sessions["second"], opened=opened)


def _check(template=None):
    return cohort_members.check(PROFILES, REGION, "prod", ACCOUNTS, template=template)


def _stack(name=GENERATED, status="CREATE_COMPLETE"):
    return {
        "StackName": name,
        "StackStatus": status,
        "StackId": f"arn:aws:cloudformation:{REGION}:{OTHER}:stack/{name}/{UUID(int=1)}",
    }


def _existing(aws, name=GENERATED, stage="prod", status="CREATE_COMPLETE"):
    cfn = aws.second.cfn
    row = _stack(name, status)
    entry = row | {"Parameters": [{"ParameterKey": "Stage", "ParameterValue": stage}]}
    cfn.list_stacks.side_effect = [
        {"StackSummaries": [_stack("unrelated")], "NextToken": "next"},
        {"StackSummaries": [row]},
    ]
    cfn.describe_stacks.return_value = {"Stacks": [entry]}
    return entry


def _template(path, regional=True):
    def mutate(template):
        resources = template["Resources"]
        resources["Data"]["Properties"]["TableName"] = {"Fn::Sub": "opencdr-${Stage}-cases"}
        resources["Another"] = {
            **RETAIN,
            "Type": "AWS::DynamoDB::Table",
            "Properties": {"TableName": "fixed-data"},
        }
        for key, name in (
            ("IngestionBucket", "opencdr-${Stage}-ingestion-${AWS::AccountId}-${AWS::Region}"),
            ("ArchiveBucket", "opencdr-${Stage}-archive-${AWS::AccountId}"),
        ):
            resources[key] = {
                **RETAIN,
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": {"Fn::Sub": name}},
            }
        resources["LibraryBucket"] = {**RETAIN, "Type": "AWS::S3::Bucket"}

    files = release(path / "release", mutate=mutate)
    args = args_for(files, stage="prod", target_account_id=ACCOUNTS)
    scope = {k: getattr(args, k) for k in deploy.SCOPE_FIELDS}
    return deploy.source_template(*files, scope, regional_archive=regional)[1]


@pytest.mark.parametrize("regional", [False, True])
def test_uses_rendered_release_and_skips_generated_names(aws, tmp_path, regional):
    template = _template(tmp_path, regional)
    before = deepcopy(template)
    assert _check(template) is True
    assert template == before
    assert aws.opened.call_args_list == [
        call(profile_name=PROFILES[a], region_name=REGION) for a in ACCOUNTS
    ]
    for member, account in ((aws.first, ACCOUNT), (aws.second, OTHER)):
        member.sts.get_caller_identity.assert_called_once_with()
        assert member.ddb.describe_table.call_args_list == [
            call(TableName="fixed-data"),
            call(TableName="opencdr-prod-cases"),
        ]
        archive = f"opencdr-prod-archive-{account}" + (f"-{REGION}" if regional else "")
        assert member.s3.get_bucket_tagging.call_args_list == [
            call(Bucket=archive, ExpectedBucketOwner=account),
            call(Bucket=f"opencdr-prod-ingestion-{account}-{REGION}", ExpectedBucketOwner=account),
        ]


@pytest.mark.parametrize(
    "name,stage,status",
    [
        (GENERATED, "prod-x", "CREATE_COMPLETE"),
        ("StackSet-control-tower-any", "prod", "UPDATE_COMPLETE"),
        ("opencdr-prod", "prod", "DELETE_COMPLETE"),
        (GENERATED, "prod", "DELETE_COMPLETE"),
        ("opencdr-fleet-manager-prod", "prod", "CREATE_COMPLETE"),
    ],
)
def test_observes_stage_instead_of_prefix_or_unrelated_stacks(aws, name, stage, status):
    _existing(aws, name, stage, status)
    assert _check() is True
    assert aws.second.cfn.list_stacks.call_args_list == [call(), call(NextToken="next")]
    assert not aws.second.ddb.method_calls and not aws.second.s3.method_calls
    if status == "DELETE_COMPLETE":
        aws.second.cfn.describe_stacks.assert_not_called()


@pytest.mark.parametrize(
    "name,status",
    [
        (GENERATED, "CREATE_COMPLETE"),
        (GENERATED, "ROLLBACK_COMPLETE"),
        ("StackSet-opencdr-test-ABC", "DELETE_IN_PROGRESS"),
        ("opencdr-prod", "REVIEW_IN_PROGRESS"),
        ("opencdr-prod", "DELETE_FAILED"),
    ],
)
def test_existing_member_even_on_last_page_stops_the_new_cohort(aws, name, status):
    row = _existing(aws, name, status=status)
    with pytest.raises(FleetManagerError, match="already exists") as exc:
        _check()
    assert OTHER in str(exc.value) and REGION in str(exc.value)
    if name == GENERATED:
        aws.second.cfn.describe_stacks.assert_called_once_with(StackName=row["StackId"])


@pytest.mark.parametrize("signal", ["tags", "artifact", "parameters"])
def test_custom_stackset_name_does_not_hide_core(aws, signal):
    row = _existing(aws, "StackSet-custom-name-01")
    if signal == "tags":
        row["Tags"] = [{"Key": "opencdr:manager", "Value": "opencdr-deploy-stacksets-v1"}]
    elif signal == "artifact":
        row["Parameters"].append(
            {
                "ParameterKey": "ArtifactKey",
                "ParameterValue": deploy.PREFIX + "opencdr/1.3.1/runtime.zip",
            }
        )
    else:
        row["Parameters"].extend(
            {"ParameterKey": k, "ParameterValue": "false"}
            for k in ("ManagementPrincipalArns", "LegacyApiEnabled", "PreserveRoleNames")
        )
    with pytest.raises(FleetManagerError, match="already exists"):
        _check()


@pytest.mark.parametrize(
    "profiles,accounts",
    [
        ({}, []),
        (PROFILES, [ACCOUNT, ACCOUNT]),
        (PROFILES, [ACCOUNT]),
        ({ACCOUNT: "one"}, ACCOUNTS),
        ({ACCOUNT: "\n"}, [ACCOUNT]),
        ({"123": "invalid"}, ["123"]),
    ],
)
def test_rejects_unverified_member_scope_before_opening_profile(aws, profiles, accounts):
    with pytest.raises(FleetManagerError):
        cohort_members.check(profiles, REGION, "prod", accounts)
    aws.opened.assert_not_called()


@pytest.mark.parametrize("drift", ["account", "arn", "partition", "region", "unavailable"])
def test_member_identity_is_exact_before_cfn_reads(aws, drift):
    identity = aws.first.sts.get_caller_identity.return_value
    if drift == "account":
        identity["Account"] = OTHER
    elif drift == "arn":
        identity["Arn"] = identity["Arn"].replace(ACCOUNT, OTHER)
    elif drift == "partition":
        identity["Arn"] = identity["Arn"].replace("arn:aws:", "arn:aws-cn:")
    elif drift == "region":
        aws.first.region_name = "eu-west-1"
    else:
        aws.first.sts.get_caller_identity.side_effect = _error(
            "GetCallerIdentity", "AccessDenied", 403
        )
    with pytest.raises(FleetManagerError, match="sts:GetCallerIdentity") as exc:
        _check()
    assert "private" not in str(exc.value)
    assert not aws.first.cfn.method_calls and not aws.second.sts.method_calls


@pytest.mark.parametrize(
    "drift",
    [
        "no-stage",
        "duplicate-stage",
        "masked-stage",
        "stack-arn",
        "account",
        "status",
        "missing-page",
        "repeat-token",
        "duplicated",
        "denied",
        "incomplete",
        "unreadable",
    ],
)
def test_incomplete_or_changed_stack_inventory_cannot_mean_available(aws, drift):
    cfn = aws.second.cfn
    row = _existing(aws, stage="test")
    if drift == "no-stage":
        del row["Parameters"]
    elif drift == "duplicate-stage":
        row["Parameters"].append(row["Parameters"][0])
    elif drift == "masked-stage":
        row["Parameters"][0]["ParameterValue"] = "****"
    elif drift == "stack-arn":
        row["StackId"] += "different"
    elif drift == "account":
        cfn.list_stacks.side_effect = [
            {"StackSummaries": [row | {"StackId": row["StackId"].replace(OTHER, ACCOUNT)}]}
        ]
    elif drift == "status":
        row["StackStatus"] = "UPDATE_IN_PROGRESS"
    elif drift == "missing-page":
        cfn.list_stacks.side_effect = [{}]
    elif drift == "repeat-token":
        cfn.list_stacks.side_effect = [{"StackSummaries": [], "NextToken": "loop"}] * 2
    elif drift == "duplicated":
        cfn.list_stacks.side_effect = [{"StackSummaries": [_stack(), _stack()]}]
    elif drift == "denied":
        cfn.list_stacks.side_effect = _error("ListStacks", "AccessDenied", 403)
    elif drift == "incomplete":
        cfn.describe_stacks.return_value["NextToken"] = "more"
    else:
        cfn.describe_stacks.side_effect = _error("DescribeStacks", "AccessDenied", 403)
    with pytest.raises(FleetManagerError, match="cloudformation:ListStacks") as exc:
        _check()
    assert "private" not in str(exc.value)


@pytest.mark.parametrize(
    "service,response,information",
    [
        ("table", {"Table": {}}, "already uses"),
        ("table", _error("DescribeTable", "AccessDenied", 403), "dynamodb:DescribeTable"),
        ("table", _error("GetItem", "ResourceNotFoundException", 404), "dynamodb:DescribeTable"),
        (
            "table",
            _error("DescribeTable", "ResourceNotFoundException", 403),
            "dynamodb:DescribeTable",
        ),
        ("bucket", {"TagSet": []}, "already uses"),
        ("bucket", _error("GetBucketTagging", "NoSuchTagSet", 404), "already uses"),
        ("bucket", _error("GetBucketTagging", "AccessDenied", 403), "s3:GetBucketTagging"),
        ("bucket", _error("GetBucketTagging", "NoSuchBucket", 403), "s3:GetBucketTagging"),
        ("bucket", _error("GetBucketTagging", "404", 404), "s3:GetBucketTagging"),
        ("bucket", _error("HeadBucket", "NoSuchBucket", 404), "s3:GetBucketTagging"),
    ],
)
def test_retained_storage_or_uncertain_absence_blocks(
    aws, tmp_path, service, response, information
):
    if service == "table":
        aws.second.ddb.describe_table.side_effect = [response]
    else:
        aws.second.s3.get_bucket_tagging.side_effect = [response]
    with pytest.raises(FleetManagerError, match=information) as exc:
        _check(_template(tmp_path))
    assert OTHER in str(exc.value) and "private" not in str(exc.value)


@pytest.mark.parametrize(
    "bad", [{"Fn::Sub": "opencdr-${Unknown}"}, {"Ref": "Unsupported"}, "bad/name"]
)
def test_unknown_fixed_names_are_not_skipped(aws, tmp_path, bad):
    template = _template(tmp_path)
    template["Resources"]["ArchiveBucket"]["Properties"]["BucketName"] = bad
    with pytest.raises(FleetManagerError, match="template"):
        _check(template)
    assert not aws.first.ddb.method_calls and not aws.first.s3.method_calls


@pytest.mark.parametrize("region,stage", [("invalid", "prod"), (REGION, "bad/stage")])
def test_invalid_region_or_stage_does_not_open_member(aws, region, stage):
    with pytest.raises(FleetManagerError):
        cohort_members.check(PROFILES, region, stage, ACCOUNTS)
    aws.opened.assert_not_called()


def test_deleted_stack_does_not_clear_retained_storage(aws, tmp_path):
    _existing(aws, status="DELETE_COMPLETE")
    aws.second.s3.get_bucket_tagging.side_effect = [
        _error("GetBucketTagging", "NoSuchBucket", 404),
        {"TagSet": []},
    ]
    with pytest.raises(FleetManagerError, match="IngestionBucket"):
        _check(_template(tmp_path))
    aws.second.cfn.describe_stacks.assert_not_called()
    assert aws.second.s3.get_bucket_tagging.call_args == call(
        Bucket=f"opencdr-prod-ingestion-{OTHER}-{REGION}", ExpectedBucketOwner=OTHER
    )


def test_conflict_stops_before_next_member_or_storage(aws, tmp_path):
    row = _stack("opencdr-prod")
    row["StackId"] = row["StackId"].replace(OTHER, ACCOUNT)
    aws.first.cfn.list_stacks.return_value = {"StackSummaries": [row]}
    with pytest.raises(FleetManagerError, match="already exists"):
        _check(_template(tmp_path))
    assert not aws.first.ddb.method_calls and not aws.first.s3.method_calls
    aws.second.sts.get_caller_identity.assert_not_called()
