"""Offline regression checks for scoped global names and reviewed replay."""

import json
from copy import deepcopy

import pytest
from test_stackset_deploy import (
    ACCOUNT,
    SET_ARN,
    Provider,
    _members,
    args_for,
    release,
    reviewed_args,
)

from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

ARCHIVE = "opencdr-${Stage}-archive-${AWS::AccountId}"
DASHBOARD = "opencdr-${Stage}-ops"
BUDGET = "opencdr-${Stage}-monthly-cost"
SUFFIX = "-${AWS::Region}"


def _template(template):
    template["Resources"].update(
        ArchiveBucket={
            "Type": "AWS::S3::Bucket",
            "DeletionPolicy": "Retain",
            "UpdateReplacePolicy": "Retain",
            "Properties": {"BucketName": {"Fn::Sub": ARCHIVE}},
        },
        OpsDashboard={
            "Type": "AWS::CloudWatch::Dashboard",
            "Properties": {"DashboardName": {"Fn::Sub": DASHBOARD}},
        },
        CostBudget={
            "Type": "AWS::Budgets::Budget",
            "Properties": {
                "Budget": {
                    "BudgetName": {"Fn::Sub": BUDGET},
                    "CostFilters": {"TagKeyValue": ["Project"]},
                }
            },
        },
    )
    template["Outputs"] = {"Archive": {"Value": {"Ref": "ArchiveBucket"}}}


def _names(template):
    resources = template["Resources"]
    return [
        resources["ArchiveBucket"]["Properties"]["BucketName"]["Fn::Sub"],
        resources["OpsDashboard"]["Properties"]["DashboardName"]["Fn::Sub"],
        resources["CostBudget"]["Properties"]["Budget"]["BudgetName"]["Fn::Sub"],
    ]


@pytest.mark.parametrize("region", ["us-east-1", "us-east-2"])
def test_new_guided_create_and_historical_replay(tmp_path, region):
    build = release(tmp_path / "release", "1.3.1", mutate=_template)
    raw = (build[0] / "template.json").read_bytes()
    aws = Provider()
    aws.s3.get_bucket_location.return_value = {"LocationConstraint": region}
    old = deploy.plan(args_for(build, region=region), aws.session)
    legacy, original, old_zip, old_bytes = deploy.reviewed_source(build[0], old)
    assert "archive_naming" not in legacy and _names(original) == [ARCHIVE, DASHBOARD, BUDGET]
    assert (
        old_bytes
        == json.dumps(
            deploy.materialize(json.loads(raw), legacy["parameters"]),
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    )
    new = deploy.plan(args_for(build, region=region, parallel_create=True), aws.session)
    art, rendered, new_zip, body = deploy.reviewed_source(build[0], new)
    assert art["archive_naming"] == "regional-v1"
    assert art["template_sha256"] == deploy.sha256(body) != legacy["template_sha256"]
    assert art["template_key"].endswith(art["template_sha256"] + ".json")
    assert _names(rendered) == [ARCHIVE + SUFFIX, DASHBOARD + SUFFIX, BUDGET + SUFFIX]
    assert new_zip == old_zip and legacy["runtime_key"] == art["runtime_key"]
    assert art["parameters"] == legacy["parameters"]
    assert rendered["Outputs"] == original["Outputs"]
    expected = json.loads(raw)
    resources = expected["Resources"]
    resources["ArchiveBucket"]["Properties"]["BucketName"]["Fn::Sub"] += SUFFIX
    resources["OpsDashboard"]["Properties"]["DashboardName"]["Fn::Sub"] += SUFFIX
    resources["CostBudget"]["Properties"]["Budget"]["BudgetName"]["Fn::Sub"] += SUFFIX
    assert rendered == deploy.materialize(expected, legacy["parameters"])
    assert (build[0] / "template.json").read_bytes() == raw
    # The bytes chosen by a pre-existing review never depend on the current default.
    assert deploy.reviewed_source(build[0], old)[3] == old_bytes


def test_parallel_preferences_in_old_approval_do_not_adopt_new_renderer(tmp_path):
    aws = Provider()
    build = release(tmp_path / "initial", mutate=_template)
    args = args_for(build, target_account_id=_members(aws, 2), parallel_create=True)
    native = deploy.plan(args, aws.session)
    assert "operation_preferences" in native
    old, _, _, original = deploy.source_template(*build, native["scope"])
    args = reviewed_args(tmp_path / "old.json", native | {"artifact": old}, build)
    restored = deploy.read_plan(args.plan, args.plan_sha256)
    assert deploy.reviewed_source(args.directory, restored)[3] == original


def test_regional_names_do_not_get_two_suffixes_on_upgrade(tmp_path):
    def shipped(template):
        _template(template)
        resources = template["Resources"]
        resources["ArchiveBucket"]["Properties"]["BucketName"]["Fn::Sub"] += SUFFIX
        resources["OpsDashboard"]["Properties"]["DashboardName"]["Fn::Sub"] += SUFFIX
        resources["CostBudget"]["Properties"]["Budget"]["BudgetName"]["Fn::Sub"] += SUFFIX

    aws, _, _ = _create(tmp_path, True)
    build = release(tmp_path / "new", "1.2.4", mutate=shipped)
    update = deploy.plan(args_for(build, stack_set_arn=SET_ARN), aws.session)
    assert (
        deploy.reviewed_source(build[0], update)[3]
        == deploy.source_template(*build, update["scope"])[3]
    )


def _create(tmp_path, regional):
    aws = Provider()
    build = release(tmp_path / "initial", mutate=_template)
    plan = deploy.plan(args_for(build, parallel_create=regional), aws.session)
    args = reviewed_args(tmp_path / "initial.json", plan, build)
    deploy.apply(args, aws.session)
    aws.mark_complete(plan["plan_id"])
    return aws, plan, args


@pytest.mark.parametrize("regional", [False, True])
def test_update_preserves_live_naming_scope_and_pinned_digest(tmp_path, regional):
    aws, plan, _ = _create(tmp_path, regional)
    build = release(tmp_path / "new", "1.2.4", mutate=_template)
    update = deploy.plan(
        args_for(build, stack_set_arn=SET_ARN, parallel_create=not regional), aws.session
    )
    assert update["artifact"].get("archive_naming") == plan["artifact"].get("archive_naming")
    before = json.loads(aws.current["TemplateBody"])
    deploy.apply(reviewed_args(tmp_path / "update.json", update, build), aws.session)
    after = json.loads(aws.current["TemplateBody"])
    assert _names(after) == _names(before)
    assert deploy.runtime_only(before, after)
    assert len(aws.current["Tags"]) == 6


@pytest.mark.parametrize("change", ["marker", "missing", "forged", "template", "key"])
def test_changed_review_blocks_before_writes(tmp_path, change):
    aws = Provider()
    build = release(tmp_path / "release", mutate=_template)
    saved = deploy.plan(args_for(build, parallel_create=change != "forged"), aws.session)
    altered = deepcopy(saved)
    art = altered["artifact"]
    if change == "missing":
        art.pop("archive_naming")
    elif change == "marker":
        art["archive_naming"] = "regional-v2"
    elif change == "forged":
        art["archive_naming"] = "regional-v1"
    elif change == "template":
        art["template_sha256"] = "a" * 64
    else:
        art["template_key"] += ".other"
    with pytest.raises(FleetManagerError):
        deploy.apply(reviewed_args(tmp_path / "plan.json", altered, build), aws.session)
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()


@pytest.mark.parametrize("change", ["template", "tag"])
def test_scope_drift_blocks_upgrade(tmp_path, change):
    aws, _, args = _create(tmp_path, True)
    if change == "tag":
        tag = next(t for t in aws.current["Tags"] if t["Key"] == "opencdr:template-sha256")
        tag["Value"] = "e" * 64
    else:
        aws.current["TemplateBody"] = aws.current["TemplateBody"].replace(ARCHIVE + SUFFIX, ARCHIVE)
    assert not deploy.observe(args, aws.session)["deployment_verified"]
    build = release(tmp_path / "next", "1.2.4", mutate=_template)
    with pytest.raises(FleetManagerError):
        deploy.plan(args_for(build, stack_set_arn=SET_ARN), aws.session)
    aws.cfn.update_stack_set.assert_not_called()


@pytest.mark.parametrize("change", ["shape", "alias", "dashboard", "budget", "collision", "long"])
def test_unknown_or_unsafe_name_fails_closed(tmp_path, change):
    def alter(template):
        _template(template)
        resources = template["Resources"]
        if change == "shape":
            resources["ArchiveBucket"]["Properties"]["BucketName"] = "literal"
        if change == "alias":
            template["Outputs"]["Archive"]["Value"] = {"Fn::Sub": ARCHIVE}
        if change == "dashboard":
            resources["OpsDashboard"]["Properties"]["DashboardName"] = "literal"
        if change == "budget":
            resources["CostBudget"]["Properties"]["Budget"]["BudgetName"] = "literal"

    build = release(tmp_path / "new", mutate=alter)
    args = args_for(build, parallel_create=True)
    if change == "collision":
        args.artifact_bucket = f"opencdr-staging-archive-{ACCOUNT}-us-east-1"
    if change == "long":
        args.stage = "s" * 18
        args.region = "us-very-long-region-1"
    with pytest.raises(FleetManagerError):
        deploy.plan(args, Provider().session)
