"""A distinct StackSet may share the regional deployment bucket with an older cohort."""

from copy import deepcopy

import pytest
from test_guided_runtime_access import BUCKET
from test_guided_runtime_access import aws as storage_fixture
from test_stackset_deploy import args_for, release, reviewed_args

from opencdr_deploy import guided_runtime_access as access
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.stackset_runtime_access import guided_runtime_policy, require_runtime_readers

storage = storage_fixture


@pytest.mark.parametrize("same_release", [True, False])
@pytest.mark.parametrize("exact_roles", [True, False])
def test_separate_cohort_keeps_reviewed_zip_grants(tmp_path, request, same_release, exact_roles):
    aws = request.getfixturevalue("storage")
    prior, source = aws.native["scope"], aws.native["artifact"]
    roles = {a: f"arn:aws:iam::{a}:role/stacksets-exec-" + "a" * 32 for a in aws.members}
    policy = access._policy(aws.template)
    policy.update(
        guided_runtime_policy(policy, prior, source, execution_role=roles if exact_roles else None)
    )
    aws.publish()
    expected = deepcopy(aws.template)

    members = ["666666666666", "777777777777"]
    assert set(members).isdisjoint(prior["target_account_id"])
    new = prior | {"stack_set_name": "opencdr-staging-second", "target_account_id": members}
    build = (
        (aws.args.directory, source["manifest_sha256"])
        if same_release
        else release(tmp_path / "other", "1.3.2")
    )
    aws.native = deploy.plan(args_for(build, **new, parallel_create=True), aws.session)
    aws.args = reviewed_args(tmp_path / "second.json", aws.native, build)
    current = aws.native["artifact"]
    assert aws.native["operation"] == "create" and new["stack_set_name"] != prior["stack_set_name"]
    assert (current["runtime_key"] == source["runtime_key"]) is same_release

    proposal = aws.prepare()
    aws.cfn.create_change_set.assert_not_called()
    grant = access.reviewed_grant(aws.native, proposal)
    assert grant["Resource"] == f"arn:aws:s3:::{BUCKET}/{current['runtime_key']}"
    assert grant["Effect"] == "Allow" and grant["Action"] == "s3:GetObject"
    assert grant["Principal"]["AWS"] == [f"arn:aws:iam::{a}:root" for a in members]
    assert grant["Condition"]["StringEquals"] == {"aws:PrincipalOrgID": new["organization_id"]}
    assert grant["Condition"]["Bool"] == {"aws:SecureTransport": "true"}
    assert grant["Condition"]["ArnLike"]["aws:PrincipalArn"] == [
        f"arn:aws:iam::{a}:role/stacksets-exec-" + "?" * 32 for a in members
    ]
    access._policy(expected)["Statement"].append(grant)
    aws.ensure(proposal)
    assert aws.template == expected  # Includes all original denies, grants and bucket settings.
    live = deploy.verify_bucket(aws.s3, new)
    require_runtime_readers(live, prior, source, execution_role=roles)
    require_runtime_readers(live, new, current)
    if not same_release:
        for scope, artifact in ((prior, current), (new, source)):
            with pytest.raises(FleetManagerError, match="s3:GetObject"):
                require_runtime_readers(live, scope, artifact)
    assert aws.prepare() is None
    aws.cfn.create_change_set.assert_called_once()
    aws.cfn.execute_change_set.assert_called_once()
    aws.s3.put_bucket_policy.assert_not_called()
    aws.s3.put_object.assert_not_called()
    aws.cfn.create_stack_set.assert_not_called()
    aws.cfn.create_stack_instances.assert_not_called()
