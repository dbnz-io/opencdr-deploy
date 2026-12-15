"""Only the service-managed StackSet role pair is valid in DescribeStackSet responses."""

import pytest
from test_stackset_deploy import ACCOUNT, ADMIN, Provider, install

from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

ADMIN_ROLE = (
    f"arn:aws:iam::{ADMIN}:role/aws-service-role/"
    "stacksets.cloudformation.amazonaws.com/AWSServiceRoleForCloudFormationStackSetsOrgAdmin"
)
EXEC_ROLE = "stacksets-exec-" + "0123456789abcdef" * 2
ROLES = {"AdministrationRoleARN": ADMIN_ROLE, "ExecutionRoleName": EXEC_ROLE}


def test_default_role_metadata_allows_replay_and_observation_without_custom_roles(tmp_path):
    provider = Provider()
    plan, args = install(tmp_path, provider)
    provider.current.update(ROLES)
    assert deploy.observe(args, provider.session)["deployment_verified"] is True
    assert deploy.apply(args, provider.session)["operation_id"] == plan["plan_id"]
    provider.cfn.create_stack_set.assert_called_once()
    provider.cfn.create_stack_instances.assert_called_once()
    assert ROLES.keys().isdisjoint(provider.cfn.create_stack_set.call_args.kwargs)


@pytest.mark.parametrize(
    "metadata",
    [
        {"AdministrationRoleARN": ADMIN_ROLE},
        {"ExecutionRoleName": EXEC_ROLE},
        {"AdministrationRoleARN": None, "ExecutionRoleName": None},
        {"AdministrationRoleARN": "", "ExecutionRoleName": ""},
        {**ROLES, "PermissionModel": "SELF_MANAGED"},
        {**ROLES, "AdministrationRoleARN": ADMIN_ROLE.replace(ADMIN, ACCOUNT)},
        {**ROLES, "AdministrationRoleARN": ADMIN_ROLE.replace("arn:aws:", "arn:aws-cn:")},
        {**ROLES, "AdministrationRoleARN": ADMIN_ROLE.replace("aws-service-role/", "")},
        {**ROLES, "AdministrationRoleARN": ADMIN_ROLE + "-custom"},
        {**ROLES, "ExecutionRoleName": "custom-role"},
        {**ROLES, "ExecutionRoleName": EXEC_ROLE[:-1]},
        {**ROLES, "ExecutionRoleName": EXEC_ROLE + "0"},
        {**ROLES, "ExecutionRoleName": EXEC_ROLE[:-1] + "F"},
        {**ROLES, "ExecutionRoleName": EXEC_ROLE + "\n"},
    ],
)
def test_nondefault_roles_cannot_be_observed_or_replayed(tmp_path, metadata):
    provider = Provider()
    _, args = install(tmp_path, provider)
    provider.current.update(metadata)
    with pytest.raises(FleetManagerError, match="ownership model"):
        deploy.observe(args, provider.session, include_auto_deploy=True)
    with pytest.raises(FleetManagerError, match="ownership model"):
        deploy.apply(args, provider.session)
    provider.cfn.create_stack_set.assert_called_once()
    provider.cfn.create_stack_instances.assert_called_once()
