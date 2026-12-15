"""Offline checks for name collisions before Fleet Manager preparation."""

from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from opencdr_deploy.fleet_api import FleetManagerError
from opencdr_deploy.fleet_table_check import conflicts
from opencdr_deploy.regional_preflight import AWS_CONFIG

TARGET = {"account_id": "123456789012", "region": "us-east-2", "stage": "test-2"}
PREFIX = "opencdr-fleet-manager-test-2-"
ARN = "arn:aws:dynamodb:us-east-2:123456789012:table/"


def resource(suffix):
    return {
        "Type": "AWS::DynamoDB::Table",
        "Properties": {"TableName": {"Fn::Sub": "opencdr-fleet-manager-${Stage}-" + suffix}},
    }


def describe(name):
    return {"Table": {"TableName": name, "TableArn": ARN + name}}


def failure(code, operation="DescribeTable"):
    return ClientError({"Error": {"Code": code, "Message": "private detail"}}, operation)


def test_only_reports_exact_matching_names_in_sorted_logical_order():
    suffixes = {
        "StatusTable": "status",
        "RegistryTable": "agents",
        "ConfigurationTable": "configuration",
        "RolloutTable": "rollouts",
        "DetectionTable": "detections",
        "CaseTable": "cases",
        "LibraryTable": "library",
        "NotificationTable": "notifications",
    }
    template = {"Resources": {key: resource(value) for key, value in suffixes.items()}}
    session = Mock()
    client = session.client.return_value

    def check(*, TableName):
        if TableName in {PREFIX + "status", PREFIX + "configuration"}:
            raise failure("ResourceNotFoundException")
        return describe(TableName)

    client.describe_table.side_effect = check
    assert conflicts(session, TARGET, template) == (
        "CaseTable",
        "DetectionTable",
        "LibraryTable",
        "NotificationTable",
        "RegistryTable",
        "RolloutTable",
    )
    session.client.assert_called_once_with("dynamodb", region_name="us-east-2", config=AWS_CONFIG)
    assert client.method_calls == [
        call.describe_table(TableName=PREFIX + suffixes[key]) for key in sorted(suffixes)
    ]


def test_no_client_for_conditional_dynamic_and_unrelated_names():
    session = Mock()
    generated = {"Type": "AWS::DynamoDB::Table"}
    template = {
        "Resources": {
            "Generated": generated,
            "Conditional": {**resource("cases"), "Condition": "Optional"},
            "Unrelated": {**resource("status"), "Type": "AWS::S3::Bucket"},
            "Literal": {**generated, "Properties": {"TableName": PREFIX + "status"}},
            "OutsideFleet": resource("other"),
            "Dynamic": resource("${Service}"),
            "Mapped": {**generated, "Properties": {"TableName": {"Fn::Sub": ["name", {}]}}},
        }
    }
    assert conflicts(session, TARGET, template) == ()
    session.client.assert_not_called()


def test_absent_only_when_describe_table_reports_exact_not_found():
    session = Mock()
    session.client.return_value.describe_table.side_effect = failure("ResourceNotFoundException")
    assert conflicts(session, TARGET, {"Resources": {"RegistryTable": resource("agents")}}) == ()


@pytest.mark.parametrize(
    "failure_or_response",
    [
        failure("AccessDeniedException"),
        failure("ResourceNotFoundException", "OtherOperation"),
        failure("ResourceNotFound"),
        failure("ThrottlingException"),
        EndpointConnectionError(endpoint_url="https://private.example.test"),
        {},
        {"Table": None},
        {"Table": {"TableName": PREFIX + "status"}},
        {"Table": {"TableName": "other", "TableArn": ARN + PREFIX + "status"}},
        *[
            {"Table": {"TableName": PREFIX + "status", "TableArn": arn + PREFIX + "status"}}
            for arn in (
                ARN.replace("us-east-2", "us-east-1"),
                ARN.replace("123456789012", "123456789013"),
                ARN + "other-",
            )
        ],
    ],
)
def test_incomplete_check_rejects_partial_results_without_raw_errors(failure_or_response):
    session = Mock()
    client = session.client.return_value
    client.describe_table.side_effect = [describe(PREFIX + "agents"), failure_or_response]
    template = {
        "Resources": {"RegistryTable": resource("agents"), "StatusTable": resource("status")}
    }
    with pytest.raises(FleetManagerError, match="dynamodb:DescribeTable") as error:
        conflicts(session, TARGET, template)
    assert "private" not in str(error.value)
    assert client.describe_table.call_count == 2
