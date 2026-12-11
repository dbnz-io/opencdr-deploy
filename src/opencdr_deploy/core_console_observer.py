"""Optional standalone Core role for workspace-scoped Console health checks."""

from copy import deepcopy
from pathlib import Path

from .stackset_deploy import matches, require

SCHEMA = "opencdr.core-iam-connection/v1"
BOOTSTRAP = "CorePlatformBootstrapRoleArn"
EXTERNAL = "CorePlatformExternalId"
ROLE = "CorePlatformObserverRole"
ROLE_OUTPUT = "CorePlatformObserverRoleArn"
ENDPOINT_OUTPUT = "CorePlatformObserverEndpoint"
API = "ApiGatewayRestApi"
POLICY = "ReadCoreObserverStatus"
PATH = "management/observer/status"
BOOTSTRAP_ARN = r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}"
EXTERNAL_ID = r"opencdr-v1-[a-f0-9]{64}"


def _properties(resources, name, kind):
    resource = resources.get(name, {})
    require(resource.get("Type") == kind, "The Core release lacks the native IAM observer")
    return resource["Properties"]


def verify_native_observer(template):
    resources = template["Resources"]
    api = _properties(resources, API, "AWS::ApiGateway::RestApi")
    service = _properties(resources, "ManagementObserverLambdaFunction", "AWS::Lambda::Function")
    observer_parent = {"Fn::GetAtt": [API, "RootResourceId"]}
    observer_path = (
        ("ApiGatewayResourceManagement", "management"),
        ("ApiGatewayResourceManagementObserver", "observer"),
        ("ApiGatewayResourceManagementObserverProxyVar", "{proxy+}"),
    )
    for resource, segment in observer_path:
        properties = _properties(resources, resource, "AWS::ApiGateway::Resource")
        require(
            properties.get("ParentId") == observer_parent
            and properties.get("PathPart") == segment
            and properties.get("RestApiId") == {"Ref": API},
            "The Core release does not use the supported native observer path",
        )
        observer_parent = {"Ref": resource}
    method = _properties(
        resources, "ApiGatewayMethodManagementObserverProxyVarGet", "AWS::ApiGateway::Method"
    )
    integration = method.get("Integration") or {}
    uri = integration.get("Uri", {}).get("Fn::Join", [])
    require(
        api.get("EndpointConfiguration", {}).get("Types") == ["REGIONAL"]
        and not api.get("DisableExecuteApiEndpoint")
        and not any(
            statement.get("Effect") == "Deny"
            for statement in api.get("Policy", {}).get("Statement", [])
        )
        and method.get("RestApiId") == {"Ref": API}
        and method.get("ResourceId") == observer_parent
        and method.get("HttpMethod") == "GET"
        and method.get("AuthorizationType") == "AWS_IAM"
        and method.get("ApiKeyRequired") is False
        and integration.get("Type") == "AWS_PROXY"
        and len(uri) == 2
        and {"Fn::GetAtt": ["ManagementObserverLambdaFunction", "Arn"]} in uri[1]
        and service.get("Handler") == "src.handlers.api.lambda_handler"
        and service.get("Environment", {}).get("Variables", {}).get("OPENCDR_MANAGEMENT_ACCESS")
        == "observer"
        and template["Parameters"].get("LegacyApiEnabled", {}).get("Default") == "false",
        "The release does not provide the supported IAM-only Core observer",
    )


def _trust(bootstrap_role, external_id):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": {"AWS": bootstrap_role},
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
            }
        ],
    }


def _policy(resource):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": resource},
            {"Effect": "Deny", "Action": "execute-api:Invoke", "NotResource": resource},
        ],
    }


def _observer_graph():
    invoke = {
        "Fn::Sub": "arn:${AWS::Partition}:execute-api:${AWS::Region}:"
        f"${{AWS::AccountId}}:${{{API}}}/${{Stage}}/GET/{PATH}"
    }
    return {
        "Parameters": {
            BOOTSTRAP: {"Type": "String", "AllowedPattern": f"^{BOOTSTRAP_ARN}$"},
            EXTERNAL: {"Type": "String", "AllowedPattern": f"^{EXTERNAL_ID}$", "NoEcho": True},
        },
        "Resources": {
            ROLE: {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": {"Fn::Sub": "opencdr-${Stage}-${AWS::Region}-console-observer"},
                    "Description": "Workspace-scoped OpenCDR Console access to Core health only.",
                    "AssumeRolePolicyDocument": _trust({"Ref": BOOTSTRAP}, {"Ref": EXTERNAL}),
                    "Policies": [
                        {
                            "PolicyName": POLICY,
                            "PolicyDocument": _policy(invoke),
                        }
                    ],
                },
            },
        },
        "Outputs": {
            ROLE_OUTPUT: {"Value": {"Fn::GetAtt": [ROLE, "Arn"]}},
            ENDPOINT_OUTPUT: {
                "Value": {
                    "Fn::Sub": f"https://${{{API}}}.execute-api.${{AWS::Region}}."
                    "${AWS::URLSuffix}/${Stage}"
                }
            },
        },
    }


def materialize_native_observer(template, connection):
    """Derive the exact opt-in graph from the pinned native Core release."""
    require(
        isinstance(connection, dict)
        and set(connection) == {"bootstrap_role_arn", "external_id"}
        and matches(BOOTSTRAP_ARN, connection["bootstrap_role_arn"])
        and matches(EXTERNAL_ID, connection["external_id"]),
        "Use the exact workspace-issued private Core bootstrap file",
    )
    verify_native_observer(template)
    template = deepcopy(template)
    for category, values in _observer_graph().items():
        entries = template.setdefault(category, {})
        require(not (entries.keys() & values.keys()), "The Core observer graph already exists")
        entries.update(values)
    for resource in template["Resources"].values():
        if resource["Type"] == "AWS::ApiGateway::ApiKey":
            resource["Properties"]["Enabled"] = False
    return template, {
        BOOTSTRAP: connection["bootstrap_role_arn"],
        EXTERNAL: connection["external_id"],
        "LegacyApiEnabled": "false",
    }


def verify_change_parameters(parameters, connection):
    value = parameters.get(EXTERNAL)
    require(
        parameters.get(BOOTSTRAP) == connection["bootstrap_role_arn"]
        and isinstance(value, str)
        and (value == connection["external_id"] or matches(r"\*{4,1224}", value)),
        "The observed Core observer inputs differ from the reviewed workspace",
    )


def activation_review_parameters(stack):
    return sorted(
        (
            {"ParameterKey": row["ParameterKey"], "ParameterValue": "****"}
            if row["ParameterKey"] == EXTERNAL
            else row
            for row in stack.get("Parameters", [])
        ),
        key=lambda row: row["ParameterKey"],
    )


def has_observer(template):
    """Recognize partial installations as well, to keep a damaged graph fenced."""
    return any(
        key in template.get(category, {})
        for category, values in _observer_graph().items()
        for key in values
    )


def verify_observer_graph(template):
    verify_native_observer(template)
    require(
        all(
            template.get(category, {}).get(key) == expected
            for category, values in _observer_graph().items()
            for key, expected in values.items()
        )
        and all(
            row.get("Properties", {}).get("Enabled") is False
            for row in template["Resources"].values()
            if row["Type"] == "AWS::ApiGateway::ApiKey"
        ),
        "The Core observer graph differs from the reviewed IAM-only installation",
    )


def add_upgrade_arguments(parser):
    parser.add_argument(
        "--core-console-bootstrap",
        type=Path,
        help="Private workspace bootstrap file for preserving a standalone Core observer",
    )
    parser.add_argument("--core-console-bootstrap-sha256", help="Reviewed pin for that exact file")


def upgrade_reference(args):
    path = getattr(args, "core_console_bootstrap", None)
    pin = getattr(args, "core_console_bootstrap_sha256", None)
    if path is None and pin is None:
        return None
    require(
        path is not None and matches(r"[a-f0-9]{64}", pin),
        "Use the exact pinned Core bootstrap file",
    )
    return {"path": str(Path(path).absolute()), "sha256": pin}


def read_upgrade_reference(reference):
    from .guided_install import platform_input_file

    if reference is None:
        return None
    require(
        isinstance(reference, dict)
        and set(reference) == {"path", "sha256"}
        and isinstance(reference["path"], str)
        and Path(reference["path"]).is_absolute()
        and matches(r"[a-f0-9]{64}", reference["sha256"]),
        "Use the exact pinned Core bootstrap file",
    )
    return platform_input_file(reference["path"], reference["sha256"])[0]


def upgrade_input(args):
    return read_upgrade_reference(upgrade_reference(args))


def verify_upgrade_target(session, cfn, stack, template, target, connection):
    from .fleet_api import aws_client

    require(
        connection is not None,
        "This Core has a workspace IAM observer. Use the pinned workspace bootstrap file for "
        "an operation that retains the reviewed observer role and trust.",
    )
    verify_observer_graph(template)
    require(
        stack.get("StackStatus")
        in {"CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"}
        and stack.get("StackName") == f"opencdr-{target['stage']}"
        and any(
            row.get("ParameterKey") == "Stage" and row.get("ParameterValue") == target["stage"]
            for row in stack.get("Parameters", [])
        ),
        "The installed Core stack does not match the reviewed upgrade target",
    )
    connection_bundle(
        cfn,
        aws_client(session, "iam"),
        stack,
        target,
        connection,
        _outputs(stack).get(ENDPOINT_OUTPUT),
    )


def activation_release_template(session, cfn, stack, live, release, parameters, connection):
    """Reconstruct the exact observer overlay before native feed activation."""
    if not has_observer(live):
        require(connection is None, "This Core does not have the reviewed workspace observer")
        return release, parameters
    _, _, _, region, account, _ = stack["StackId"].split(":", 5)
    target = {"region": region, "account_id": account, "stage": parameters.get("Stage")}
    verify_upgrade_target(session, cfn, stack, live, target, connection)
    release, values = materialize_native_observer(release, connection)
    return release, {**parameters, **values}


def verify_upgrade_review(template, review, changes, connection):
    verify_observer_graph(template)
    rows = review.get("Parameters", [])
    parameters = {row["ParameterKey"]: row for row in rows}
    require(
        len(parameters) == len(rows)
        and parameters.get("LegacyApiEnabled", {}).get("ParameterValue") == "false",
        "The Core upgrade must keep legacy API-key access disabled",
    )
    require(
        all(
            parameters.get(key, {}).get("UsePreviousValue") is True
            and (
                parameters[key].get("ParameterValue") in (None, value)
                or (key == EXTERNAL and matches(r"\*{4,1224}", parameters[key]["ParameterValue"]))
            )
            for key, value in (
                (BOOTSTRAP, connection["bootstrap_role_arn"]),
                (EXTERNAL, connection["external_id"]),
            )
        ),
        "The reviewed Core upgrade does not retain the original workspace parameters",
    )
    for change in changes:
        resource = change.get("ResourceChange", {})
        if resource.get("LogicalResourceId") in {ROLE, API}:
            require(
                resource.get("Action") == "Modify" and resource.get("Replacement") == "False",
                "The reviewed Core upgrade could replace its observer role or API endpoint",
            )


def _outputs(stack):
    rows = stack.get("Outputs", [])
    values = {row["OutputKey"]: row["OutputValue"] for row in rows}
    require(len(values) == len(rows), "The Core stack returned ambiguous connection outputs")
    return values


def _role_policy(iam, name, arn, connection, resource):
    role = iam.get_role(RoleName=name).get("Role", {})
    inline = iam.list_role_policies(RoleName=name)
    attached = iam.list_attached_role_policies(RoleName=name)
    expected_trust = _trust(connection["bootstrap_role_arn"], connection["external_id"])
    require(
        role.get("RoleName") == name
        and role.get("Arn") == arn
        and role.get("AssumeRolePolicyDocument") == expected_trust
        and inline.get("PolicyNames") == [POLICY]
        and not inline.get("IsTruncated")
        and attached.get("AttachedPolicies") == []
        and not attached.get("IsTruncated"),
        "The live Core observer IAM trust or policy inventory differs from the reviewed graph",
    )
    policy = iam.get_role_policy(RoleName=name, PolicyName=POLICY)
    require(
        policy.get("RoleName") == name
        and policy.get("PolicyName") == POLICY
        and policy.get("PolicyDocument") == _policy(resource),
        "The deployed Core observer role is not confined to the exact health route",
    )


def connection_bundle(cfn, iam, stack, target, connection, observed_endpoint):
    """Read exact stack resources and verify the observer role before local export."""
    account, region, stage = (target[key] for key in ("account_id", "region", "stage"))
    stack_id = stack["StackId"]
    outputs = _outputs(stack)
    role = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=ROLE).get(
        "StackResourceDetail", {}
    )
    api = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=API).get(
        "StackResourceDetail", {}
    )
    role_name = role.get("PhysicalResourceId")
    api_id = api.get("PhysicalResourceId")
    require(
        api.get("ResourceType") == "AWS::ApiGateway::RestApi"
        and api.get("StackId") == stack_id
        and api.get("LogicalResourceId") == API
        and matches(r"[a-z0-9]{8,20}", api_id)
        and role.get("ResourceType") == "AWS::IAM::Role"
        and role.get("StackId") == stack_id
        and role.get("LogicalResourceId") == ROLE
        and role_name == f"opencdr-{stage}-{region}-console-observer",
        "Could not verify the exact Core API and observer role stack resources",
    )
    endpoint = f"https://{api_id}.execute-api.{region}.amazonaws.com/{stage}"
    role_arn = f"arn:aws:iam::{account}:role/{role_name}"
    params = {row["ParameterKey"]: row.get("ParameterValue") for row in stack.get("Parameters", [])}
    require(
        stack_id.startswith(f"arn:aws:cloudformation:{region}:{account}:stack/opencdr-{stage}/")
        and outputs.get(ENDPOINT_OUTPUT) == endpoint == observed_endpoint
        and outputs.get(ROLE_OUTPUT) == role_arn
        and params.get("LegacyApiEnabled") == "false",
        "The Core observer outputs or legacy API setting differ from the reviewed installation",
    )
    verify_change_parameters(params, connection)
    resource = f"arn:aws:execute-api:{region}:{account}:{api_id}/{stage}/GET/{PATH}"
    _role_policy(iam, role_name, role_arn, connection, resource)
    return {
        "schema": SCHEMA,
        "endpoint": endpoint,
        "accountId": account,
        "region": region,
        "stage": stage,
        "roleArn": role_arn,
        "externalId": connection["external_id"],
    }
