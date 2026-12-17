"""Create isolated read-only grants for legacy Fleets and additional workspaces."""

import json
import re
from argparse import Namespace
from pathlib import Path
from uuid import uuid4

from . import artifacts, guided_fleet_reuse
from . import fleet_control_plane as link
from . import guided_install as guide

API = "ApiGatewayRestApi"
PROXY = "ApiGatewayResourceManagementObserverProxyVar"
FUNCTION = "ManagementObserverLambdaFunction"
OBSERVER_PATH = "/management/observer/{proxy+}"
UNSUPPORTED = (
    "This Fleet release lacks the supported IAM observer API. "
    "Upgrade to a compatible Fleet release before connecting it to the Control Plane."
)


def companion_name(fleet_stack_id, workspace_sha256=None):
    """Keep the historical first name, and separate later grants by the full pair."""
    identity = {"fleet_stack_id": fleet_stack_id}
    if workspace_sha256 is not None:
        guide.require(guide.matches(guide.SHA, workspace_sha256), "Invalid workspace selection.")
        identity["workspace_sha256"] = workspace_sha256
    return "opencdr-fleet-workspace-" + link.digest(identity)[:24]


def journal_plan(args):
    """Return a file prefix only. Never replace the source installation plan."""
    selected = getattr(args, "workspace_sha256", None)
    stack_id = getattr(args, "workspace_stack_id", None)
    if selected is None and stack_id is None:
        return args.plan
    guide.require(
        bool(stack_id) and guide.matches(guide.SHA, selected),
        "Reopen this workspace with the original Fleet plan and workspace values.",
    )
    return Path(f"{args.plan}.{companion_name(stack_id, selected)}")


def journal_args(args):
    """Use this namespace solely for the private connection export."""
    return Namespace(**{**vars(args), "plan": journal_plan(args)})


def _pair(bootstrap, external):
    guide.require(
        guide.matches(guide.CONSOLE_ROLE, bootstrap)
        and guide.matches(guide.CONSOLE_EXTERNAL_ID, external),
        "Check the workspace Role ARN and External ID.",
    )
    return link._workspace_digest(bootstrap, external)


def _verified_parent(args, config, stack, scope, selected):
    # Always read the original journal. A saved file alone never proves a live connection.
    parent = Namespace(plan=args.plan, plan_sha256=args.plan_sha256)
    bundle = link.verified_bundle(parent, config)
    role = link._parameter_rows(stack).get(link.BOOTSTRAP, {}).get("ParameterValue")
    if link.OUTPUT not in link._outputs(stack):
        attempt = link._attempt(parent, scope)
        guide.require(attempt is not None, "Verify the original Fleet workspace first.")
        role = attempt["bootstrap_role_arn"]
    pair = _pair(role, bundle["externalId"])
    guide.require(pair != selected, "This workspace is already connected. Use its existing JSON.")
    path = guide.companion(parent.plan, "fleet", "connection.json")
    if path.exists() or path.is_symlink():
        guide.require(
            guide.encode(guide.read_json(path, private=True)) == guide.encode(bundle),
            "The original workspace file differs from the verified Fleet connection.",
        )
    return link.digest({"workspace_sha256": pair, "bundle": bundle})


def additional_args(args, config, bootstrap, external):
    """Select a separate, resumable grant on a Fleet with a verified first connection."""
    guide.require(journal_plan(args) == args.plan, "Choose the original Fleet installation.")
    selected = _pair(bootstrap, external)
    _, _, stack, scope = link._live(args, config)
    parent = _verified_parent(args, config, stack, scope, selected)
    result = Namespace(**vars(args))
    result.workspace_sha256 = selected
    result.workspace_stack_id = stack["StackId"]
    result.workspace_parent_sha256 = parent
    return result


def _properties(resources, name, kind):
    row = resources.get(name, {})
    guide.require(row.get("Type") == kind and "Condition" not in row, UNSUPPORTED)
    return row.get("Properties", {})


def _require_observer_route(template):
    resources = template.get("Resources", {})
    api = _properties(resources, API, "AWS::ApiGateway::RestApi")
    parent = {"Fn::GetAtt": [API, "RootResourceId"]}
    for name, segment in (
        ("ApiGatewayResourceManagement", "management"),
        ("ApiGatewayResourceManagementObserver", "observer"),
        (PROXY, "{proxy+}"),
    ):
        path = _properties(resources, name, "AWS::ApiGateway::Resource")
        guide.require(
            path.get("ParentId") == parent
            and path.get("RestApiId") == {"Ref": API}
            and path.get("PathPart") == segment,
            UNSUPPORTED,
        )
        parent = {"Ref": name}
    method = _properties(
        resources, "ApiGatewayMethodManagementObserverProxyVarAny", "AWS::ApiGateway::Method"
    )
    handler = _properties(resources, FUNCTION, "AWS::Lambda::Function")
    guide.require(
        "Transform" not in template
        and api.get("EndpointConfiguration", {}).get("Types") == ["REGIONAL"]
        and api.get("DisableExecuteApiEndpoint", False) is False
        and api.get("Policy") in (None, "")
        and method.get("RestApiId") == {"Ref": API}
        and method.get("ResourceId") == parent
        and method.get("HttpMethod") == "ANY"
        and method.get("AuthorizationType") == "AWS_IAM"
        and method.get("ApiKeyRequired") is False
        and method.get("Integration")
        == {
            "Type": "AWS_PROXY",
            "IntegrationHttpMethod": "POST",
            "Uri": {
                "Fn::Join": [
                    "",
                    [
                        "arn:",
                        {"Ref": "AWS::Partition"},
                        ":apigateway:",
                        {"Ref": "AWS::Region"},
                        ":lambda:path/2015-03-31/functions/",
                        {"Fn::GetAtt": [FUNCTION, "Arn"]},
                        "/invocations",
                    ],
                ]
            },
        }
        and handler.get("Handler") == "opencdr_fleet.handlers.api"
        and handler.get("Environment", {}).get("Variables", {}).get("FLEET_MANAGEMENT_ACCESS")
        == "observer",
        UNSUPPORTED,
    )


def _deployed_route(session, api, stage, deployment_id):
    gateway = link.aws_client(session, "apigateway")
    read = guided_fleet_reuse.scoped_read
    rest = read("apigateway:GET", gateway.get_rest_api, restApiId=api)
    current = read("apigateway:GET", gateway.get_stage, restApiId=api, stageName=stage)
    guide.require(
        rest.get("id") == api
        and rest.get("endpointConfiguration", {}).get("types") == ["REGIONAL"]
        and rest.get("disableExecuteApiEndpoint", False) is False
        and rest.get("policy") in (None, "")
        and current.get("stageName") == stage
        and current.get("deploymentId") == deployment_id
        and guide.matches(r"[a-z0-9]{1,32}", deployment_id)
        and not current.get("canarySettings")
        and not current.get("variables"),
        "The live Fleet API stage differs from the supported observer setup.",
    )
    deployment = read(
        "apigateway:GET",
        gateway.get_deployment,
        restApiId=api,
        deploymentId=deployment_id,
        embed=["apisummary"],
    )
    methods = deployment.get("apiSummary")
    guide.require(
        deployment.get("id") == deployment_id
        and isinstance(methods, dict)
        and {
            path
            for path in methods
            if path == "/management/observer" or path.startswith("/management/observer/")
        }
        == {OBSERVER_PATH}
        and methods[OBSERVER_PATH]
        == {"ANY": {"authorizationType": "AWS_IAM", "apiKeyRequired": False}},
        "AWS could not verify the IAM-only observer route on the deployed Fleet API.",
    )


def _deployment_resource(template):
    candidates = [
        name
        for name, row in template["Resources"].items()
        if row.get("Type") == "AWS::ApiGateway::Deployment"
        and row.get("Properties", {}).get("RestApiId") == {"Ref": API}
        and row.get("Properties", {}).get("StageName") == {"Ref": "Stage"}
        and "ApiGatewayMethodManagementObserverProxyVarAny" in row.get("DependsOn", [])
    ]
    guide.require(len(candidates) == 1, UNSUPPORTED)
    return candidates[0]


def _template(target, original_stack, endpoint, api, deployment):
    account, region, stage = (target[key] for key in ("account_id", "region", "stage"))
    prefix = f"arn:aws:execute-api:{region}:{account}:{api}/{stage}/GET/management/observer/v1/"
    bundle = {
        "version": 1,
        "endpoint": endpoint,
        "accountId": account,
        "region": region,
        "stage": stage,
        "roleArn": "$" + f"{{{link.ROLE}.Arn}}",
        "externalId": "$" + f"{{{link.EXTERNAL}}}",
    }
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "OpenCDR read-only workspace connection for an existing Fleet Manager",
        "Metadata": {"OpenCDR": {"FleetStackId": original_stack, "ApiDeploymentId": deployment}},
        "Parameters": {
            link.BOOTSTRAP: {"Type": "String", "AllowedPattern": f"^{guide.CONSOLE_ROLE}$"},
            link.EXTERNAL: {
                "Type": "String",
                "NoEcho": True,
                "AllowedPattern": f"^{guide.CONSOLE_EXTERNAL_ID}$",
            },
        },
        "Resources": {
            link.ROLE: {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": link._trust(
                        {"Ref": link.BOOTSTRAP}, {"Ref": link.EXTERNAL}
                    ),
                    "Policies": [
                        {
                            "PolicyName": link.POLICY,
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "execute-api:Invoke",
                                        "Resource": [prefix + route for route in link.ROUTES],
                                    }
                                ],
                            },
                        }
                    ],
                },
            },
            link.SECRET: {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {
                    "SecretString": {"Fn::Sub": json.dumps(bundle, separators=(",", ":"))}
                },
            },
        },
        "Outputs": {link.OUTPUT: {"Value": {"Ref": link.SECRET}}},
    }


class Companion:
    def __init__(self, args, config, session, cfn, original, scope, original_template):
        self.args, self.session, self.cfn, self.original = args, session, cfn, original
        self.target, self.scope = config["fleet"], scope
        self.config = config
        self.selected = getattr(args, "workspace_sha256", None)
        guide.require(
            original.get("StackStatus") in link.STABLE, "Verify the deployed Fleet first."
        )
        if self.selected is not None:
            guide.require(
                getattr(args, "workspace_stack_id", None)
                == original["StackId"]
                == scope["stack_id"]
                and guide.matches(guide.SHA, getattr(args, "workspace_parent_sha256", None)),
                "This workspace selection belongs to another Fleet installation.",
            )
        if self.selected is not None and link.OUTPUT in link._outputs(original):
            link._require_observer_template(original_template, self.target["stage"])
        else:
            guide.require(
                not (guide.PLATFORM_FIELDS & self.target.keys())
                and not ({link.BOOTSTRAP, link.EXTERNAL} & link._parameter_rows(original).keys())
                and link.OUTPUT not in link._outputs(original),
                "The Fleet has incomplete native workspace settings. "
                "Verify its original stack first.",
            )
        _require_observer_route(original_template)
        self.endpoint = guide.console_connection_endpoint(
            link._outputs(original).get("FleetManagerApiUrl"), self.target
        )
        api = guided_fleet_reuse.stack_resource(
            cfn, original["StackId"], API, "AWS::ApiGateway::RestApi"
        )
        guide.require(
            self.endpoint.startswith(f"https://{api}.execute-api."),
            "The Fleet endpoint is outside the reviewed physical API.",
        )
        deployment = guided_fleet_reuse.stack_resource(
            cfn,
            original["StackId"],
            _deployment_resource(original_template),
            "AWS::ApiGateway::Deployment",
        )
        _deployed_route(session, api, self.target["stage"], deployment)
        self.name = companion_name(original["StackId"], self.selected)
        self.template = _template(self.target, original["StackId"], self.endpoint, api, deployment)
        self.binding = {"stack_name": self.name, "template_sha256": link.digest(self.template)}
        if self.selected is not None:
            self.binding["parent_sha256"] = args.workspace_parent_sha256

    def _check_parent(self):
        if self.selected is not None:
            parent = _verified_parent(
                self.args, self.config, self.original, self.scope, self.selected
            )
            guide.require(
                parent == self.args.workspace_parent_sha256,
                "The original Fleet connection changed. Verify it before continuing.",
            )

    def _state(self, state, **data):
        return {"state": state, "companion_stack": self.name, **data}

    def _attempt(self):
        attempt = link._attempt(self.args, self.scope)
        guide.require(
            attempt is None
            or (
                attempt.get("companion") == self.binding
                and (self.selected is None or attempt["workspace_sha256"] == self.selected)
            ),
            "The saved workspace review differs from the verified Fleet observer deployment.",
        )
        return attempt

    def _checked_ack(self, attempt, stack_id, arn):
        prefix = guide.stack_prefix(self.target, self.name)
        guide.require(
            isinstance(stack_id, str)
            and stack_id.startswith(prefix)
            and guide.matches(r"[0-9A-Za-z-]{1,128}", stack_id.removeprefix(prefix))
            and link._change_arn(self.target, attempt, arn),
            "The reviewed change set is outside the exact Fleet workspace stack.",
        )
        return {"attempt": attempt, "stack_id": stack_id, "change_set_arn": arn}

    def _ack(self, attempt):
        ack = link._read(self.args, "prepared")
        if ack is not None:
            guide.require(
                ack == self._checked_ack(attempt, ack.get("stack_id"), ack.get("change_set_arn")),
                "The workspace companion does not match its original change set.",
            )
        return ack

    def _scope_info(self, info, attempt, ack):
        guide.require(
            info is not None
            and info.get("ChangeSetName") == attempt["name"]
            and info.get("StackId") == ack["stack_id"]
            and info.get("ChangeSetId") == ack["change_set_arn"],
            "AWS could not verify the original Fleet workspace change set.",
        )

    def _parameters(self, info, attempt):
        parameters = link._parameter_rows(info)
        role = parameters.get(link.BOOTSTRAP, {}).get("ParameterValue")
        external = parameters.get(link.EXTERNAL, {}).get("ParameterValue")
        guide.require(
            parameters.keys() == {link.BOOTSTRAP, link.EXTERNAL}
            and not any(row.get("UsePreviousValue") for row in parameters.values())
            and role == attempt["bootstrap_role_arn"]
            and (
                guide.matches(r"\*{4,1224}", external)
                or (
                    guide.matches(guide.CONSOLE_EXTERNAL_ID, external)
                    and link._workspace_digest(role, external) == attempt["workspace_sha256"]
                )
            ),
            "The workspace companion parameters differ from the reviewed workspace.",
        )

    def _review(self, stack, attempt, ack):
        info, changes = guide.changeset_details(self.cfn, ack["change_set_arn"])
        self._scope_info(info, attempt, ack)
        guide.require(
            stack.get("StackStatus") == "REVIEW_IN_PROGRESS"
            and info.get("Status") == "CREATE_COMPLETE"
            and info.get("ExecutionStatus") == "AVAILABLE"
            and changes == link.ADDITIONS
            and link.digest(link.template_body(self.cfn, ChangeSetName=ack["change_set_arn"]))
            == self.binding["template_sha256"]
            and link._snapshot(self.original) == attempt["stack_snapshot"],
            "Review must add exactly the Fleet workspace role and secret to their own stack.",
        )
        self._parameters(info, attempt)
        return {**ack, "changes": changes}

    def _read_stack(self, stack_id):
        stack = guide.described_stack(self.cfn, stack_id)
        guide.require(
            stack is not None
            and stack.get("StackId") == stack_id
            and stack.get("StackName") == self.name,
            "The original physical workspace companion stack could not be verified.",
        )
        return stack

    def _applied(self, attempt, ack):
        applied = link._read(self.args, "apply-started")
        if applied is None:
            return False
        review = link._read(self.args, "review")
        guide.require(
            review == {**ack, "changes": link.ADDITIONS}
            and applied
            == {
                "review_sha256": artifacts.sha256(guide.encode(review)),
                "change_set_arn": ack["change_set_arn"],
                "attempt": attempt,
            },
            "The workspace companion execution differs from the original approval.",
        )
        return True

    def _verify_completed(self, stack, attempt, ack):
        guide.require(
            self._applied(attempt, ack)
            and stack.get("StackStatus") == "CREATE_COMPLETE"
            and link.digest(link.template_body(self.cfn, StackName=stack["StackId"]))
            == self.binding["template_sha256"],
            "Verify the reviewed workspace companion in AWS before exporting it.",
        )
        self._parameters(stack, attempt)

    def _recover_ack(self, attempt):
        stack = guide.described_stack(self.cfn, self.name)
        if stack is None:
            return None
        info = link._describe_change(self.cfn, stack, attempt["name"])
        if info is None:
            return None
        ack = self._checked_ack(attempt, info.get("StackId"), info.get("ChangeSetId"))
        self._scope_info(info, attempt, ack)
        guide.require(
            stack.get("StackName") == self.name and stack.get("StackId") == ack["stack_id"],
            "The original workspace companion slot now belongs to a different stack.",
        )
        guide.require(
            info.get("Status") != "FAILED",
            "CloudFormation rejected the original workspace review. Check that change set in AWS.",
        )
        if info.get("Status") != "CREATE_COMPLETE" or info.get("ExecutionStatus") != "AVAILABLE":
            return None
        self._review(stack, attempt, ack)
        link._write(self.args, "prepared", ack)
        return ack

    def status(self):
        attempt = self._attempt()
        if attempt is None:
            self._require_empty_slot()
            return self._state("ready-to-configure")
        ack = self._ack(attempt) or self._recover_ack(attempt)
        if ack is None:
            return self._state(
                "prepare-unconfirmed",
                message="AWS has not confirmed the original workspace review. Check it again.",
            )
        stack = self._read_stack(ack["stack_id"])
        applied = self._applied(attempt, ack)
        if stack.get("StackStatus") == "CREATE_COMPLETE":
            self._verify_completed(stack, attempt, ack)
            return self._state("ready-to-export")
        if stack.get("StackStatus") == "CREATE_IN_PROGRESS" and applied:
            return self._state("applying", message="AWS is creating the separate workspace stack.")
        if stack.get("StackStatus") != "REVIEW_IN_PROGRESS":
            return self._state(
                "blocked",
                message="The workspace stack did not complete. Check that stack in CloudFormation.",
            )
        info = link._describe_change(self.cfn, stack, ack["change_set_arn"])
        self._scope_info(info, attempt, ack)
        if applied:
            if info.get("ExecutionStatus") in {"EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE"}:
                return self._state("applying", message="AWS is verifying the workspace stack.")
            return self._state(
                "apply-unconfirmed",
                message="AWS has not confirmed execution. Check the original attempt.",
            )
        if info.get("Status") in link.PREPARING:
            return self._state("preparing", message="AWS is preparing the workspace stack review.")
        if info.get("Status") != "CREATE_COMPLETE" or info.get("ExecutionStatus") != "AVAILABLE":
            return self._state(
                "blocked", message="The original workspace stack review is unavailable."
            )
        review = self._review(stack, attempt, ack)
        link._write(self.args, "review", review)
        return self._state(
            "ready-to-apply",
            review=str(link._path(self.args, "review")),
            review_sha256=artifacts.sha256(guide.encode(review)),
        )

    def _require_empty_slot(self):
        guide.require(
            guide.described_stack(self.cfn, self.name) is None,
            "A stack already occupies the workspace connection name. Verify the original review.",
        )

    def prepare(self, bootstrap, external, *, approval=None):
        if self.selected is not None:
            guide.require(
                _pair(bootstrap, external) == self.selected,
                "Use the same Role ARN and External ID as the selected workspace.",
            )
        if self._attempt() is not None:
            return self.status()
        self._require_empty_slot()
        attempt = {
            "scope": self.scope,
            "name": "opencdr-fleet-console-" + uuid4().hex,
            "workspace_sha256": link._workspace_digest(bootstrap, external),
            "bootstrap_role_arn": bootstrap,
            "stack_snapshot": link._snapshot(self.original),
            "companion": self.binding,
        }
        if approval is not None:
            approval.confirm(attempt)
            self._require_empty_slot()
        self._check_parent()
        link.require_unlocked(self.session, self.original)
        guide.private_write(link._path(self.args, "attempt"), attempt)
        created = self.cfn.create_change_set(
            StackName=self.name,
            ChangeSetName=attempt["name"],
            ClientToken=attempt["name"],
            ChangeSetType="CREATE",
            TemplateBody=json.dumps(self.template, separators=(",", ":")),
            Parameters=[
                {"ParameterKey": link.BOOTSTRAP, "ParameterValue": bootstrap},
                {"ParameterKey": link.EXTERNAL, "ParameterValue": external},
            ],
            Capabilities=["CAPABILITY_IAM"],
        )
        ack = self._checked_ack(attempt, created.get("StackId"), created.get("Id"))
        link._write(self.args, "prepared", ack)
        if approval is not None:
            approval.acknowledge(ack)
        return self.status()

    def apply(self, saved, review_sha256):
        attempt = self._attempt()
        guide.require(attempt is not None, "The original workspace stack review is unavailable.")
        ack = self._ack(attempt)
        guide.require(
            ack is not None
            and not self._applied(attempt, ack)
            and self._review(self._read_stack(ack["stack_id"]), attempt, ack) == saved,
            "The workspace stack review changed or was already applied. Check its status.",
        )
        self._check_parent()
        link.require_unlocked(self.session, self.original)
        arn = ack["change_set_arn"]
        guide.private_write(
            link._path(self.args, "apply-started"),
            {"review_sha256": review_sha256, "change_set_arn": arn, "attempt": attempt},
        )
        self.cfn.execute_change_set(
            StackName=ack["stack_id"], ChangeSetName=arn, ClientRequestToken=attempt["name"]
        )
        return self._state("applying")

    def bundle(self):
        attempt = self._attempt()
        guide.require(attempt is not None, "Configure and verify the workspace stack first.")
        ack = self._ack(attempt)
        guide.require(ack is not None, "Verify the original workspace stack review first.")
        stack = self._read_stack(ack["stack_id"])
        self._verify_completed(stack, attempt, ack)
        account, region, stage = (self.target[key] for key in ("account_id", "region", "stage"))
        role = guided_fleet_reuse.stack_resource(
            self.cfn, stack["StackId"], link.ROLE, "AWS::IAM::Role"
        )
        arn = guided_fleet_reuse.stack_resource(
            self.cfn, stack["StackId"], link.SECRET, "AWS::SecretsManager::Secret"
        )
        guide.require(
            guide.matches(r"[A-Za-z0-9+=,.@_-]{1,64}", role)
            and guide.matches(
                rf"arn:aws:secretsmanager:{re.escape(region)}:{account}:secret:[A-Za-z0-9/_+=.@-]{{1,512}}",
                arn,
            )
            and link._outputs(stack).get(link.OUTPUT) == arn,
            "AWS could not verify the original workspace role and private connection secret.",
        )
        # This runs only in an explicitly requested connection export or local readback.
        response = link.aws_client(self.session, "secretsmanager").get_secret_value(SecretId=arn)
        try:
            bundle = json.loads(response.get("SecretString", ""))
        except (TypeError, ValueError):
            raise guide.FleetManagerError(
                "The workspace stack did not return valid connection JSON."
            ) from None
        external = bundle.get("externalId") if isinstance(bundle, dict) else None
        bootstrap = attempt["bootstrap_role_arn"]
        guide.require(
            response.get("ARN") == arn
            and guide.matches(guide.CONSOLE_EXTERNAL_ID, external)
            and link._workspace_digest(bootstrap, external) == attempt["workspace_sha256"]
            and type(bundle.get("version")) is int
            and bundle
            == {
                "version": 1,
                "endpoint": self.endpoint,
                "accountId": account,
                "region": region,
                "stage": stage,
                "roleArn": f"arn:aws:iam::{account}:role/{role}",
                "externalId": external,
            },
            "The private workspace JSON differs from the reviewed Fleet connection.",
        )
        link._verify_live_role(self.session, stack, bundle, bootstrap)
        return bundle
