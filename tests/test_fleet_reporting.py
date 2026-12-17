"""Offline, read-only replay of saved guided plans and native StackSet receipts."""

import ast
import json
from copy import deepcopy
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock

import boto3
import pytest
from test_guided_install import organization
from test_stackset_deploy import (
    ACCOUNT,
    ADMIN,
    NAME,
    OU,
    REGION,
    SET_ARN,
    SET_ID,
    Provider,
    cf_error,
)

import opencdr_deploy
from opencdr_deploy import fleet_reporting as reporting
from opencdr_deploy import fleet_reporting_template, regional_install, stackset_upgrade
from opencdr_deploy import guided_execution as execution
from opencdr_deploy import guided_install as guide
from opencdr_deploy import stackset_deploy as deploy
from opencdr_deploy.fleet_api import FleetManagerError

DELEGATE = "555555555555"
MEMBERS = [ACCOUNT, "444444444444"]
OWNER = {"account_id": DELEGATE, "home_region": "us-west-2", "stage": "prod"}
CREATE = "c" * 32


def binding(**changes):
    return {
        "arn": SET_ARN,
        "accounts": MEMBERS.copy(),
        "region": REGION,
        "version": "1.3.1",
        "release_sha256": "a" * 64,
        "template_sha256": "b" * 64,
        **changes,
    }


def manifest(*sets):
    return {"deployment": OWNER.copy(), "sets": list(sets)}


def _save(path, value):
    guide.private_write(path, value)
    return deploy.sha256(path.read_bytes())


def _operation(aws, scope, *, upgrade=False):
    op = "e" * 32 if upgrade else CREATE
    release = "b" * 64 if upgrade else "a" * 64
    version = "1.4.0" if upgrade else "1.3.1"
    params = {
        "Stage": scope["stage"],
        "ArtifactKey": f"opencdr-stacksets/opencdr/{version}/{release}/runtime.zip",
        "ManagementPrincipalArns": ",".join(scope["principal_arn"]),
    }
    template = {"Parameters": {key: {} for key in params}, "Resources": {}}
    artifact = {
        "manifest_sha256": release,
        "template_sha256": deploy.digest(template),
        "version": version,
        "parameters": params,
    }
    plan = {
        "schema": deploy.SCHEMA,
        "plan_id": op,
        "scope": scope,
        "created_at": "2024-01-01T00:00:00Z",
        "artifact": artifact,
        "operation": "update" if upgrade else "create",
        "organizational_parents": dict.fromkeys(MEMBERS, OU),
        "baseline": "a" * 64 if upgrade else None,
    }
    tags = deploy.owned_tags(artifact, scope, CREATE, op)
    aws.current = {
        "StackSetName": NAME,
        "StackSetId": SET_ID,
        "StackSetARN": SET_ARN,
        "PermissionModel": "SERVICE_MANAGED",
        "AutoDeployment": {"Enabled": False},
        "ManagedExecution": {"Active": False},
        "TemplateBody": json.dumps(template),
        "Status": "ACTIVE",
        "Tags": [{"Key": k, "Value": v} for k, v in tags.items()],
        "Parameters": deploy.parameters_from(template, artifact),
    }
    aws.operations[op] = {
        "StackSetId": SET_ID,
        "OperationId": op,
        "Action": plan["operation"].upper(),
        "Status": "SUCCEEDED",
    }
    aws.instances = [
        {
            "StackSetId": SET_ID,
            "Region": REGION,
            "Account": account,
            "StackId": f"arn:aws:cloudformation:{REGION}:{account}:stack/"
            "StackSet-Core/22222222-2222-2222-2222-222222222222",
            "Status": "CURRENT",
            "StackInstanceStatus": {"DetailedStatus": "SUCCEEDED"},
            "OrganizationalUnitId": OU,
            "LastOperationId": op,
        }
        for account in MEMBERS
    ]
    aws.results = [{"Account": a, "Region": REGION, "Status": "SUCCEEDED"} for a in MEMBERS]
    receipt = {
        "stack_set_arn": SET_ARN,
        "operation_id": op,
        "state": "succeeded",
        "deployment_verified": True,
        "runtime_verified": False,
        "targets": [{"account_id": a, "region": REGION, "state": "succeeded"} for a in MEMBERS],
    }
    return plan, receipt


@pytest.fixture
def installation(tmp_path, monkeypatch, request):
    aws = Provider()
    account = getattr(request, "param", DELEGATE)
    if isinstance(account, tuple):
        account, fleet_account, stage = account
    else:
        fleet_account, stage = account, "prod"
    aws.sts.get_caller_identity.return_value = {
        "Account": account,
        "Arn": f"arn:aws:sts::{account}:assumed-role/test-admin/session",
        "UserId": "ADMIN:session",
    }
    aws.org.describe_account.side_effect = lambda AccountId: {
        "Account": {"Id": AccountId, "State": "ACTIVE"}
    }
    aws.cfn.describe_stack_instance.side_effect = lambda StackInstanceAccount, **_: {
        "StackInstance": aws.instances[MEMBERS.index(StackInstanceAccount)]
    }
    roles = {k: f"arn:aws:iam::{fleet_account}:role/{k}" for k in guide.FLEET_READ_ROLES}
    config = organization(tmp_path)
    config["fleet"].update(account_id=fleet_account, region=OWNER["home_region"], stage="prod")
    config["core"].update(account_id=account, stage=stage)
    config["organization"].update(
        stack_set_name=NAME,
        target_account_ids=MEMBERS.copy(),
        call_as="self" if account == ADMIN else "delegated-admin",
        organizational_unit_ids=[OU],
    )
    cohort = {"config": config, "region": REGION, "members": dict.fromkeys(MEMBERS, "private")}
    parent = SimpleNamespace(plan=tmp_path / "regional.json")
    parent.plan_sha256 = _save(
        parent.plan,
        {
            "schema": regional_install.SCHEMA,
            "requested_regions": [REGION],
            "cohorts": [cohort],
            "topology": "regional",
            "forwarding": [],
            "excluded": [],
        },
    )
    child_path = guide.companion(parent.plan, "region", REGION + ".json")
    child_pin = _save(child_path, {"schema": guide.PLAN_SCHEMA, "config": config})
    _save(
        child_path.with_suffix(".receipt.json"),
        {
            "parent_sha256": parent.plan_sha256,
            "sha256": child_pin,
        },
    )
    _, saved = regional_install.open_parent(parent)
    child, config = regional_install.receipt_for(parent, saved, saved["cohorts"][0], create=False)

    def path(suffix):
        return guide.companion(child.plan, "core", suffix + ".json")

    scope = deploy.scope_from(guide.scope_arguments(config, roles.values()))
    plan, receipt = _operation(aws, scope)
    native_pin = _save(path("stackset"), plan)
    _save(path("stackset-receipt"), receipt)
    review_pin = _save(
        path("review"),
        {
            "schema": guide.REVIEW_SCHEMA,
            "kind": "stackset",
            "part": "core",
            "target": guide.part_scope(config["core"]),
            "release_sha256": config["core"]["release_sha256"],
            "plan_sha256": child.plan_sha256,
            "fleet_core_read_roles": roles,
            "native_plan_sha256": native_pin,
        },
    )
    _save(path("apply-started"), {"kind": "stackset", "review_sha256": review_pin})
    monkeypatch.setattr(guide, "fleet_verified", Mock(return_value=roles))
    monkeypatch.setattr(guide, "own_session", Mock(return_value=aws.session))
    return SimpleNamespace(child=child, config=config, aws=aws, plan=plan, path=path)


def _report(ctx, **kw):
    return reporting.guided_manifest(ctx.child, ctx.config, **kw)


@pytest.mark.parametrize("installation", [ADMIN, DELEGATE], indirect=True)
def test_archived_child_verifies_every_member_without_workspace_or_writes(installation):
    ctx = installation
    aws = ctx.aws
    before = {p: p.read_bytes() for p in ctx.child.plan.parent.iterdir()}
    result = _report(ctx)
    expected = manifest(binding(template_sha256=ctx.plan["artifact"]["template_sha256"]))
    expected["deployment"]["account_id"] = ctx.config["fleet"]["account_id"]
    assert result == expected
    assert json.loads(reporting.manifest_json(result)) == result
    mode = "SELF" if result["deployment"]["account_id"] == ADMIN else "DELEGATED_ADMIN"
    assert reporting.reporting_call_as(result) == mode
    assert aws.cfn.describe_stack_instance.call_count == 2
    aws.cfn.list_stack_instances.assert_called_once_with(
        StackSetName=SET_ID, CallAs=mode, MaxResults=100
    )
    assert all(call[0].startswith(("list_", "describe_")) for call in aws.cfn.mock_calls)
    assert not aws.s3.mock_calls
    assert before == {p: p.read_bytes() for p in ctx.child.plan.parent.iterdir()}


@pytest.mark.parametrize("suffix", ["review", "apply-started", "stackset", "stackset-receipt"])
def test_changed_receipts_are_not_reconstructed(installation, suffix):
    ctx = installation
    path = ctx.path(suffix)
    content = json.loads(path.read_text())
    if suffix == "apply-started":
        content.update(review_sha256="f" * 64)
    elif suffix == "stackset-receipt":
        content["targets"].pop()
    else:
        content["changed"] = True
    path.write_bytes(guide.encode(content))
    with pytest.raises(FleetManagerError):
        _report(ctx)
    guide.own_session.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        lambda aws: aws.current.update(StackSetARN=SET_ARN.replace("3f3a3fbe", "00000000")),
        lambda aws: aws.current.update(TemplateBody="{}"),
        lambda aws: aws.current["Tags"][0].update(Value="changed"),
        lambda aws: aws.current["Parameters"][0].update(ParameterValue="other"),
        lambda aws: aws.current["AutoDeployment"].update(Enabled=True),
        lambda aws: aws.results[1].update(Status="FAILED"),
        lambda aws: aws.operations[CREATE].update(Status="RUNNING"),
        lambda aws: aws.instances[1].update(LastOperationId="unrelated"),
        lambda aws: aws.instances[1].update(Status="OUTDATED"),
        lambda aws: aws.instances[1].update(OrganizationalUnitId="ou-changed"),
        lambda aws: aws.instances.append(dict(aws.instances[0], Account="888888888888")),
        lambda aws: aws.cfn.list_stack_instances.configure_mock(
            side_effect=lambda **_: {"Summaries": aws.instances[:1]}
        ),
    ],
)
def test_stale_or_different_live_deployment_rejected(installation, change):
    change(installation.aws)
    with pytest.raises(FleetManagerError):
        _report(installation)


def test_unauthorized_cloudformation_read_is_redacted(installation):
    installation.aws.cfn.list_stack_instances.side_effect = cf_error("AccessDenied")
    with pytest.raises(FleetManagerError, match="ListStackInstances") as denied:
        _report(installation)
    assert "private aws details" not in str(denied.value)


@pytest.mark.parametrize("installation", [(ADMIN, DELEGATE, "prod-east")], indirect=True)
def test_management_rollout_rechecks_delegation_from_fleet_profile(installation):
    aws = installation.aws
    report = _report(installation)
    assert report["deployment"] == OWNER
    assert report["sets"][0]["stage"] == "prod-east"
    assert guide.own_session.call_args.args == ({**installation.config["fleet"], "region": REGION},)
    aws.cfn.list_stack_instances.assert_called_once_with(
        StackSetName=SET_ID, CallAs="DELEGATED_ADMIN", MaxResults=100
    )
    assert aws.cfn.describe_stack_instance.call_args.kwargs["CallAs"] == "SELF"


def test_changed_fleet_roles_or_read_mode_rejected(installation):
    with pytest.raises(FleetManagerError, match="administration mode"):
        _report(installation, call_as="SELF")
    guide.fleet_verified.return_value = {}
    with pytest.raises(FleetManagerError, match="read roles"):
        _report(installation)


def test_merge_does_not_drop_other_cohorts_or_mutate_inputs(installation):
    existing = manifest(binding(arn=SET_ARN.replace(NAME, "older"), accounts=["888888888888"]))
    prior = deepcopy(existing)
    combined = _report(installation, existing=existing)
    assert existing == prior
    assert len(combined["sets"]) == 2 and prior["sets"][0] in combined["sets"]
    assert reporting.merge_manifest(combined, prior) == combined
    reverse = manifest(*reversed(combined["sets"]))
    assert reporting.manifest_json(reverse) == reporting.manifest_json(combined)


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m["deployment"].update(stage="other"),
        lambda m: m["deployment"].update(home_region="us-east-2"),
        lambda m: m["deployment"].update(account_id="777777777777"),
        lambda m: m["sets"][0].update(arn=SET_ARN.replace(NAME, "competing")),
        lambda m: m["sets"][0].update(region="us-west-2"),
        lambda m: m["sets"][0].update(accounts=MEMBERS[:1]),
        lambda m: m["sets"][0].update(stage="prod-west"),
        lambda m: m["sets"][0].update(stage="prod"),
        lambda m: m["sets"][0].update(profile="unexpected"),
        lambda m: m["sets"][0].update(version="1.0\n"),
        lambda m: m["sets"][0].update(template_sha256="g" * 64),
        lambda m: m["sets"][0].update(accounts=MEMBERS * 2),
        lambda m: m["sets"][0].update(
            arn=SET_ARN.replace(ADMIN, "999999999999"), accounts=["999999999998"]
        ),
    ],
)
def test_refuses_conflicting_or_unexpected_scope(change):
    changed = manifest(binding())
    change(changed)
    with pytest.raises(FleetManagerError):
        reporting.merge_manifest(manifest(binding()), changed)


def test_alternate_core_stage_and_distinct_region():
    other = binding(arn=SET_ARN.replace(NAME, "west"), region="us-west-2", stage="prod-west")
    merged = reporting.merge_manifest(manifest(binding()), manifest(other))
    assert merged["deployment"] == OWNER
    assert other in merged["sets"]


def _template(line, **environment):
    properties = {
        "Code": {"ZipFile": line + "import json\nmanifest = json.loads(_OCDR_MANIFEST_JSON)\n"},
        "Environment": {"Variables": environment},
    }
    return {"Resources": {"Collector": {"Properties": properties}}}


def test_fifty_cohorts_fit_the_inline_declaration_and_round_trip():
    many = [
        binding(arn=SET_ARN.replace(NAME, f"reviewed-{i:02}"), accounts=[f"{i:012}"])
        for i in range(50)
    ]
    merged = reporting.merge_manifest(manifest(*many[:25]), manifest(*many[25:]))
    line = reporting.manifest_line(merged)
    assert len(line) > 4096 and line.count("\n") == 1
    (assignment,) = ast.parse(line).body
    assert isinstance(assignment, ast.Assign) and isinstance(assignment.value, ast.Constant)
    assert assignment.targets[0].id == "_OCDR_MANIFEST_JSON"
    assert json.loads(assignment.value.value) == manifest(*many)
    assert reporting.from_template(_template(line)) == merged
    with pytest.raises(FleetManagerError):
        reporting.merge_manifest(merged, manifest(binding()))


@pytest.mark.parametrize(
    "change",
    [
        lambda s: "# " + s,
        lambda s: "import os\n" + s,
        lambda s: s + s,
        lambda s: s.rstrip() + "; print('unexpected')\n",
        lambda s: s.rstrip() + "  \n",
        lambda s: s.replace("prod", "malformed/stage"),
        lambda s: s.replace("_OCDR_MANIFEST_JSON", "UNKNOWN"),
        lambda s: s + ("x" * 51200),
    ],
)
def test_rejects_ambiguous_or_noncanonical_declarations(change):
    line = reporting.manifest_line(manifest(binding()))
    with pytest.raises(FleetManagerError):
        reporting.from_template(_template(change(line)))


def test_rejects_duplicate_keys_and_conflicting_environment_input():
    raw = reporting.manifest_json(manifest(binding()))
    duplicate = raw.replace('"version":', '"version":"other","version":')
    line = "_OCDR_MANIFEST_JSON = " + json.dumps(duplicate) + "\n"
    with pytest.raises(FleetManagerError):
        reporting.from_template(_template(line))
    with pytest.raises(FleetManagerError):
        reporting.from_template(
            _template(reporting.manifest_line(manifest(binding())), MANIFEST_JSON=raw)
        )


def test_rejects_untrusted_python_fragment_as_manifest_input():
    with pytest.raises(FleetManagerError):
        reporting.manifest_line(manifest(binding(version='"; print("unexpected")\n#')))


def _render(items):
    return fleet_reporting_template.build(
        manifest(*items),
        "arn:aws:iam::888888888888:role/Bootstrap",
        f"arn:aws:iam::{DELEGATE}:role/Observer",
        "opencdr-v1-" + "0" * 64,
    )


def test_pinned_inline_collector_handles_fifty_distinct_live_shapes_offline(monkeypatch):
    def core(i):
        name = f"opencdr-prod-cohort-{i:02}:00000000-0000-1234-1234-{i:012}"
        return binding(
            arn=SET_ARN.replace(SET_ID, name),
            accounts=[f"{400000000000 + i:012}"],
            release_sha256=deploy.digest([i]),
            template_sha256=deploy.digest({"Member": i}),
        )

    items = [core(i) for i in range(50)]
    template = _render(items)
    assert reporting.from_template(template) == manifest(*items)
    assert len(json.dumps(template, separators=(",", ":")).encode()) <= 51_200
    resources = template["Resources"]
    props = resources["Collector"]["Properties"]
    bucket = resources["ReportBucket"]["Properties"]["BucketName"]
    variables = dict(props["Environment"]["Variables"], BUCKET_NAME=bucket)
    assert "MANIFEST_JSON" not in variables and len(json.dumps(variables)) <= 4096
    for key, value in variables.items():
        monkeypatch.setenv(key, value)

    names = {item["arn"].split("/")[-1]: i for i, item in enumerate(items)}
    cfn = Mock(spec=["describe_stack_set", "list_stack_instances"])
    s3 = Mock(spec=["put_object"])
    s3.put_object.return_value = {"VersionId": "test"}

    def describe(*, StackSetName, CallAs):
        assert CallAs == "DELEGATED_ADMIN"
        i = names[StackSetName]
        spec = items[i]
        release = spec["release_sha256"]
        runtime = f"opencdr-stacksets/opencdr/1.3.1/{release}/runtime.zip"
        return {
            "StackSet": {
                "StackSetId": StackSetName,
                "StackSetName": StackSetName.split(":")[0],
                "StackSetARN": spec["arn"],
                "Status": "ACTIVE",
                "PermissionModel": "SERVICE_MANAGED",
                "TemplateBody": json.dumps({"Member": i}),
                "Tags": [
                    {"Key": "opencdr:manager", "Value": "opencdr-deploy-stacksets-v1"},
                    {"Key": "opencdr:template-sha256", "Value": spec["template_sha256"]},
                    {"Key": "opencdr:release-sha256", "Value": release},
                ],
                "Parameters": [
                    {"ParameterKey": "Stage", "ParameterValue": OWNER["stage"]},
                    {"ParameterKey": "ArtifactKey", "ParameterValue": runtime},
                ],
            }
        }

    def instances(*, StackSetName, CallAs, MaxResults):
        assert CallAs == "DELEGATED_ADMIN" and MaxResults == 100
        spec = items[names[StackSetName]]
        return {
            "Summaries": [
                {
                    "StackSetId": StackSetName,
                    "Account": spec["accounts"][0],
                    "Region": spec["region"],
                    "Status": "CURRENT",
                    "DriftStatus": "NOT_CHECKED",
                }
            ]
        }

    cfn.describe_stack_set.side_effect = describe
    cfn.list_stack_instances.side_effect = instances
    clients = {("cloudformation", REGION): cfn, ("s3", OWNER["home_region"]): s3}
    monkeypatch.setattr(
        boto3, "client", lambda service, region_name, config: clients[service, region_name]
    )
    context = SimpleNamespace(
        invoked_function_arn=f"arn:aws:lambda:{OWNER['home_region']}:{DELEGATE}:function:test",
        get_remaining_time_in_millis=lambda: 90000,
    )
    # Execute the actual packaged index.py, with no checkout of the Fleet project.
    namespace = {"__name__": "index"}
    exec(compile(props["Code"]["ZipFile"], "index.py", "exec"), namespace)
    assert namespace["handler"]({}, context) == {"reports": ["complete"] * 50}
    assert cfn.describe_stack_set.call_count == cfn.list_stack_instances.call_count == 50
    s3.put_object.assert_called_once()
    request = s3.put_object.call_args.kwargs
    assert request["Bucket"] == bucket and request["ExpectedBucketOwner"] == DELEGATE
    result = json.loads(request["Body"])
    assert result["deployment"] == OWNER
    for report, spec in zip(result["reports"], items, strict=True):
        assert report["source"]["stack_set_arn"] == spec["arn"]
        assert report["scope"]["release_version"] == spec["version"]
        assert report["targets"][0]["account_id"] == spec["accounts"][0]


def test_rejects_modified_packaged_blueprint(monkeypatch):
    reader = Mock()
    reader.joinpath.return_value.read_bytes.return_value = b"{}"
    monkeypatch.setattr(fleet_reporting_template, "files", lambda _: reader)
    with pytest.raises(FleetManagerError, match="template changed"):
        _render([binding()])


def test_guarded_upgrade_refreshes_exact_existing_cohort_only(installation):
    ctx = installation
    prior = _report(ctx)
    aws = ctx.aws
    plan, receipt = _operation(aws, dict(ctx.plan["scope"], stack_set_arn=SET_ARN), upgrade=True)
    plan["member_barrier"] = {
        "schema": stackset_upgrade.BARRIER_SCHEMA,
        "administrator": "ADMIN",
        "members": {
            row["Account"]: {
                "stack_id": row["StackId"],
                "principal": "ADMIN",
                "snapshot_sha256": "e" * 64,
                "feed": "feed",
                "source": "source",
                "epoch": "epoch",
                "activation_sha256": "a" * 64,
                "revision": 2,
            }
            for row in aws.instances
        },
    }
    native, verified = ctx.path("upgrade"), ctx.path("upgrade-receipt")
    pin = _save(native, plan)
    receipt_pin = _save(verified, receipt)
    aws.s3.get_object.side_effect = lambda **_: {
        "Body": BytesIO((pin + "\n").encode()),
        "VersionId": "one",
    }
    with pytest.raises(FleetManagerError):
        _report(ctx, existing=prior)
    pins = dict(
        deployment_plan=native,
        deployment_plan_sha256=pin,
        receipt=verified,
        receipt_sha256=receipt_pin,
    )
    updated = reporting.verified_manifest(ctx.child, ctx.config, prior, **pins)
    assert prior["sets"][0]["version"] == "1.3.1"
    assert updated["sets"][0]["version"] == "1.4.0"
    assert updated["sets"][0]["release_sha256"] == "b" * 64
    aws.instances[1]["StackId"] = aws.instances[1]["StackId"].replace("22222222-", "33333333-")
    with pytest.raises(FleetManagerError):
        reporting.verified_manifest(ctx.child, ctx.config, prior, **pins)


@pytest.fixture
def guided(monkeypatch, tmp_path):
    after_rollout = Mock()
    monkeypatch.setattr(
        opencdr_deploy,
        "fleet_reporting_setup",
        SimpleNamespace(after_rollout=after_rollout),
        raising=False,
    )
    args = SimpleNamespace(plan=tmp_path / "parent", plan_sha256="c" * 64, defer_summary=True)
    pairs = {}

    def run(*states):
        cohorts = []
        for i, state in enumerate(states):
            region = f"us-east-{i + 1}"
            config = (
                {"mode": "standalone"}
                if state == "standalone"
                else {
                    "mode": "organization",
                    "fleet": OWNER,
                }
            )
            cohorts.append({"region": region, "members": {ACCOUNT: "member"}, "config": config})
            child = SimpleNamespace(plan=tmp_path / region, state=state)
            pairs[region] = (child, config)
        return execution.run(args, {"excluded": [], "cohorts": cohorts, "forwarding": []})

    def deploy_region(child, config):
        if child.state == "failed":
            raise FleetManagerError("Deployment failed")
        if child.state == "paused":
            raise KeyboardInterrupt

    def activate(child, config, row):
        if child.state == "unregistered":
            raise FleetManagerError("Registration unconfirmed")
        row.update(detection="active", fleet_registration="registered")

    monkeypatch.setattr(regional_install, "checked_cohort", lambda a, p, c: pairs[c["region"]])
    monkeypatch.setattr(execution, "_deploy", deploy_region)
    monkeypatch.setattr(execution, "_member", activate)
    monkeypatch.setattr(execution.wizard, "installation_step", Mock())
    monkeypatch.setattr(execution, "print_summary", Mock())
    return SimpleNamespace(run=run, args=args, pairs=pairs, hook=after_rollout)


def test_reporting_hook_once_for_successful_registered_regions_only(guided):
    result = guided.run("ready", "failed", "unregistered", "ready")
    guided.hook.assert_called_once_with(
        guided.args, [guided.pairs["us-east-1"], guided.pairs["us-east-4"]]
    )
    assert result["setup"] == "partial"
    assert result["targets"][1]["deployment"] == "unverified"


@pytest.mark.parametrize(
    "states", [("standalone",), ("failed",), ("unregistered",), ("ready", "paused")]
)
def test_no_reporting_for_standalone_failed_or_paused_installations(guided, states):
    guided.run(*states)
    guided.hook.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        FleetManagerError("Check reporting permissions."),
        cf_error("AccessDenied"),
        ValueError("SENSITIVE"),
        KeyboardInterrupt(),
        EOFError(),
    ],
)
def test_reporting_failure_preserves_core_success_and_summary(guided, capsys, error):
    guided.hook.side_effect = error
    result = guided.run("ready")
    guided.hook.assert_called_once()
    assert result["setup"] == "complete" and result["summary_pending"]
    assert result["targets"][0]["deployment"] == "verified"
    out = capsys.readouterr().out
    assert "Fleet reporting" in out and "private aws details" not in out and "SENSITIVE" not in out


def test_retry_only_transient_reporting_reads(installation, monkeypatch):
    from botocore.exceptions import ConnectTimeoutError

    delay = Mock()
    monkeypatch.setattr(reporting.time, "sleep", delay)
    timeout = ConnectTimeoutError(endpoint_url="https://example.invalid")
    session = Mock()
    guide.own_session.side_effect = [timeout, session]
    reads = reporting._ReportReads(installation.config["core"])
    reads.client("cloudformation", config=deploy.CONFIG)
    config = session.client.call_args.kwargs["config"]
    assert config.retries == {"mode": "standard", "total_max_attempts": 3}
    assert config.ignore_configured_endpoint_urls
    assert deploy.CONFIG.retries["total_max_attempts"] == 1
    delay.assert_called_once_with(1)
    guide.own_session.reset_mock()
    guide.own_session.side_effect = timeout
    with pytest.raises(ConnectTimeoutError):
        reporting._ReportReads(installation.config["core"])
    assert guide.own_session.call_count == 3
    guide.own_session.reset_mock()
    guide.own_session.side_effect = cf_error("AccessDenied")
    with pytest.raises(reporting.ClientError):
        reporting._ReportReads(installation.config["core"])
    guide.own_session.assert_called_once()
