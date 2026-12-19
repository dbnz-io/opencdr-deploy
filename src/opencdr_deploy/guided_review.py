"""Summarize the same pinned AWS plans that the execution commands verify."""

from collections import Counter

from . import guided_install as guide
from . import sso_access, terminal_ui


def _line(text, *, warning=False):
    from .guided_wizard import print_wrapped

    print_wrapped(terminal_ui.clean(text), color="33" if warning else None)


def _location(target):
    parts = [target.get(key) for key in ("account_id", "region", "stage")]
    parts.append(sso_access.display_profile(target.get("profile")))
    _line(" · ".join(item for item in parts if item))


def _resources(kinds):
    if kinds:
        _line(
            "Resources · "
            + ", ".join(
                f"{count} × {name.removeprefix('AWS::')}" for name, count in sorted(kinds.items())
            )
        )


def _roles(roles):
    for arn in sorted(set(roles)):
        _line(f"Trusted IAM role · {arn}")


def _configuration(target):
    if "configuration" in target:
        from . import core_config

        for line in core_config.describe(target["configuration"]):
            _line(line)


def _permissions(plan):
    if role := plan.get("platform_observer_bootstrap_role_arn"):
        _line(f"Workspace observer access · {role}")
    if observer := plan.get("core_console_iam_observer"):
        _line(f"Workspace health observer · {observer['bootstrap_role_arn']}")
    if (legacy := plan.get("direct_console_api_key", {})).get("enabled"):
        _line(legacy["effect"], warning=True)


def summarize(document, native=None):
    if document.get("schema") == guide.PLAN_SCHEMA:
        if fleet := document.get("existing_fleet"):
            _line(
                f"Reuse Fleet Manager · {fleet['scope']['account_id']} · {fleet['scope']['region']}"
            )
        for part, release in document["releases"].items():
            target = document["config"][part]
            _location(target)
            organization = document["config"].get("organization") if part == "core" else None
            if organization:
                _line(f"StackSet · {organization['stack_set_name']} · version {release['version']}")
                _line(
                    f"Prepare a new StackSet for the selected accounts with the verified package "
                    f"in s3://{target['artifact_bucket']}. Deployment needs separate approval."
                )
            else:
                _line(f"{release['stack']} · version {release['version']}")
                _line(
                    f"Upload the verified package to s3://{target['artifact_bucket']} and "
                    "prepare a CloudFormation change set. Deployment needs separate approval."
                )
            _configuration(target)
            _resources(release["resource_types"])
            _roles(target.get("principal_arns", []))
        _permissions(document)
        _line("AWS storage and requests may incur charges.", warning=True)
    elif document.get("kind") == "changeset":
        _location(document["target"])
        _configuration(document)
        if "detection_polling_enabled" in document:
            status = "Enabled" if document["detection_polling_enabled"] else "Paused"
            _line(f"Fleet detection polling · {status}")
        changes = document["changes"]
        stack = document["stack_id"].partition("/")[2].partition("/")[0] or document["stack_id"]
        _line(f"Create {len(changes)} resources in {stack}.")
        _resources(Counter(row["ResourceType"] for row in changes))
        iam = [
            row["LogicalResourceId"]
            for row in changes
            if row["ResourceType"].startswith("AWS::IAM::")
        ]
        if iam:
            _line(f"IAM resources · {', '.join(iam)}")
        _roles(document.get("fleet_core_read_roles", {}).values())
        _line("These AWS resources can incur ongoing charges.", warning=True)
    elif native and "steps" in native:
        scope = document["scope"]
        _line(
            f"Organization {scope['organization_id']} · management account "
            f"{scope['management_account_id']} · {scope['management_profile']}"
        )
        _line(f"StackSets administrator · {scope['fleet_account_id']} · {scope['fleet_profile']}")
        for step in native["steps"]:
            _line(f"{step['api']} · {step['effect']}", warning=True)
    elif native and document.get("kind") == "stackset":
        scope = native["scope"]
        _line(
            f"{native['operation'].title()} StackSet {scope['stack_set_name']} · "
            f"{scope['region']} · {scope['stage']}"
        )
        _line(
            "Only the reviewed accounts in the listed OUs will receive Core. "
            "Automatic enrollment stays off."
        )
        _configuration(document)
        if accounts := scope.get("target_account_id"):
            _line(f"Core accounts · {', '.join(accounts)}")
        if (
            native.get("artifact", {}).get("archive_naming") == "regional-v1"
            and native["operation"] == "create"
        ):
            _line(
                "The archive bucket, CloudWatch dashboard and cost budget include the Region "
                "in their names. Each regional budget uses the same cost filters and "
                "subscriptions. Multiple Regions can produce duplicate budget alerts.",
                warning=True,
            )
        if "runtime_access" in document:
            from . import guided_runtime_access

            grant = guided_runtime_access.reviewed_grant(native, document["runtime_access"])
            accounts = ", ".join(root.split(":")[4] for root in grant["Principal"]["AWS"])
            _line("First, update the OpenCDR deployment bucket policy.", warning=True)
            _line(f"Allow s3:GetObject over HTTPS for this Core ZIP only · {grant['Resource']}")
            _line(f"Member accounts · {accounts} · Organization {scope['organization_id']}")
            _line(
                "Access stays in place for matching roles, including future roles named "
                "stacksets-exec- followed by 32 characters. Custom StackSets roles and IAM "
                "paths are excluded. This grants no write or delete access.",
                warning=True,
            )
        if preferences := native.get("operation_preferences"):
            _line(
                f"StackSets can start up to {preferences['MaxConcurrentCount']} accounts "
                "in parallel in this Region. A failure stops new work, but in-flight "
                "deployments can finish.",
                warning=True,
            )
        _roles(scope["principal_arn"])
        _line(
            "AWS resources, named IAM roles and ongoing charges apply in each target account.",
            warning=True,
        )
    elif "registration" in document:
        target = document["registration"]
        _location(target)
        _line(f"Agent · {target['agent_id']}")
        _line(document["effects"])
    elif "action" in document and "stack" in document:
        _location(document)
        _line(f"{document['action']} · {document['stack']}")
        _line(document["reason"])
    else:
        # Unknown review formats must never be silently reduced to an empty confirmation.
        from .guided_wizard import display

        display(document)
