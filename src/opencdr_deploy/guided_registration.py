"""Register one verified and activated Core in the reviewed Fleet."""

from argparse import Namespace
from pathlib import Path

from . import artifacts, deployment_template, stackset_deploy
from .core_api import CoreAPI
from .detection_activation import template_body
from .fleet_api import FleetAPI, FleetManagerError, agent_id, aws_client, endpoint
from .guided_install import (
    PROFILE,
    REGION,
    STAGE,
    companion,
    core_endpoint,
    described_stack,
    encode,
    is_reused_fleet,
    matches,
    native_args,
    own_session,
    private_write,
    read_json,
    read_review,
    require,
    verified_member,
    verify_stack,
)

SCHEMA = "opencdr.install-registration/v1"


def fleet_api(args, config):
    fleet = config["fleet"]
    if is_reused_fleet(config):
        from .guided_fleet_reuse import verify

        _, _, client = verify(fleet)
        return client
    record = read_review(args, "fleet", config)
    _, remote, verified = verify_stack(record, fleet)
    require(verified, "The exact Fleet stack is unavailable or changed")
    outputs = {row["OutputKey"]: row["OutputValue"] for row in remote.get("Outputs", [])}
    url = endpoint(outputs.get("FleetManagerApiUrl", ""), fleet["region"], fleet["stage"])
    client = FleetAPI(
        {
            "api_url": url,
            "region": fleet["region"],
            "stage": fleet["stage"],
            "security_account_id": fleet["account_id"],
            "access": "administrator",
        },
        own_session(fleet),
    )
    client.verify()
    return client


def membership(args, config):
    core = config["core"]
    account = getattr(args, "target_account_id", None)
    profile = getattr(args, "profile", None)
    receipt = getattr(args, "stackset_receipt", None)
    receipt_sha = getattr(args, "stackset_receipt_sha256", None)
    standalone = config["mode"] == "standalone"
    record = read_review(args, "core", config)
    if standalone:
        require(
            is_reused_fleet(config)
            and account in (None, core["account_id"])
            and receipt is None
            and receipt_sha is None,
            "Select the exact standalone Core and its verified existing Fleet",
        )
        account = core["account_id"]
        profile = profile or core["profile"]
        stack_id = record["stack_id"]
        template_pin = record["template_sha256"]
    else:
        require(
            account in config["organization"]["target_account_ids"]
            and isinstance(receipt, Path)
            and isinstance(receipt_sha, str),
            "Provide the exact Organization member account and original StackSet receipt",
        )
        stack_id, _ = verified_member(args, config, record)
        native = native_args(args, config, record)
        template_pin = stackset_deploy.read_plan(native.plan, native.plan_sha256)["artifact"][
            "template_sha256"
        ]
    require(matches(PROFILE, profile), "Use an explicit AWS profile for the Core account")
    session = own_session({**core, "account_id": account, "profile": profile})
    cfn = aws_client(session, "cloudformation")
    remote = described_stack(cfn, stack_id)
    require(
        remote
        and remote.get("StackId") == stack_id
        and remote.get("StackStatus") in ("CREATE_COMPLETE", "UPDATE_COMPLETE"),
        "The exact Core stack is unavailable",
    )
    require(
        deployment_template.digest(template_body(cfn, StackName=stack_id)) == template_pin,
        "Core no longer uses the reviewed deployment template",
    )
    url = core_endpoint(remote, core)
    require(url, "The exact Core member did not expose a supported API endpoint")
    deployment = {
        "account_id": account,
        "home_region": core["region"],
        "stage": core["stage"],
    }
    client = CoreAPI({"url": url, "access": "observer", "deployment": deployment}, session)
    client.verify()
    code, report = client.request("GET", "/detections/feed?limit=1")
    require(
        code == 200
        and isinstance(report, dict)
        and report.get("deployment") == deployment
        and report.get("schema_version") in ("1.0.0", "1.1.0", "1.2.0")
        and isinstance(report.get("items"), list)
        and len(report["items"]) <= 1,
        "Core detection feed activation could not be verified. Complete and apply the "
        "native activation review first",
    )
    return stack_id, registration_body(account, core["region"], core["stage"], url)


def registration_body(account, region, stage, url):
    """Canonical read-only registration for a verified Core endpoint."""
    require(
        matches(r"[0-9]{12}", account)
        and matches(REGION, region)
        and matches(STAGE, stage)
        and isinstance(url, str),
        "Use the verified Core account, Region, stage and API endpoint.",
    )
    name = agent_id(f"core-{account}-{region}-{stage}")
    return {
        "agent_id": name,
        "name": name,
        "account_id": account,
        "region": region,
        "stage": stage,
        "api_url": endpoint(url, region, stage),
        "auth_mode": "iam",
        "allow_writes": False,
        "allow_triage": False,
        "enabled": True,
    }


def _matches_member(observed, body):
    # A numeric 0 or 1 must not pass as an authorization flag.
    return all(
        key in observed and type(observed[key]) is type(value) and observed[key] == value
        for key, value in body.items()
    )


def check_agent(api, body):
    code, view = api.request("GET", f"/v1/agents/{body['agent_id']}")
    if code in (401, 403):
        raise FleetManagerError(
            f"Fleet did not confirm registration (HTTP {code}). Check the Fleet profile's "
            "AWS sign-in and permission to read this agent."
        )
    require(isinstance(view, dict), "Fleet did not confirm the queried registration")
    # Accept the current error_code and the legacy code format only for
    # unambiguous missing-agent responses.
    errors = {"error_code", "code"}.intersection(view)
    if (
        code == 404
        and errors
        and all(view[key] == "agent_not_found" for key in errors)
        and view.keys() <= errors | {"request_id"}
        and (
            "request_id" not in view
            or isinstance(view["request_id"], str)
            and view["request_id"].strip()
        )
    ):
        return {"state": "absent"}
    require(
        code == 200 and not errors and isinstance(view.get("agent"), dict),
        "Fleet did not confirm the queried registration",
    )
    observed = view["agent"]
    require(
        _matches_member(observed, body),
        "An existing registration differs from the reviewed member",
    )
    observation = view.get("observation")
    healthy = isinstance(observation, dict) and view.get("status_stale") is False
    return {
        "state": "registered",
        "registration_revision": observed.get("rev"),
        "fleet_health": observation.get("health", "unverified") if healthy else "unverified",
        "detection_polling_verified": False,
    }


def _candidate_rows(api, body):
    inventory = api.agents()
    require(
        isinstance(inventory, dict)
        and isinstance(inventory.get("items"), list)
        and inventory.get("next_token") is None,
        "Fleet did not confirm the complete registration inventory",
    )
    scope = ("account_id", "region", "stage")
    for row in inventory["items"]:
        observed = row.get("agent") if isinstance(row, dict) else None
        require(
            isinstance(observed, dict)
            and all(isinstance(observed.get(k), str) and observed[k] for k in ("agent_id", *scope)),
            "Fleet did not confirm a registration identity",
        )
        if observed["agent_id"] == body["agent_id"]:
            yield observed
        else:
            require(
                not all(observed[key] == body[key] for key in scope),
                "A different Fleet registration already owns this Core installation",
            )


def require_unique_member(api, body):
    # An exact GET reported absence. Even one matching inventory row conflicts.
    require(
        next(_candidate_rows(api, body), None) is None,
        "Fleet reported conflicting registration state. Check the original agent.",
    )


def require_existing_member(api, body, revision):
    """Require the complete inventory to agree with the exact agent lookup."""
    require(type(revision) is int and revision > 0, "Fleet did not confirm the agent revision.")
    matches = list(_candidate_rows(api, body))
    require(
        len(matches) == 1
        and _matches_member(matches[0], body)
        and type(matches[0].get("rev")) is int
        and matches[0]["rev"] == revision,
        "Fleet inventory does not confirm one matching registration. Check the original agent.",
    )


def plan(args, config, *, allow_existing=False):
    require("fleet" in config, "This installation has no reviewed Fleet Manager")
    stack_id, body = membership(args, config)
    api = fleet_api(args, config)
    observed = check_agent(api, body)
    registered = observed["state"] == "registered"
    if registered:
        require(allow_existing is True, "This Core is already registered")
        claim = claim_file(args, body)
        require(
            not claim.exists() and not claim.is_symlink(),
            "Check the original registration attempt and its saved review.",
        )
        require_existing_member(api, body, observed["registration_revision"])
    else:
        require_unique_member(api, body)
    receipt = getattr(args, "stackset_receipt", None)
    review = {
        "schema": SCHEMA,
        "plan_sha256": args.plan_sha256,
        "stack_id": stack_id,
        "profile": getattr(args, "profile", None) or config["core"]["profile"],
        "stackset_receipt": str(receipt.absolute()) if receipt else None,
        "stackset_receipt_sha256": getattr(args, "stackset_receipt_sha256", None),
        "registration": body,
        "effects": (
            "Adds one enabled IAM registration with writes and triage disabled. Fleet may "
            "queue a read-only first inventory poll."
        ),
    }
    if registered:
        review["observed_registration_revision"] = observed["registration_revision"]
        review["effects"] = "Existing Fleet registration verified. This record is read-only."
    private_write(args.output, review)
    return {
        "registration_review": str(args.output),
        "registration_sha256": artifacts.sha256(encode(review)),
        "registered": registered,
    }


def load_review(args, config):
    require("fleet" in config, "This installation has no reviewed Fleet Manager")
    value = read_json(args.registration_review, args.registration_sha256)
    body = value.get("registration")
    core = config["core"]
    accounts = config.get("organization", {}).get("target_account_ids", [core["account_id"]])
    require(
        value.get("schema") == SCHEMA
        and value.get("plan_sha256") == args.plan_sha256
        and isinstance(body, dict)
        and body.get("account_id") in accounts
        and body.get("region") == core["region"]
        and body.get("stage") == core["stage"]
        and body.get("agent_id") == f"core-{body['account_id']}-{core['region']}-{core['stage']}"
        and body.get("auth_mode") == "iam"
        and body.get("allow_writes") is False
        and body.get("enabled") is True
        and body.get("allow_triage") is False,
        "Registration review differs from this installation scope",
    )
    agent_id(body.get("agent_id"))
    return value, body


def status(args, config):
    review, body = load_review(args, config)
    api = fleet_api(args, config)
    status = check_agent(api, body)
    if "observed_registration_revision" in review:
        revision = review["observed_registration_revision"]
        require(
            status["state"] == "registered"
            and type(revision) is int
            and status["registration_revision"] == revision,
            "The existing Fleet registration changed or is missing. Check it in Fleet Manager.",
        )
        require_existing_member(api, body, status["registration_revision"])
    elif status["state"] == "absent" and claim_file(args, body).exists():
        status["state"] = "registration-unconfirmed"
    return {"agent_id": body["agent_id"], **status}


def claim_file(args, body):
    return companion(args.plan, body["agent_id"], "register-started.json")


def apply(args, config, *, agent_claim=None):
    review, body = load_review(args, config)
    require(
        "observed_registration_revision" not in review,
        "This record is read-only. Check the existing registration in Fleet Manager.",
    )
    receipt = review["stackset_receipt"]
    member = Namespace(
        plan=args.plan,
        plan_sha256=args.plan_sha256,
        target_account_id=body["account_id"],
        profile=review["profile"],
        stackset_receipt=Path(receipt) if receipt else None,
        stackset_receipt_sha256=review["stackset_receipt_sha256"],
    )
    stack_id, registration = membership(member, config)
    require(
        stack_id == review["stack_id"] and registration == body,
        "Core identity changed after registration review",
    )
    api = fleet_api(args, config)
    return register_once(
        api, body, claim_file(args, body), args.registration_sha256, agent_claim=agent_claim
    )


def reserve_agent(claim, body, registration_sha256):
    """Exclusive creation is the final race check between independent CLI processes."""
    try:
        private_write(
            claim, {"registration_sha256": registration_sha256, "agent_id": body["agent_id"]}
        )
    except FileExistsError:
        raise FleetManagerError(
            "A registration was attempted. Check this agent in Fleet Manager. "
            "The original request was not repeated."
        ) from None


def register_once(api, body, claim, registration_sha256, *, agent_claim=None):
    """Submit a verified, approved registration at most once per durable claim."""
    require(matches(r"[a-f0-9]{64}", registration_sha256), "Check the registration review digest.")
    require(
        check_agent(api, body)["state"] == "absent",
        "The original registration already exists. Read its status",
    )
    require_unique_member(api, body)
    require(
        not claim.exists() and not claim.is_symlink(),
        "A registration was attempted. Check registration-status with its exact "
        "review before any further action",
    )
    if agent_claim is not None:
        # A plan review binds more than the payload. Keep its original claim as well.
        reserve_agent(agent_claim, body, artifacts.sha256(encode(body)))
    reserve_agent(claim, body, registration_sha256)
    try:
        code, _ = api.request("POST", "/v1/agents", body)
        if code == 201:
            observed = check_agent(api, body)
            if observed["state"] == "registered":
                return {"agent_id": body["agent_id"], **observed}
    except FleetManagerError:
        pass
    raise FleetManagerError(
        "Fleet did not confirm registration. Use registration-status with the original review"
    ) from None
