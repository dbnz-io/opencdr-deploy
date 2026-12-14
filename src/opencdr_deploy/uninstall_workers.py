"""Review and pause the exact Lambda functions in a confirmed uninstall.

The caller binds these workers to the original CloudFormation stack and serializes
deployment changes. Lambda's concurrency PUT has no conditional revision parameter.
A partial or uncertain write must be reconciled against the same reviewed plan.
"""

import base64
import re

from botocore.exceptions import BotoCoreError, ClientError

from .fleet_api import FleetManagerError, aws_client
from .stackset_deploy import ACCOUNT, REGION, matches, partition
from .storage_quarantine import configuration_digest
from .storage_snapshot import sha256

_FUNCTION = r"[a-zA-Z0-9_-]{1,64}"
_LOGICAL = r"[a-zA-Z][a-zA-Z0-9]{0,254}"
_RESERVED = "ReservedConcurrentExecutions"
_MARGIN = 60


def _require(condition, message="The reviewed uninstall Lambda identity or configuration changed"):
    if not condition:
        raise FleetManagerError(message)


def _standard(config):
    timeout = config.get("Timeout")
    _require(
        type(timeout) is int
        and 1 <= timeout <= 900
        and all(
            config.get(k) is None for k in ("CapacityProviderConfig", "DurableConfig", "MasterArn")
        ),
        "Uninstall cannot drain managed, durable, replicated or nonstandard Lambda functions",
    )
    code = config.get("CodeSha256")
    _require(
        matches(r"[a-zA-Z0-9+/]{43}=", code)
        and base64.b64encode(base64.b64decode(code)).decode() == code
    )
    _require(
        not (config.get("Environment") or {}).get("Error"),
        "Lambda configuration is unavailable for the uninstall review",
    )


def _versions(client, arn, current):
    # A reservation covers every published version too. An older version may
    # have a longer timeout or a different execution model than $LATEST.
    versions, markers = {}, set()
    request = {"FunctionName": arn}
    longest = current["Timeout"]
    while True:
        response = client.list_versions_by_function(**request)
        _require(isinstance(response.get("Versions"), list))
        for config in response["Versions"]:
            _standard(config)
            version = config.get("Version")
            if version == "$LATEST" and config.get("FunctionArn") == arn:
                config = {**config, "FunctionArn": f"{arn}:$LATEST"}
            _require(
                matches(r"\$LATEST|[1-9][0-9]*", version)
                and version not in versions
                and config.get("FunctionName") == current["FunctionName"]
                and config.get("FunctionArn") == f"{arn}:{version}"
            )
            if version == "$LATEST":
                _require(
                    config["CodeSha256"] == current["CodeSha256"]
                    and config["Timeout"] == current["Timeout"]
                )
            versions[version] = configuration_digest(config)
            longest = max(longest, config["Timeout"])
        marker = response.get("NextMarker")
        if marker is None:
            break
        _require(isinstance(marker, str) and marker and marker not in markers)
        markers.add(marker)
        request["Marker"] = marker
    _require("$LATEST" in versions)
    return sha256(versions), longest


def _reservation(value):
    _require(
        value is None or (type(value) is int and value >= 0),
        "Invalid reserved concurrency in uninstall review",
    )
    return value


def _inspect(client, logical, name, arn):
    try:
        config = client.get_function_configuration(FunctionName=arn)
        _require(
            config.get("FunctionName") == name
            and config.get("FunctionArn") == arn
            and config.get("Version") == "$LATEST"
            and config.get("State") == "Active"
            and config.get("LastUpdateStatus") == "Successful",
            "The uninstall Lambda target changed or is not active and settled",
        )
        _standard(config)
        versions, timeout = _versions(client, arn, config)
        reservation = client.get_function_concurrency(FunctionName=arn)
        return {
            "logical_id": logical,
            "physical_id": name,
            "arn": arn,
            "configuration_sha256": configuration_digest(config),
            "code_sha256": config["CodeSha256"],
            "versions_sha256": versions,
            "timeout": timeout,
            "concurrency": _reservation(reservation.get(_RESERVED)),
        }
    except (KeyError, TypeError, ValueError, AttributeError, ClientError, BotoCoreError, OSError):
        raise FleetManagerError("Could not verify every Lambda worker for this uninstall") from None


def _identities(rows):
    logical, names = set(), set()
    for row in rows:
        _require(
            isinstance(row, dict)
            and matches(_LOGICAL, row.get("logical_id"))
            and matches(_FUNCTION, row.get("physical_id"))
            and row["logical_id"] not in logical
            and row["physical_id"] not in names,
            "Missing, qualified or duplicate Lambda function in uninstall review",
        )
        logical.add(row["logical_id"])
        names.add(row["physical_id"])


def inspect_workers(session, resources, account_id, region):
    """Return only stable identifiers, digests, maximum timeouts and original reservations."""
    _require(matches(ACCOUNT, account_id) and matches(REGION, region))
    _require(
        isinstance(resources, list)
        and all(isinstance(row, dict) and row.get("type") for row in resources),
        "Missing or invalid uninstall resource inventory",
    )
    functions = [row for row in resources if row["type"] == "AWS::Lambda::Function"]
    if not functions:
        return []
    _require(
        all(row.get("action") == "delete" for row in functions),
        "Only Lambda functions reviewed for deletion may be paused",
    )
    _identities(functions)
    client = aws_client(session, "lambda")
    prefix = f"arn:{partition(region)}:lambda:{region}:{account_id}:function:"
    return [
        _inspect(client, row["logical_id"], row["physical_id"], prefix + row["physical_id"])
        for row in sorted(functions, key=lambda r: r["logical_id"])
    ]


def _recheck(client, row, *, fenced):
    arn = row.get("arn")
    _require(
        matches(
            rf"arn:(?:aws|aws-us-gov|aws-cn):lambda:{REGION}:{ACCOUNT}:function:"
            + re.escape(row["physical_id"]),
            arn,
        )
    )
    _require(type(row.get("timeout")) is int)
    original = _reservation(row.get("concurrency"))
    live = _inspect(client, row["logical_id"], row["physical_id"], arn)
    reserved = live["concurrency"]
    _require(live == {**row, "concurrency": reserved} and "concurrency" in row)
    _require(
        reserved == 0 if fenced else reserved in (original, 0),
        "Lambda reserved concurrency differs from the reviewed uninstall state",
    )
    return reserved


def verify_fenced(session, workers):
    """Recheck the original worker identities and zero concurrency without writing."""
    if workers:
        _identities(workers)
        client = aws_client(session, "lambda")
        for row in workers:
            _recheck(client, row, fenced=True)


def fence(session, workers):
    """Check all workers before the first write and each one again immediately before its PUT."""
    if not workers:
        return
    _identities(workers)
    client = aws_client(session, "lambda")
    prior = [_recheck(client, row, fenced=False) for row in workers]
    for row, previous in zip(workers, prior, strict=True):
        if _recheck(client, row, fenced=previous == 0) == 0:
            continue
        try:
            result = client.put_function_concurrency(
                FunctionName=row["arn"], ReservedConcurrentExecutions=0
            )
        except (ClientError, BotoCoreError, OSError):
            raise FleetManagerError(
                "Lambda pause unconfirmed. Recheck the original uninstall plan before resuming."
            ) from None
        _require(
            isinstance(result, dict)
            and type(result.get(_RESERVED)) is int
            and result[_RESERVED] == 0,
            "AWS did not confirm the Lambda pause. Recheck the original uninstall plan.",
        )
    verify_fenced(session, workers)


def drain_seconds(workers):
    """Start this wait only after all reviewed workers read back as paused."""
    if not workers:
        return 0
    _require(
        all(
            isinstance(row, dict) and type(row.get("timeout")) is int and 1 <= row["timeout"] <= 900
            for row in workers
        ),
        "Unsafe Lambda timeout in uninstall review",
    )
    return max(row["timeout"] for row in workers) + _MARGIN
