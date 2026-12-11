"""Operator-reviewed activation of a later StackSet member."""

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import stackset_deploy as deploy
from .deployment_template import digest
from .enrollment_stackset_evidence import observe_future_stackset_member
from .fleet_api import FleetManagerError
from .stackset_activation import MemberRuntime, caller_identity, require, verify_member_recovery

REF_FIELDS = {
    "deployment_plan",
    "deployment_plan_sha256",
    "scope",
    "scope_sha256",
    "operation_id",
}


def read_scope(path):
    path = Path(path)
    require(
        not path.is_symlink() and path.is_file(), "Use a regular reviewed enrollment scope file"
    )
    with path.open("rb") as stream:
        raw = stream.read(65_537)
    require(len(raw) <= 65_536, "Reviewed enrollment scope exceeds the size limit")
    value = json.loads(raw, object_pairs_hook=deploy.unique_fields)
    require(isinstance(value, dict), "Use the independently reviewed enrollment scope")
    return value


def stable_evidence(value):
    return {name: field for name, field in value.items() if name != "observed_at"}


@dataclass(frozen=True)
class LaterMemberActivation(MemberRuntime):
    refs: dict
    evidence: dict
    release_scope: dict
    admin_profile: str
    admin_session: Any

    def verify_unlocked(self):
        verify_member_recovery(self.admin_session, self.release_scope, self.stack_id)

    def recheck(self):
        current = observe_future_stackset_member(
            scope=read_scope(self.refs["scope"]),
            scope_sha256=self.refs["scope_sha256"],
            profile=self.admin_profile,
            account_id=self.account_id,
            region=self.region,
            operation_id=self.refs["operation_id"],
            session=self.admin_session,
        )
        require(
            stable_evidence(current) == self.evidence,
            "The later member or reviewed enrollment scope changed before activation",
        )
        self.recheck_member()


def verify_artifacts(admin, scope, artifact, runtime, template_bytes):
    s3 = admin.client("s3", config=deploy.CONFIG)
    deploy.verify_bucket(s3, scope)
    for key, sha, payload in (
        (artifact["runtime_key"], artifact["runtime_sha256"], runtime),
        (artifact["template_key"], artifact["template_sha256"], template_bytes),
    ):
        head = s3.head_object(**deploy.bucket_request(scope), Key=key, ChecksumMode="ENABLED")
        require(
            isinstance(head.get("VersionId"), str)
            and head["VersionId"] not in ("", "null")
            and head.get("ChecksumSHA256") == base64.b64encode(bytes.fromhex(sha)).decode()
            and head.get("ContentLength") == len(payload)
            and head.get("ServerSideEncryption") == "AES256",
            "The original versioned release object does not match the reviewed artifact",
        )


def verify_later_activation(
    *,
    refs,
    directory,
    release_sha256,
    stack_id,
    account_id,
    region,
    profile,
    admin_profile,
    member_session,
):
    require(
        isinstance(refs, dict)
        and set(refs) == REF_FIELDS
        and all(isinstance(value, str) and value for value in refs.values())
        and profile
        and admin_profile
        and profile != admin_profile
        and directory
        and deploy.matches(deploy.HASH, release_sha256),
        "Use exact reviewed files, a release digest, and separate AWS profiles",
    )
    try:
        original = deploy.read_plan(refs["deployment_plan"], refs["deployment_plan_sha256"])
        source = original["scope"]
        standing = read_scope(refs["scope"])
        arn = standing.get("stack_set_arn")
        arn_prefix = deploy.set_arn_prefix(source)
        require(
            original["operation"] == "create"
            and account_id not in original["organizational_parents"]
            and source["region"] == region
            and isinstance(arn, str)
            and arn.startswith(arn_prefix)
            and deploy.known_set_id(arn[len(arn_prefix) :], source)
            and standing.get("initial_create_operation_id") == original["plan_id"]
            and standing.get("organization_id") == source["organization_id"]
            and standing.get("management_account_id") == source["management_account_id"]
            and standing.get("reader_account_id") == source["account_id"]
            and standing.get("call_as") == source["call_as"].upper().replace("-", "_")
            and standing.get("stage") == source["stage"]
            and standing.get("target_ids") == source["organizational_unit_id"]
            and standing.get("regions") == [region]
            and standing.get("release_manifest_sha256") == release_sha256
            and original["artifact"]["manifest_sha256"] == release_sha256,
            "The initial artifact plan does not match the separate later-member scope",
        )
        artifact, template, runtime, template_bytes = deploy.source_template(
            directory,
            release_sha256,
            source,
        )
        require(
            artifact == original["artifact"]
            and standing.get("template_sha256") == artifact["template_sha256"]
            and standing.get("parameters_sha256")
            == digest(deploy.expected_parameters(template, artifact)),
            "The pinned release and StackSet definition differ from the later-member scope",
        )
        admin = boto3.Session(profile_name=admin_profile, region_name=region)
        admin_identity = caller_identity(admin, source["account_id"], region)
        member = caller_identity(member_session, account_id, region)
        if account_id == source["account_id"]:
            member_id = member.get("UserId", "").split(":", 1)[0]
            admin_id = admin_identity.get("UserId", "").split(":", 1)[0]
            require(
                member_id and admin_id and member_id != admin_id,
                "Use independent AWS principals for member activation and StackSet evidence",
            )
        evidence = observe_future_stackset_member(
            scope=standing,
            scope_sha256=refs["scope_sha256"],
            profile=admin_profile,
            account_id=account_id,
            region=region,
            operation_id=refs["operation_id"],
            session=admin,
        )
        require(evidence["stack_arn"] == stack_id, "Use the observed later member stack ARN")
        verify_artifacts(admin, source, artifact, runtime, template_bytes)
    except (BotoCoreError, ClientError, KeyError, OSError, RecursionError, TypeError, ValueError):
        raise FleetManagerError("Could not verify later-member activation inputs") from None
    return LaterMemberActivation(
        stack_id=stack_id,
        account_id=account_id,
        region=region,
        session=member_session,
        actor=member["Arn"],
        template=template,
        artifact=artifact,
        refs=refs,
        evidence=stable_evidence(evidence),
        release_scope=source,
        admin_profile=admin_profile,
        admin_session=admin,
    )
