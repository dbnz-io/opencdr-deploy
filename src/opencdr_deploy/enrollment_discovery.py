"""Read-only observation of current AWS membership in approved OU subtrees."""

from __future__ import annotations

import re
from collections import deque
from datetime import UTC, datetime

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .fleet_api import FleetManagerError

ACCOUNT = re.compile(r"[0-9]{12}")
ORGANIZATION = re.compile(r"o-[0-9a-z]{10,32}")
ROOT = re.compile(r"r-[0-9a-z]{4,32}")
OU = re.compile(r"ou-([0-9a-z]{4,32})-[0-9a-z]{8,32}")
REGION = re.compile(r"[a-z]{2}(?:-[a-z0-9]+)+-[1-9][0-9]{0,2}")
ACCOUNT_STATES = {"PENDING_ACTIVATION", "ACTIVE", "SUSPENDED", "PENDING_CLOSURE", "CLOSED"}
ELIGIBILITY = {"ACTIVE": "candidate", None: "state_unknown"}
MAX_UNITS = 100
MAX_ACCOUNTS = 1000
MAX_PARENT_DEPTH = 12
MAX_PAGES = 50
MAX_CALLS = 1600
PAGE_SIZE = 20
READ_CONFIG = Config(
    connect_timeout=3,
    read_timeout=8,
    retries={"mode": "standard", "total_max_attempts": 2},
    ignore_configured_endpoint_urls=True,
)


class _Unavailable(Exception):
    pass


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _exact_values(values, pattern, maximum):
    if (
        not isinstance(values, (tuple, list))
        or not 1 <= len(values) <= maximum
        or any(not _matches(pattern, value) for value in values)
        or len(set(values)) != len(values)
    ):
        raise FleetManagerError("Provide a bounded, distinct list of exact OU IDs and Regions")
    return sorted(values)


def _partition(region):
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    if region.startswith("cn-"):
        return "aws-cn"
    return "aws"


class _Reader:
    def __init__(self):
        self.calls = 0

    def call(self, method, **kwargs):
        if self.calls >= MAX_CALLS:
            raise _Unavailable("read_budget_exceeded")
        self.calls += 1
        try:
            response = method(**kwargs)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}:
                raise _Unavailable("access_denied") from None
            raise _Unavailable("aws_read_failed") from None
        except BotoCoreError:
            raise _Unavailable("aws_read_failed") from None
        if not isinstance(response, dict):
            raise _Unavailable("invalid_aws_response")
        return response

    def list(self, method, key, **kwargs):
        values, tokens = [], set()
        token = None
        for _ in range(MAX_PAGES):
            request = dict(kwargs, NextToken=token) if token else kwargs
            page = self.call(method, MaxResults=PAGE_SIZE, **request)
            items = page.get(key)
            if (
                not isinstance(items, list)
                or len(items) > PAGE_SIZE
                or any(not isinstance(item, dict) for item in items)
            ):
                raise _Unavailable("invalid_aws_response")
            values.extend(items)
            token = page.get("NextToken")
            if token is None:
                return values
            if not isinstance(token, str) or not 1 <= len(token) <= 4096 or token in tokens:
                raise _Unavailable("invalid_pagination")
            tokens.add(token)
        raise _Unavailable("read_budget_exceeded")


class _Observation:
    def __init__(self, scope, aws):
        self.scope = scope
        self.aws = aws
        self.reader = _Reader()
        self.root = None
        self.issues = set()
        self.names = {}

    def issue(self, code, unit=None):
        self.issues.add((code, unit or ""))

    def verify_organization(self):
        response = self.reader.call(self.aws.describe_organization)
        org = response.get("Organization")
        if (
            not isinstance(org, dict)
            or org.get("Id") != self.scope["organization_id"]
            or org.get("MasterAccountId") != self.scope["management_account_id"]
        ):
            raise _Unavailable("organization_identity_mismatch")

    def parent(self, child):
        parents = self.reader.list(self.aws.list_parents, "Parents", ChildId=child)
        if len(parents) != 1:
            raise _Unavailable("unverified_parent")
        parent = parents[0]
        ident = parent.get("Id")
        if parent.get("Type") == "ROOT" and ident == self.root:
            return ident
        if (
            parent.get("Type") == "ORGANIZATIONAL_UNIT"
            and _matches(OU, ident)
            and ident.startswith("ou-" + self.root[2:] + "-")
        ):
            return ident
        raise _Unavailable("unverified_parent")

    def ancestors(self, unit):
        path = [unit]
        while len(path) <= MAX_PARENT_DEPTH:
            parent = self.parent(path[-1])
            if parent == self.root:
                return tuple(path)
            if parent in path:
                break
            path.append(parent)
        raise _Unavailable("invalid_ou_ancestry")

    def collect(self):
        self.verify_organization()
        roots = self.reader.list(self.aws.list_roots, "Roots")
        if len(roots) != 1 or not _matches(ROOT, roots[0].get("Id")):
            raise _Unavailable("unverified_organization_root")
        self.root = roots[0]["Id"]
        requested = self.scope["organizational_unit_ids"]
        proven = {}
        for unit in requested:
            try:
                if not unit.startswith("ou-" + self.root[2:] + "-"):
                    raise _Unavailable("invalid_ou_ancestry")
                proven[unit] = self.ancestors(unit)
            except _Unavailable as error:
                self.issue(str(error), unit)

        # Reject every branch whose already-read ancestry contradicts another
        # observed edge. Incomplete selected subtrees never imply zero accounts.
        pending = deque(proven)
        inspected = set()
        known = {}
        conflicts = set()
        complete_reads = set()
        budget_hit = False
        while pending and not budget_hit:
            unit = pending.popleft()
            if unit in inspected:
                continue
            inspected.add(unit)
            if len(inspected) > MAX_UNITS:
                self.issue("read_budget_exceeded")
                break
            try:
                accounts = self.reader.list(
                    self.aws.list_accounts_for_parent, "Accounts", ParentId=unit
                )
                complete_reads.add(unit)
                for account in accounts:
                    ident = account.get("Id")
                    if not _matches(ACCOUNT, ident):
                        self.issue("invalid_aws_response", unit)
                        continue
                    if ident == self.scope["management_account_id"]:
                        continue
                    if isinstance(account.get("Name"), str):
                        self.names[ident] = account["Name"]
                    state = account.get("State", account.get("Status"))
                    state = state if isinstance(state, str) and state in ACCOUNT_STATES else None
                    if ident in known:
                        self.issue("duplicate_account", unit)
                        if known[ident] != (unit, state):
                            conflicts.add(ident)
                    elif len(known) >= MAX_ACCOUNTS:
                        self.issue("read_budget_exceeded")
                        budget_hit = True
                        break
                    else:
                        known[ident] = (unit, state)
            except _Unavailable as error:
                self.issue(str(error), unit)
            if budget_hit:
                break
            try:
                children = self.reader.list(
                    self.aws.list_organizational_units_for_parent,
                    "OrganizationalUnits",
                    ParentId=unit,
                )
                child_ids = [child.get("Id") for child in children]
                if any(not _matches(OU, child) for child in child_ids):
                    raise _Unavailable("invalid_aws_response")
                if len(set(child_ids)) != len(child_ids):
                    self.issue("duplicate_organizational_unit", unit)
                for child in sorted(set(child_ids)):
                    try:
                        if child in proven[unit] or self.parent(child) != unit:
                            raise _Unavailable("changed_ou_ancestry")
                        path = (child, *proven[unit])
                        if (
                            len(path) > MAX_PARENT_DEPTH
                            or child in proven
                            and proven[child] != path
                        ):
                            raise _Unavailable("changed_ou_ancestry")
                        if child not in proven and len(proven) >= MAX_UNITS:
                            raise _Unavailable("read_budget_exceeded")
                        proven[child] = path
                        pending.append(child)
                    except _Unavailable as error:
                        self.issue(str(error), unit)
            except _Unavailable as error:
                self.issue(str(error), unit)

        checked = {}
        rows = []
        # Compare every edge in each disclosed path again, including ancestors
        # above the selected OU. Share those reads across overlapping scopes.
        for unit, path in proven.items():
            for index, child in enumerate(path):
                if child not in checked:
                    try:
                        checked[child] = self.parent(child)
                    except _Unavailable as error:
                        checked[child] = None
                        self.issue(str(error), unit)
                expected = path[index + 1] if index + 1 < len(path) else self.root
                if checked[child] != expected:
                    self.issue("changed_ou_ancestry", unit)
                    complete_reads.discard(unit)
                    break
        for ident, (parent, state) in sorted(known.items()):
            if ident in conflicts or parent not in complete_reads:
                continue
            try:
                if self.parent(ident) != parent:
                    raise _Unavailable("changed_account_membership")
            except _Unavailable as error:
                self.issue(str(error), parent)
                continue
            if state is None:
                self.issue("account_state_unknown", parent)
            matched = sorted(set(proven[parent]).intersection(requested))
            rows.append(
                {
                    "account_id": ident,
                    "parent_ou_id": parent,
                    "matched_ou_ids": matched,
                    "state": state or "unknown",
                    "eligibility": ELIGIBILITY.get(state, "inactive"),
                }
            )

        self.verify_organization()
        if not complete_reads:
            return "unavailable", []
        if self.issues:
            return "partial", rows
        return "complete", rows


def discover_enrollment_candidates(
    *,
    profile,
    reader_account_id,
    organization_id,
    management_account_id,
    organizational_unit_ids,
    regions,
    session=None,
    display_names=None,
):
    """Observe current membership. Future-account decisions still need a prior roster."""
    if (
        not isinstance(profile, str)
        or not 1 <= len(profile) <= 256
        or not profile.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in profile)
        or not _matches(ACCOUNT, reader_account_id)
        or not _matches(ACCOUNT, management_account_id)
        or not _matches(ORGANIZATION, organization_id)
    ):
        raise FleetManagerError("Provide an explicit profile and the approved AWS identities")
    units = _exact_values(organizational_unit_ids, OU, MAX_UNITS)
    regions = _exact_values(regions, REGION, 32)
    if len({_partition(region) for region in regions}) != 1:
        raise FleetManagerError("All approved Regions must belong to the same AWS partition")
    scope = {
        "reader_account_id": reader_account_id,
        "organization_id": organization_id,
        "management_account_id": management_account_id,
        "organizational_unit_ids": units,
        "regions": regions,
        "includes_descendants": True,
    }
    issues = []
    try:
        session = (
            session
            if session is not None
            else boto3.Session(profile_name=profile, region_name=regions[0])
        )
        caller = _Reader().call(session.client("sts", config=READ_CONFIG).get_caller_identity)
        arn = caller.get("Arn")
        partition = _partition(regions[0])
        prefixes = (
            f"arn:{partition}:sts::{reader_account_id}:",
            f"arn:{partition}:iam::{reader_account_id}:",
        )
        if (
            caller.get("Account") != reader_account_id
            or not isinstance(arn, str)
            or not any(arn.startswith(prefix) and len(arn) > len(prefix) for prefix in prefixes)
        ):
            raise _Unavailable("reader_identity_mismatch")

        observation = _Observation(scope, session.client("organizations", config=READ_CONFIG))
        state, rows = observation.collect()
        if display_names is not None:
            # Display-only labels. Never add names or emails to the stored policy or evidence.
            for row in rows:
                ident = row["account_id"]
                if ident in observation.names:
                    display_names[ident] = observation.names[ident]
        issues = [
            {"code": code, **({"organizational_unit_id": unit} if unit else {})}
            for code, unit in sorted(observation.issues)
        ]
    except _Unavailable as error:
        state, rows, issues = "unavailable", [], [{"code": str(error)}]
    except (BotoCoreError, ClientError):
        state, rows, issues = "unavailable", [], [{"code": "aws_read_failed"}]

    return {
        "schema": "opencdr.enrollment-discovery/v1",
        "state": state,
        "source": "aws-organizations",
        "scope": scope,
        "snapshot": False,
        "observed_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "accounts": rows,
        "issues": issues,
    }
