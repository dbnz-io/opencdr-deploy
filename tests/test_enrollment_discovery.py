import json

import pytest
from botocore.exceptions import ClientError

from opencdr_deploy import enrollment_discovery as discovery
from opencdr_deploy.fleet_api import FleetManagerError

ROOT = "r-abcd"
PARENT = "ou-abcd-parent01"
CHILD = "ou-abcd-child001"
OUTSIDE = "ou-abcd-outside1"
FOREIGN = "ou-dupe-outside2"
READER = "123456789013"
MANAGEMENT = "123456789012"
FIRST = "222222222222"
SECOND = "333333333333"
THIRD = "444444444444"
ORGANIZATION = "o-abcdefghij"


class AWS:
    def __init__(self):
        self.calls = []
        self.parents = {PARENT: ROOT, CHILD: PARENT, OUTSIDE: ROOT, FIRST: PARENT, SECOND: CHILD}
        self.children = {PARENT: [CHILD], CHILD: [], OUTSIDE: []}
        self.members = {
            PARENT: [{"Id": FIRST, "State": "ACTIVE", "Email": "never-echo-example@invalid"}],
            CHILD: [{"Id": SECOND, "State": "SUSPENDED"}],
            OUTSIDE: [{"Id": THIRD, "State": "ACTIVE"}],
        }
        self.orgs = [ORGANIZATION]
        self.reader = READER
        self.account_pages = {}
        self.parent_pages = {}
        self.denied = set()
        self.partition = "aws"

    def client(self, service, *, config):
        assert service in {"organizations", "sts"}
        assert config.ignore_configured_endpoint_urls
        self.calls.append(("client", service))
        return self

    def get_caller_identity(self):
        self.calls.append(("get_caller_identity",))
        return {
            "Account": self.reader,
            "Arn": f"arn:{self.partition}:sts::{self.reader}:assumed-role/test/profile",
            "UserId": "private-test-id",
        }

    def describe_organization(self):
        self.calls.append(("describe_organization",))
        org = self.orgs.pop(0) if len(self.orgs) > 1 else self.orgs[0]
        return {"Organization": {"Id": org, "MasterAccountId": MANAGEMENT}}

    def list_roots(self, *, MaxResults):
        assert MaxResults <= 20
        self.calls.append(("list_roots",))
        return {"Roots": [{"Id": ROOT}]}

    def list_parents(self, *, ChildId, MaxResults, NextToken=None):
        assert MaxResults <= 20
        self.calls.append(("list_parents", ChildId, NextToken))
        if ChildId in self.parent_pages:
            queued = self.parent_pages[ChildId]
            return queued.pop(0) if len(queued) > 1 else queued[0]
        ident = self.parents.get(ChildId)
        return {"Parents": [_edge(ident)] if ident else []}

    def list_accounts_for_parent(self, *, ParentId, MaxResults, NextToken=None):
        assert MaxResults <= 20
        self.calls.append(("list_accounts_for_parent", ParentId, NextToken))
        if ParentId in self.denied:
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "private AWS context"}},
                "ListAccountsForParent",
            )
        if (ParentId, NextToken) in self.account_pages:
            return self.account_pages[(ParentId, NextToken)]
        return {"Accounts": self.members[ParentId]}

    def list_organizational_units_for_parent(self, *, ParentId, MaxResults, NextToken=None):
        assert MaxResults <= 20
        self.calls.append(("list_organizational_units_for_parent", ParentId, NextToken))
        return {"OrganizationalUnits": [{"Id": ident} for ident in self.children[ParentId]]}


def _edge(ident):
    return {"Type": "ROOT" if ident == ROOT else "ORGANIZATIONAL_UNIT", "Id": ident}


def _discover(aws, **values):
    args = {
        "profile": "explicit-profile",
        "reader_account_id": READER,
        "organization_id": ORGANIZATION,
        "management_account_id": MANAGEMENT,
        "organizational_unit_ids": [PARENT],
        "regions": ["us-east-1"],
        "session": aws,
    }
    return discovery.discover_enrollment_candidates(**(args | values))


def _account_rows(report):
    return {row["account_id"]: row for row in report["accounts"]}


def _codes(report):
    return {issue["code"] for issue in report["issues"]}


def test_exact_organization_subtree_and_overlapping_approved_units():
    aws = AWS()
    aws.members[PARENT].append({"Id": MANAGEMENT, "State": "ACTIVE"})
    result = _discover(aws, organizational_unit_ids=[CHILD, PARENT])
    assert result["schema"] == "opencdr.enrollment-discovery/v1"
    assert result["state"] == "complete"
    assert result["snapshot"] is False
    assert result["scope"]["organization_id"] == ORGANIZATION
    assert result["scope"]["management_account_id"] == MANAGEMENT
    assert result["scope"]["includes_descendants"] is True
    assert result["observed_at"].endswith("Z")
    assert not result["issues"]
    assert _account_rows(result) == {
        FIRST: {
            "account_id": FIRST,
            "parent_ou_id": PARENT,
            "matched_ou_ids": [PARENT],
            "state": "ACTIVE",
            "eligibility": "candidate",
        },
        SECOND: {
            "account_id": SECOND,
            "parent_ou_id": CHILD,
            "matched_ou_ids": [CHILD, PARENT],
            "state": "SUSPENDED",
            "eligibility": "inactive",
        },
    }
    assert aws.calls.count(("list_accounts_for_parent", CHILD, None)) == 1
    assert ("list_accounts_for_parent", OUTSIDE, None) not in aws.calls
    assert ("list_accounts_for_parent", ROOT, None) not in aws.calls
    assert "never-echo-example" not in json.dumps(result)
    assert "private-test-id" not in json.dumps(result)


def test_explicit_leaf_does_not_inventory_its_ancestors():
    aws = AWS()
    result = _discover(aws, organizational_unit_ids=[CHILD])
    assert result["state"] == "complete"
    assert list(_account_rows(result)) == [SECOND]
    assert ("list_parents", PARENT, None) in aws.calls
    assert ("list_accounts_for_parent", PARENT, None) not in aws.calls


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"reader": "999999999999"}, "reader_identity_mismatch"),
        ({"partition": "aws-us-gov"}, "reader_identity_mismatch"),
        ({"orgs": ["o-xxxxxxxxxx"]}, "organization_identity_mismatch"),
    ],
)
def test_does_not_inventory_an_unapproved_caller_or_organization(overrides, expected):
    aws = AWS()
    for key, value in overrides.items():
        setattr(aws, key, value)
    result = _discover(aws)
    assert result["state"] == "unavailable"
    assert not result["accounts"]
    assert _codes(result) == {expected}
    assert not any(call[0].startswith("list_") for call in aws.calls)


def test_rechecks_organization_before_disclosure():
    aws = AWS()
    aws.orgs = [ORGANIZATION, "o-xxxxxxxxxx"]
    result = _discover(aws)
    assert result["state"] == "unavailable"
    assert not result["accounts"]


def test_rechecks_the_ou_ancestry_and_drops_moved_subtree():
    aws = AWS()
    aws.parent_pages[PARENT] = [{"Parents": [_edge(ROOT)]}, {"Parents": [_edge(OUTSIDE)]}]
    result = _discover(aws)
    assert result["state"] == "unavailable"
    assert not result["accounts"]
    assert "changed_ou_ancestry" in _codes(result)


def test_rechecks_account_parent_and_withholds_moved_account():
    aws = AWS()
    aws.parents[FIRST] = OUTSIDE
    result = _discover(aws)
    assert result["state"] == "partial"
    assert list(_account_rows(result)) == [SECOND]
    assert _codes(result) == {"changed_account_membership"}
    assert FIRST not in json.dumps(result)


def test_no_reads_inside_an_ou_from_another_root():
    aws = AWS()
    result = _discover(aws, organizational_unit_ids=[FOREIGN])
    assert result["state"] == "unavailable"
    assert _codes(result) == {"invalid_ou_ancestry"}
    assert not any(call[0] in {"list_accounts_for_parent", "list_parents"} for call in aws.calls)


def test_empty_pages_are_followed_until_the_provider_exhausts_the_cursor():
    aws = AWS()
    aws.account_pages[PARENT, None] = {"Accounts": [], "NextToken": "aws-issued"}
    aws.account_pages[PARENT, "aws-issued"] = {"Accounts": aws.members[PARENT]}
    result = _discover(aws)
    assert result["state"] == "complete"
    assert set(_account_rows(result)) == {FIRST, SECOND}
    assert ("list_accounts_for_parent", PARENT, "aws-issued") in aws.calls
    assert "aws-issued" not in json.dumps(result)


def test_repeated_pagination_token_withholds_incomplete_subtree_rows():
    aws = AWS()
    aws.account_pages[PARENT, None] = {"Accounts": aws.members[PARENT], "NextToken": "cycle"}
    aws.account_pages[PARENT, "cycle"] = {"Accounts": [], "NextToken": "cycle"}
    result = _discover(aws)
    assert result["state"] == "partial"
    assert list(_account_rows(result)) == [SECOND]
    assert _codes(result) == {"invalid_pagination"}


def test_reports_partial_and_unavailable_when_organizations_reads_are_denied():
    aws = AWS()
    aws.denied.add(CHILD)
    partial = _discover(aws)
    assert partial["state"] == "partial"
    assert list(_account_rows(partial)) == [FIRST]
    assert "access_denied" in _codes(partial)
    assert "private AWS context" not in json.dumps(partial)
    aws.denied.add(PARENT)
    unavailable = _discover(aws)
    assert unavailable["state"] == "unavailable"
    assert not unavailable["accounts"]


def test_duplicate_conflicting_accounts_and_unsupported_states_are_not_eligible():
    aws = AWS()
    aws.members[CHILD].append({"Id": FIRST, "State": "ACTIVE"})
    aws.members[PARENT].append({"Id": THIRD, "State": "NEW_UNRECOGNIZED_VALUE"})
    aws.parents[THIRD] = PARENT
    result = _discover(aws)
    assert result["state"] == "partial"
    assert FIRST not in _account_rows(result)
    assert _account_rows(result)[THIRD]["eligibility"] == "state_unknown"
    assert _codes(result) == {"duplicate_account", "account_state_unknown"}
    assert "NEW_UNRECOGNIZED_VALUE" not in json.dumps(result)


@pytest.mark.parametrize(
    "overrides",
    [
        {"profile": ""},
        {"organization_id": "anything"},
        {"organizational_unit_ids": [PARENT, PARENT]},
        {"organizational_unit_ids": ["r-abcd"]},
        {"regions": ["us-east-1", "us-gov-west-1"]},
    ],
)
def test_invalid_scope_has_no_aws_calls(overrides):
    aws = AWS()
    with pytest.raises(FleetManagerError):
        _discover(aws, **overrides)
    assert not aws.calls


def test_reads_have_a_hard_budget_and_never_report_the_partial_scope_complete(monkeypatch):
    aws = AWS()
    monkeypatch.setattr(discovery, "MAX_CALLS", 5)
    result = _discover(aws)
    assert result["state"] in {"partial", "unavailable"}
    assert "read_budget_exceeded" in _codes(result)
    assert not result["accounts"]
