"""Organizations collector against moto: not in an organization, management account with
OUs and SCPs, and refusals that mean "not available here"."""

import json

import pytest
from moto import mock_aws

from app.cloud.aws.common import Recorder
from app.cloud.aws.organizations import collect_organization
from tests.unit.cloud.synthetic import load_build_account

ACCOUNT = "123456789012"
DENY_PUT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Deny", "Action": "s3:PutObject", "Resource": "*"}],
}


@pytest.fixture
def session():
    with mock_aws():
        yield load_build_account().session()


def org_with_scps(sess):
    """The session's account is the management account, moved into ou prod/data, with an
    SCP on the OU and one on an OU the account is not in."""
    org = sess.client("organizations")
    org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]
    prod = org.create_organizational_unit(ParentId=root, Name="prod")["OrganizationalUnit"]["Id"]
    data = org.create_organizational_unit(ParentId=prod, Name="data")["OrganizationalUnit"]["Id"]
    other = org.create_organizational_unit(ParentId=root, Name="sandbox")["OrganizationalUnit"][
        "Id"
    ]
    org.move_account(AccountId=ACCOUNT, SourceParentId=root, DestinationParentId=data)

    def scp(name, doc, target):
        pid = org.create_policy(
            Content=json.dumps(doc), Description=name, Name=name, Type="SERVICE_CONTROL_POLICY"
        )["Policy"]["PolicySummary"]["Id"]
        org.attach_policy(PolicyId=pid, TargetId=target)
        return pid

    return {
        "root": root,
        "prod": prod,
        "data": data,
        "no_put": scp("no-put", DENY_PUT, prod),
        "elsewhere": scp("elsewhere", DENY_PUT, other),
    }


def test_no_organization_is_null_and_not_partial(session):
    rec = Recorder()
    assert collect_organization(session, ACCOUNT, rec) is None
    assert rec.partial is False and rec.errors == []
    cov = {c["permission"]: c["status"] for c in rec.coverage()}
    assert cov["organizations:DescribeOrganization"] == "not_tested"


def test_management_account_gets_path_and_the_scps_on_it(session):
    ids = org_with_scps(session)
    rec = Recorder()
    org = collect_organization(session, ACCOUNT, rec)
    assert org["id"].startswith("o-")
    assert org["is_management_account"] is True
    assert org["account_path"] == [ids["root"], ids["prod"], ids["data"], ACCOUNT]
    by_name = {s["name"]: s for s in org["scps"]}
    assert set(by_name) == {"FullAWSAccess", "no-put"}  # "elsewhere" is not on the path
    assert by_name["no-put"] == {
        "id": ids["no_put"],
        "name": "no-put",
        "aws_managed": False,
        "document": DENY_PUT,
        "attached_to": [ids["prod"]],
    }
    full = by_name["FullAWSAccess"]
    assert full["aws_managed"] is True
    assert full["document"]["Statement"][0]["Action"] == "*"
    assert full["attached_to"][0] == ids["root"]
    assert set(full["attached_to"]) <= set(org["account_path"])
    assert rec.partial is False
    assert "elsewhere" not in json.dumps(org)


def test_org_readable_but_policies_refused_is_a_gap(session):
    # DescribeOrganization succeeds (the account IS in an organization), but listing the
    # SCPs is then denied. That is a permission gap, not "not available here": the SCPs may
    # restrict access and we could not read them, so the scan must be partial (the
    # effective-access engine must treat SCPs as unknown, never silently assume none).
    org_with_scps(session)
    load_build_account().deny_operation(
        session, "organizations", "ListPolicies", code="AccessDeniedException"
    )
    rec = Recorder()
    assert collect_organization(session, ACCOUNT, rec) is None
    assert rec.partial is True
    cov = {c["permission"]: c["status"] for c in rec.coverage()}
    assert cov["organizations:DescribeOrganization"] == "ok"
    assert cov["organizations:ListPolicies"] == "denied"


def test_a_member_account_is_not_the_management_account(session):
    org_with_scps(session)

    def member(parsed, _params):
        parsed["Organization"]["MasterAccountId"] = "999988887777"

    load_build_account().patch_response(session, "organizations", "DescribeOrganization", member)
    org = collect_organization(session, ACCOUNT, Recorder())
    assert org["is_management_account"] is False  # delegated administrator


def test_unreadable_scp_document_is_unknown_and_partial(session):
    org_with_scps(session)
    load_build_account().deny_operation(
        session, "organizations", "DescribePolicy", code="TooManyRequestsException"
    )
    rec = Recorder()
    org = collect_organization(session, ACCOUNT, rec)
    assert [s["document"] for s in org["scps"]] == [None, None]
    assert rec.partial is True


def test_unreadable_targets_make_the_whole_block_unknown(session):
    org_with_scps(session)
    load_build_account().deny_operation(
        session, "organizations", "ListTargetsForPolicy", code="ServiceException"
    )
    rec = Recorder()
    assert collect_organization(session, ACCOUNT, rec) is None
    assert rec.partial is True


def test_targets_refused_is_a_gap_like_the_other_deep_calls(session):
    # ListTargetsForPolicy is now guarded consistently with the other deep org calls: an
    # AccessDenied there (once we know we are in an org) is a gap, not a silent drop.
    org_with_scps(session)
    load_build_account().deny_operation(
        session, "organizations", "ListTargetsForPolicy", code="AccessDeniedException"
    )
    rec = Recorder()
    assert collect_organization(session, ACCOUNT, rec) is None
    assert rec.partial is True
    cov = {c["permission"]: c["status"] for c in rec.coverage()}
    assert cov["organizations:ListTargetsForPolicy"] == "denied"
