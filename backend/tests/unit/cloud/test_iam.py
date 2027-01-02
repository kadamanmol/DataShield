"""IAM collector against moto: identities, policies, keys (last 4 only), the credential
report and its fallback, pagination."""

import json

import pytest
from moto import mock_aws

from app.cloud.aws import iam as iam_mod
from app.cloud.aws.common import Recorder
from app.cloud.aws.iam import collect_iam, credential_report, root_facts
from tests.unit.cloud.synthetic import load_build_account, record_calls

DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    monkeypatch.setattr(iam_mod, "sleep", lambda _s: None)


@pytest.fixture
def session():
    with mock_aws():
        yield load_build_account().session()


def test_users_groups_roles_and_policies(session):
    iam = session.client("iam")
    iam.create_policy(PolicyName="ds-test-managed", PolicyDocument=json.dumps(DOC))
    managed = "arn:aws:iam::123456789012:policy/ds-test-managed"
    iam.create_group(GroupName="ds-test-group")
    iam.attach_group_policy(GroupName="ds-test-group", PolicyArn=managed)
    iam.put_group_policy(GroupName="ds-test-group", PolicyName="g", PolicyDocument=json.dumps(DOC))
    iam.create_user(UserName="ds-test-user")
    iam.add_user_to_group(UserName="ds-test-user", GroupName="ds-test-group")
    iam.attach_user_policy(UserName="ds-test-user", PolicyArn=managed)
    iam.put_user_policy(UserName="ds-test-user", PolicyName="u", PolicyDocument=json.dumps(DOC))
    iam.create_login_profile(UserName="ds-test-user", Password="Synthetic-Only-1!")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName="ds-test-role", AssumeRolePolicyDocument=json.dumps(trust))
    iam.put_role_policy(RoleName="ds-test-role", PolicyName="r", PolicyDocument=json.dumps(DOC))
    iam.create_service_linked_role(AWSServiceName="elasticbeanstalk.amazonaws.com")

    rec = Recorder()
    out = collect_iam(session, rec)
    assert rec.partial is False, rec.errors
    (user,) = out["users"]
    assert user["name"] == "ds-test-user"
    assert user["arn"] == "arn:aws:iam::123456789012:user/ds-test-user"
    assert user["password_enabled"] is True
    assert user["mfa_active"] is False
    assert user["groups"] == ["ds-test-group"]
    assert user["attached_policy_arns"] == [managed]
    assert user["inline_policy_keys"] == ["user/ds-test-user/u"]
    assert user["access_keys"] == []
    (group,) = out["groups"]
    assert group == {
        "name": "ds-test-group",
        "arn": "arn:aws:iam::123456789012:group/ds-test-group",
        "attached_policy_arns": [managed],
        "inline_policy_keys": ["group/ds-test-group/g"],
    }
    roles = {r["name"]: r for r in out["roles"]}
    assert roles["ds-test-role"]["trust_policy"] == trust
    assert roles["ds-test-role"]["service_linked"] is False
    assert roles["ds-test-role"]["inline_policy_keys"] == ["role/ds-test-role/r"]
    assert roles["ds-test-role"]["last_used_at"] is None
    assert roles["AWSServiceRoleForElasticBeanstalk"]["service_linked"] is True
    pol = out["policies"]
    assert pol[managed] == {"name": "ds-test-managed", "aws_managed": False, "document": DOC}
    for key in ("user/ds-test-user/u", "group/ds-test-group/g", "role/ds-test-role/r"):
        assert pol[key]["document"] == DOC and pol[key]["aws_managed"] is False
    assert out["root"] == {"mfa_active": None, "access_keys_active": None}  # moto: no root row


def test_access_keys_keep_only_the_last_four(session):
    iam = session.client("iam")
    iam.create_user(UserName="ds-test-keys")
    key = iam.create_access_key(UserName="ds-test-keys")["AccessKey"]
    iam.update_access_key(
        UserName="ds-test-keys", AccessKeyId=key["AccessKeyId"], Status="Inactive"
    )
    iam.create_access_key(UserName="ds-test-keys")
    out = collect_iam(session, Recorder())
    keys = out["users"][0]["access_keys"]
    assert len(keys) == 2
    assert {k["status"] for k in keys} == {"Active", "Inactive"}
    for k in keys:
        assert set(k) == {"key_id_last4", "status", "created_at", "last_used_at"}
        assert len(k["key_id_last4"]) == 4
        assert k["last_used_at"] is None
    dumped = json.dumps(out)
    assert key["AccessKeyId"] not in dumped
    assert key["SecretAccessKey"] not in dumped


def test_aws_managed_policy_document():
    build = load_build_account()
    with mock_aws(config=build.MOCK_CONFIG):
        session = build.session()
        iam = session.client("iam")
        iam.create_user(UserName="ds-test-admin")
        iam.attach_user_policy(UserName="ds-test-admin", PolicyArn=build.ADMIN_POLICY_ARN)
        out = collect_iam(session, Recorder())
    assert out["policies"][build.ADMIN_POLICY_ARN] == {
        "name": "AdministratorAccess",
        "aws_managed": True,
        "document": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        },
    }


REPORT = (
    "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
    "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
    "access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,"
    "cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n"
    "<root_account>,arn:aws:iam::123456789012:root,2020-01-01T00:00:00+00:00,not_supported,"
    "2026-12-01T10:00:00+00:00,not_supported,not_supported,false,true,2020-01-02T00:00:00+00:00,"
    "N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
    "bob,arn:aws:iam::123456789012:user/bob,2021-01-01T00:00:00+00:00,true,"
    "2026-11-30T08:00:00+00:00,N/A,N/A,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,"
    "false,N/A,false,N/A\n"
)


class FakeReportClient:
    def __init__(self, states):
        self.states = list(states)
        self.generated = 0

    def generate_credential_report(self):
        self.generated += 1
        return {"State": self.states.pop(0)}

    def get_credential_report(self):
        return {"Content": REPORT.encode(), "ReportFormat": "text/csv"}


def test_credential_report_polls_then_parses_root():
    client = FakeReportClient(["STARTED", "INPROGRESS", "COMPLETE"])
    rec = Recorder()
    report = credential_report(client, rec)
    assert client.generated == 3
    assert root_facts(report) == {"mfa_active": False, "access_keys_active": True}
    bob = report["arn:aws:iam::123456789012:user/bob"]
    assert bob["mfa_active"] == "true"
    assert rec.partial is False


def test_credential_report_that_never_completes_is_an_error():
    client = FakeReportClient(["STARTED"] * iam_mod.REPORT_POLLS)
    rec = Recorder()
    assert credential_report(client, rec) is None
    assert rec.errors == [
        {"service": "iam", "operation": "GenerateCredentialReport", "code": "ReportNotReady"}
    ]
    assert root_facts(None) == {"mfa_active": None, "access_keys_active": None}


def test_credential_report_probe_does_not_wait_or_flag_an_error():
    # The verify path probes the permission once and gives up without waiting out the
    # report generation (~37.5s) that would otherwise blow the verify budget, and without
    # recording a failure: GenerateCredentialReport is still marked ok, nothing is refused.
    client = FakeReportClient(["STARTED"] * iam_mod.REPORT_POLLS)
    rec = Recorder()
    assert credential_report(client, rec, polls=1, mark_not_ready=False) is None
    assert client.generated == 1  # probed once, did not poll to completion
    assert rec.errors == []  # GetCredentialReport stays not_tested, not an error
    assert rec.ok.get("iam:GenerateCredentialReport") == 1


def test_report_refused_falls_back_to_login_profile_and_mfa_devices(session):
    iam = session.client("iam")
    iam.create_user(UserName="ds-test-console")
    iam.create_login_profile(UserName="ds-test-console", Password="Synthetic-Only-1!")
    iam.create_virtual_mfa_device(VirtualMFADeviceName="ds-test-mfa")
    iam.enable_mfa_device(
        UserName="ds-test-console",
        SerialNumber="arn:aws:iam::123456789012:mfa/ds-test-mfa",
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )
    iam.create_user(UserName="ds-test-nopass")
    load_build_account().deny_operation(session, "iam", "GenerateCredentialReport")
    rec = Recorder()
    calls = record_calls(session)
    out = collect_iam(session, rec)
    users = {u["name"]: u for u in out["users"]}
    assert users["ds-test-console"]["password_enabled"] is True
    assert users["ds-test-console"]["mfa_active"] is True
    assert users["ds-test-nopass"]["password_enabled"] is False  # NoSuchEntity is an answer
    assert users["ds-test-nopass"]["mfa_active"] is False
    assert out["root"] == {"mfa_active": None, "access_keys_active": None}
    assert "iam:GetLoginProfile" in calls and "iam:ListMFADevices" in calls
    assert rec.partial is True
    assert [e["operation"] for e in rec.errors] == ["GenerateCredentialReport"]


def test_refused_inline_policy_leaves_its_document_unknown(session):
    iam = session.client("iam")
    iam.create_role(RoleName="ds-test-r", AssumeRolePolicyDocument=json.dumps(DOC))
    iam.put_role_policy(RoleName="ds-test-r", PolicyName="p", PolicyDocument=json.dumps(DOC))
    load_build_account().deny_operation(session, "iam", "GetRolePolicy")
    rec = Recorder()
    out = collect_iam(session, rec)
    assert out["roles"][0]["inline_policy_keys"] == ["role/ds-test-r/p"]
    assert out["policies"]["role/ds-test-r/p"]["document"] is None
    assert rec.errors[0]["resource"] == "role/ds-test-r/p"


def test_role_list_refused_gives_none(session):
    load_build_account().deny_operation(session, "iam", "ListRoles")
    rec = Recorder()
    out = collect_iam(session, rec)
    assert out["roles"] is None
    assert out["users"] == [] and out["groups"] == []
    assert rec.partial is True


def test_pagination_reads_every_page(session, monkeypatch):
    monkeypatch.setattr(iam_mod, "PAGE_SIZE", 2)
    iam = session.client("iam")
    for i in range(7):
        iam.create_role(RoleName=f"ds-test-page-{i}", AssumeRolePolicyDocument=json.dumps(DOC))
        iam.create_user(UserName=f"ds-test-user-{i}")
    for i in range(5):
        iam.put_role_policy(
            RoleName="ds-test-page-0", PolicyName=f"p{i}", PolicyDocument=json.dumps(DOC)
        )
    calls = record_calls(session)
    out = collect_iam(session, Recorder())
    assert len(out["roles"]) == 7
    assert len(out["users"]) == 7
    assert calls.count("iam:ListRoles") == 4  # 2 + 2 + 2 + 1
    assert calls.count("iam:ListUsers") == 4
    page0 = next(r for r in out["roles"] if r["name"] == "ds-test-page-0")
    assert len(page0["inline_policy_keys"]) == 5
    assert calls.count("iam:GetRolePolicy") == 5


# --- schema version 2: permissions boundaries ----------------------------------------

BOUNDARY_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}],
}


def boundary_account(session):
    iam = session.client("iam")
    arn = iam.create_policy(PolicyName="ds-test-pb", PolicyDocument=json.dumps(BOUNDARY_DOC))[
        "Policy"
    ]["Arn"]
    iam.create_role(
        RoleName="ds-test-bounded", AssumeRolePolicyDocument="{}", PermissionsBoundary=arn
    )
    iam.create_role(RoleName="ds-test-free", AssumeRolePolicyDocument="{}")
    iam.create_user(UserName="ds-test-bounded-user")
    iam.create_user(UserName="ds-test-free-user")
    return arn


def test_version_2_reads_role_and_user_boundaries(session):
    arn = boundary_account(session)

    def user_boundary(parsed, params):  # moto's GetUser never returns the boundary
        if params.get("UserName") == "ds-test-bounded-user":
            parsed["User"]["PermissionsBoundary"] = {
                "PermissionsBoundaryType": "PermissionsBoundaryPolicy",
                "PermissionsBoundaryArn": arn,
            }

    load_build_account().patch_response(session, "iam", "GetUser", user_boundary)
    rec = Recorder()
    out = collect_iam(session, rec, version=2)
    roles = {r["name"]: r for r in out["roles"]}
    users = {u["name"]: u for u in out["users"]}
    assert roles["ds-test-bounded"]["permissions_boundary_arn"] == arn
    assert roles["ds-test-free"]["permissions_boundary_arn"] is None
    assert users["ds-test-bounded-user"]["permissions_boundary_arn"] == arn
    assert users["ds-test-free-user"]["permissions_boundary_arn"] is None
    assert out["policies"][arn] == {
        "name": "ds-test-pb",
        "aws_managed": False,
        "document": BOUNDARY_DOC,
    }
    assert rec.partial is False
    assert rec.ok["iam:GetUser"] == 2


def test_version_1_has_no_boundary_fields_and_no_get_user(session):
    boundary_account(session)
    calls = record_calls(session)
    out = collect_iam(session, Recorder())
    assert all("permissions_boundary_arn" not in x for x in out["users"] + out["roles"])
    assert "iam:GetUser" not in calls


def test_unreadable_boundary_is_left_out_not_none(session):
    boundary_account(session)
    build = load_build_account()
    build.deny_operation(session, "iam", "GetUser")
    build.deny_operation(session, "iam", "GetRole")
    rec = Recorder()
    out = collect_iam(session, rec, version=2)
    assert all("permissions_boundary_arn" not in x for x in out["users"] + out["roles"])
    assert rec.partial is True
    assert {(e["operation"], e["resource"]) for e in rec.errors} >= {
        ("GetUser", "user/ds-test-bounded-user"),
        ("GetRole", "role/ds-test-bounded"),
    }
