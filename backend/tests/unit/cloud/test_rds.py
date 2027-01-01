"""RDS collector against moto: instances per region, refused regions, unknown regions."""

import pytest
from moto import mock_aws

from app.cloud.aws.common import Recorder
from app.cloud.aws.rds import collect_rds
from tests.unit.cloud.synthetic import load_build_account

ACCOUNT = "123456789012"
DB = {
    "Engine": "postgres",
    "DBInstanceClass": "db.t3.micro",
    "AllocatedStorage": 20,
    "MasterUsername": "synthetic",
    "MasterUserPassword": "Synthetic-Only-1",
}


@pytest.fixture
def session():
    with mock_aws():
        sess = load_build_account().session()
        mumbai = sess.client("rds", region_name="ap-south-1")
        mumbai.create_db_instance(
            DBInstanceIdentifier="ds-test-open",
            PubliclyAccessible=True,
            StorageEncrypted=False,
            BackupRetentionPeriod=0,
            **DB,
        )
        sess.client("rds", region_name="us-east-1").create_db_instance(
            DBInstanceIdentifier="ds-test-closed",
            PubliclyAccessible=False,
            StorageEncrypted=True,
            KmsKeyId=f"arn:aws:kms:us-east-1:{ACCOUNT}:key/00000000-0000-4000-8000-000000000001",
            BackupRetentionPeriod=7,
            DeletionProtection=True,
            EnableIAMDatabaseAuthentication=True,
            Tags=[{"Key": "env", "Value": "prod"}],
            **DB,
        )
        yield sess


def test_instances_of_every_region(session):
    rec = Recorder()
    dbs = collect_rds(session, ["ap-south-1", "us-east-1", "eu-west-1"], rec)
    assert dbs == [
        {
            "id": "ds-test-open",
            "arn": f"arn:aws:rds:ap-south-1:{ACCOUNT}:db:ds-test-open",
            "region": "ap-south-1",
            "engine": "postgres",
            "publicly_accessible": True,
            "storage_encrypted": False,
            "kms_key_arn": None,
            "backup_retention_days": 0,
            "deletion_protection": False,
            "iam_auth_enabled": False,
            "tags": {},
            "errors": [],
        },
        {
            "id": "ds-test-closed",
            "arn": f"arn:aws:rds:us-east-1:{ACCOUNT}:db:ds-test-closed",
            "region": "us-east-1",
            "engine": "postgres",
            "publicly_accessible": False,
            "storage_encrypted": True,
            "kms_key_arn": f"arn:aws:kms:us-east-1:{ACCOUNT}:key/00000000-0000-4000-8000-000000000001",
            "backup_retention_days": 7,
            "deletion_protection": True,
            "iam_auth_enabled": True,
            "tags": {"env": "prod"},
            "errors": [],
        },
    ]
    assert rec.partial is False
    assert rec.ok == {"rds:DescribeDBInstances": 3}  # an empty region is answered too


def test_no_master_user_or_endpoint_is_kept(session):
    text = repr(collect_rds(session, ["ap-south-1", "us-east-1"], Recorder()))
    assert "synthetic" not in text and "Synthetic-Only" not in text
    assert "amazonaws.com" not in text


def test_a_refused_region_is_partial_and_the_others_are_read(session):
    load_build_account().deny_operation(session, "rds", "DescribeDBInstances", region="ap-south-1")
    rec = Recorder()
    dbs = collect_rds(session, ["ap-south-1", "us-east-1"], rec)
    assert [d["id"] for d in dbs] == ["ds-test-closed"]
    assert rec.partial is True
    assert rec.errors == [
        {
            "service": "rds",
            "operation": "DescribeDBInstances",
            "code": "AccessDenied",
            "resource": "region/ap-south-1",
        }
    ]
    cov = {c["permission"]: c["status"] for c in rec.coverage()}
    assert cov["rds:DescribeDBInstances"] == "partial"


def test_every_region_refused_is_unknown(session):
    load_build_account().deny_operation(session, "rds", "DescribeDBInstances")
    rec = Recorder()
    assert collect_rds(session, ["ap-south-1", "us-east-1"], rec) is None
    assert rec.partial is True


def test_unknown_regions_give_unknown_and_no_region_gives_none_found(session):
    rec = Recorder()
    assert collect_rds(session, None, rec) is None
    assert collect_rds(session, [], rec) == []
    assert rec.ok == {} and rec.errors == []
