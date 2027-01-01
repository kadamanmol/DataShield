"""CloudTrail collector against moto: shadow trails seen once, home-region status reads,
event selectors, refused calls."""

import pytest
from moto import mock_aws

from app.cloud.aws.cloudtrail import collect_trails, management_events
from app.cloud.aws.common import Recorder
from tests.unit.cloud.synthetic import load_build_account

ACCOUNT = "123456789012"
LOGS = "ds-test-trail-logs"


@pytest.fixture
def session():
    with mock_aws():
        sess = load_build_account().session()
        sess.client("s3").create_bucket(Bucket=LOGS)
        east = sess.client("cloudtrail", region_name="us-east-1")
        east.create_trail(
            Name="ds-test-everywhere",
            S3BucketName=LOGS,
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
        )
        east.put_event_selectors(
            TrailName="ds-test-everywhere",
            EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}],
        )
        east.start_logging(Name="ds-test-everywhere")
        mumbai = sess.client("cloudtrail", region_name="ap-south-1")
        mumbai.create_trail(Name="ds-test-local", S3BucketName=LOGS, IsMultiRegionTrail=False)
        mumbai.put_event_selectors(
            TrailName="ds-test-local",
            EventSelectors=[{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}],
        )  # not logging, write-only management events
        yield sess


def arn(region, name):
    return f"arn:aws:cloudtrail:{region}:{ACCOUNT}:trail/{name}"


def test_trails_once_each_with_status_and_selectors(session):
    rec = Recorder()
    trails = collect_trails(session, ["ap-south-1", "us-east-1"], rec)
    assert trails == [
        {
            "name": "ds-test-local",
            "arn": arn("ap-south-1", "ds-test-local"),
            "home_region": "ap-south-1",
            "is_multi_region": False,
            "is_organization_trail": False,
            "is_logging": False,
            "log_file_validation": False,
            "kms_key_arn": None,
            "s3_bucket_name": LOGS,
            "has_management_events": False,
            "errors": [],
        },
        {
            "name": "ds-test-everywhere",
            "arn": arn("us-east-1", "ds-test-everywhere"),
            "home_region": "us-east-1",
            "is_multi_region": True,
            "is_organization_trail": False,
            "is_logging": True,
            "log_file_validation": True,
            "kms_key_arn": None,
            "s3_bucket_name": LOGS,
            "has_management_events": True,
            "errors": [],
        },
    ]
    assert rec.partial is False
    assert rec.ok["cloudtrail:DescribeTrails"] == 2
    assert rec.ok["cloudtrail:GetTrailStatus"] == 2  # not once per region


def test_a_multi_region_trail_is_seen_from_any_region(session):
    trails = collect_trails(session, ["eu-west-1"], Recorder())
    assert [t["name"] for t in trails] == ["ds-test-everywhere"]
    assert trails[0]["is_logging"] is True


def test_refused_status_leaves_it_unknown(session):
    load_build_account().deny_operation(session, "cloudtrail", "GetTrailStatus")
    rec = Recorder()
    trails = collect_trails(session, ["us-east-1"], rec)
    (trail,) = trails
    assert trail["is_logging"] is None and trail["has_management_events"] is True
    assert trail["errors"] == [{"operation": "GetTrailStatus", "code": "AccessDenied"}]
    assert rec.partial is True


def test_refused_trail_list(session):
    build = load_build_account()
    build.deny_operation(session, "cloudtrail", "DescribeTrails", region="ap-south-1")
    rec = Recorder()
    trails = collect_trails(session, ["ap-south-1", "us-east-1"], rec)
    assert [t["name"] for t in trails] == ["ds-test-everywhere"]  # local one unseen
    assert rec.errors[0]["resource"] == "region/ap-south-1" and rec.partial
    build.deny_operation(session, "cloudtrail", "DescribeTrails")
    assert collect_trails(session, ["ap-south-1", "us-east-1"], Recorder()) is None
    assert collect_trails(session, None, Recorder()) is None


@pytest.mark.parametrize(
    ("resp", "has_custom", "expected"),
    [
        (
            {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]},
            True,
            True,
        ),
        (
            {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]},
            True,
            False,
        ),
        (
            {"EventSelectors": [{"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True}]},
            True,
            False,
        ),
        ({"EventSelectors": [], "AdvancedEventSelectors": []}, False, True),  # AWS default
        ({"EventSelectors": [], "AdvancedEventSelectors": []}, True, False),
        (
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}
                ]
            },
            True,
            True,
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["false"]},
                        ]
                    }
                ]
            },
            True,
            False,
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}
                ]
            },
            True,
            False,
        ),
    ],
)
def test_management_events(resp, has_custom, expected):
    assert management_events(resp, has_custom) is expected
