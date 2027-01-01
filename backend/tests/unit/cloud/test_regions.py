"""Region selection: configured regions, else the account's enabled regions."""

import pytest
from moto import mock_aws

from app.cloud.aws.common import Recorder
from app.cloud.aws.regions import clean_regions, enabled_regions, select_regions
from tests.unit.cloud.synthetic import load_build_account


@pytest.fixture
def session():
    with mock_aws():
        yield load_build_account().session()


def test_clean_regions_sorts_and_dedupes():
    assert clean_regions(["us-east-1", "ap-south-1", "us-east-1"]) == ["ap-south-1", "us-east-1"]
    assert clean_regions([]) == []
    assert clean_regions(["us-gov-west-1", "eu-central-2"]) == ["eu-central-2", "us-gov-west-1"]


@pytest.mark.parametrize("bad", ["", "US-EAST-1", "us-east", "us-east-1; rm", "../x", 7, None])
def test_clean_regions_rejects_what_is_not_a_region(bad):
    with pytest.raises(ValueError):
        clean_regions([bad])


def test_configured_regions_win_and_make_no_call(session):
    rec = Recorder()
    assert select_regions(session, rec, ["us-east-1", "ap-south-1"]) == ["ap-south-1", "us-east-1"]
    assert rec.ok == {} and rec.errors == []


def test_without_configured_regions_the_enabled_ones_are_used(session):
    rec = Recorder()
    regions = select_regions(session, rec, [])
    assert regions == enabled_regions(session, Recorder())
    assert "us-east-1" in regions and "ap-south-1" in regions
    assert regions == sorted(regions)
    # moto lists ap-east-1 as not-opted-in: such regions are left out
    assert "ap-east-1" not in regions
    assert rec.ok == {"ec2:DescribeRegions": 1}


def test_opted_in_regions_are_kept(session):
    build = load_build_account()

    def answer(parsed, _params):
        parsed["Regions"] = [
            {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
            {"RegionName": "me-south-1", "OptInStatus": "opted-in"},
            {"RegionName": "af-south-1", "OptInStatus": "not-opted-in"},
        ]

    build.patch_response(session, "ec2", "DescribeRegions", answer)
    assert enabled_regions(session, Recorder()) == ["me-south-1", "us-east-1"]


def test_region_list_refused_is_unknown_and_partial(session):
    load_build_account().deny_operation(
        session, "ec2", "DescribeRegions", code="UnauthorizedOperation"
    )
    rec = Recorder()
    assert select_regions(session, rec, None) is None
    assert rec.partial is True
    assert rec.errors == [
        {
            "service": "ec2",
            "operation": "DescribeRegions",
            "code": "UnauthorizedOperation",
            "resource": "account",
        }
    ]
    cov = {c["permission"]: c["status"] for c in rec.coverage()}
    assert cov["ec2:DescribeRegions"] == "denied"
