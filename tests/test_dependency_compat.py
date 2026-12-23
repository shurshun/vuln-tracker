"""Offline contracts used by boto3, httpx and PyYAML dependency updates."""

from datetime import UTC, date, datetime
from io import BytesIO

import boto3
import httpx
from botocore.response import StreamingBody
from botocore.stub import Stubber

from vuln_tracker import gitlab, storage


def test_s3_pagination_and_get_object(monkeypatch):
    client = boto3.client(
        "s3", region_name="us-east-1",
        aws_access_key_id="test", aws_secret_access_key="test",
    )
    monkeypatch.setattr(storage.boto3, "client", lambda service: client)
    bucket = storage.Bucket("test-bucket")
    modified = datetime(2026, 1, 1, tzinfo=UTC)
    body = b'{"ok":true}'
    with Stubber(client) as stub:
        stub.add_response("list_objects_v2", {
            "IsTruncated": True, "NextContinuationToken": "next",
            "Contents": [{"Key": "reports/a", "LastModified": modified}],
        }, {"Bucket": "test-bucket", "Prefix": "reports/"})
        stub.add_response("list_objects_v2", {
            "IsTruncated": False, "Contents": [{"Key": "reports/b", "LastModified": modified}],
        }, {"Bucket": "test-bucket", "Prefix": "reports/", "ContinuationToken": "next"})
        stub.add_response("get_object", {"Body": StreamingBody(BytesIO(body), len(body))},
                          {"Bucket": "test-bucket", "Key": "reports/a"})
        stub.add_client_error("get_object", service_error_code="NoSuchKey", http_status_code=404,
                              expected_params={"Bucket": "test-bucket", "Key": "missing"})
        assert list(bucket.list("reports/")) == [("reports/a", modified), ("reports/b", modified)]
        assert bucket.get_json("reports/a") == {"ok": True}
        assert bucket.get_json("missing") is None
        stub.assert_no_pending_responses()


def test_gitlab_pagination_and_encoded_artifact_path(monkeypatch):
    seen = []

    def handle(request):
        seen.append(request)
        assert request.headers["PRIVATE-TOKEN"] == "dummy"
        assert request.url.raw_path.startswith(b"/api/v4/projects/group%2Fproject/")
        if request.url.path.endswith("merge_requests"):
            page = request.url.params["page"]
            payload = [{"iid": int(page), "web_url": "https://example.invalid/mr",
                        "source_branch": f"renovate/test/update-{page}", "title": "test"}]
            return httpx.Response(200, json=payload, headers={"x-next-page": "2" if page == "1" else ""})
        assert b"renovate%2Ftest%2Fupdate-1" in request.url.raw_path
        assert request.url.params["job"] == "security:diff"
        return httpx.Response(404)

    original_client = httpx.Client
    monkeypatch.setattr(gitlab.httpx, "Client", lambda **kwargs: original_client(
        transport=httpx.MockTransport(handle), trust_env=False, **kwargs,
    ))
    api = gitlab.GitLab("https://example.invalid", "dummy", "group/project")
    with api.http:
        assert [mr.iid for mr in api.renovate_mrs()["test"]] == [1, 2]
        assert api.security_diff("renovate/test/update-1") is None
    assert len(seen) == 3


def test_pyyaml_exception_merge_key():
    entries = gitlab.parse_exceptions("""
- &base
  app: app-one
  expires: 2026-12-31
  reason: test
- <<: *base
  app: app-two
""")
    assert [e.app for e in entries] == ["app-one", "app-two"]
    assert all(e.expires == date(2026, 12, 31) and e.reason == "test" for e in entries)
