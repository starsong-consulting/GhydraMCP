"""Unit tests for GhidraHTTPClient response handling and retry policy.

These tests need no Ghidra instance: they build `requests.Response` objects by hand and
call the client's response handler directly.

Run them alone with:
    python -m pytest test_http_client_unit.py -q
"""

import json

import pytest
import requests

from ghydra.client.exceptions import GhidraAPIError, GhidraConnectionError
from ghydra.client.http_client import GhidraHTTPClient


def _response(status_code: int, body: bytes = b"", content_type: str = "application/json"):
    """Build a requests.Response with a fixed status and body."""
    response = requests.Response()
    response.status_code = status_code
    response._content = body
    response.headers["Content-Type"] = content_type
    response.url = "http://localhost:8192/structs/Foo"
    return response


@pytest.fixture
def client():
    return GhidraHTTPClient(host="localhost", port=8192)


def test_no_content_delete_is_success(client):
    """DELETE /structs/{name} answers 204 with no body; that must not be a parse error."""
    data = client._handle_response(_response(204))

    assert data["success"] is True
    assert data["result"] == {}
    assert data["status_code"] == 204


def test_empty_body_success_is_success(client):
    """A 200 with an empty body is treated the same way as 204."""
    data = client._handle_response(_response(200, b""))

    assert data["success"] is True
    assert data["result"] == {}


def test_json_envelope_is_returned_unchanged(client):
    body = json.dumps({"success": True, "result": {"name": "Foo"}, "port": 8192}).encode()
    data = client._handle_response(_response(200, body))

    assert data["result"] == {"name": "Foo"}
    assert data["port"] == 8192


def test_error_status_raises_with_api_code(client):
    """Negative control: an error payload must still raise, with the API error code."""
    body = json.dumps(
        {"error": {"message": "Struct not found: Foo", "code": "STRUCT_NOT_FOUND"}}
    ).encode()

    with pytest.raises(GhidraAPIError) as excinfo:
        client._handle_response(_response(404, body))

    assert excinfo.value.code == "STRUCT_NOT_FOUND"
    assert "Struct not found" in str(excinfo.value)


def test_success_flag_false_raises(client):
    body = json.dumps({"success": False, "error": {"message": "nope", "code": "X"}}).encode()

    with pytest.raises(GhidraAPIError) as excinfo:
        client._handle_response(_response(200, body))

    assert excinfo.value.code == "X"


def test_unparseable_success_body_raises(client):
    """A success status with a non-JSON, non-empty body is still a protocol error."""
    with pytest.raises(GhidraConnectionError):
        client._handle_response(_response(200, b"<html>oops</html>", "text/html"))


def test_mutating_verbs_are_not_retried(client):
    """Re-sending a POST/PATCH can apply a mutation twice; retries must be safe verbs only."""
    adapter = client.session.get_adapter("http://localhost:8192/")
    allowed = adapter.max_retries.allowed_methods

    assert "GET" in allowed
    for verb in ("POST", "PATCH", "PUT", "DELETE"):
        assert verb not in allowed, f"{verb} must not be retried automatically"
