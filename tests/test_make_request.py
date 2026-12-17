# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Mocked request coverage for the SDK make request action."""

import json
from types import SimpleNamespace

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src import helper
from src.actions.make_request import MakeRequestParams, make_request


@pytest.fixture
def http_calls(monkeypatch):
    requests = []
    client_settings = []

    def respond(request):
        requests.append(request)
        return httpx2.Response(200, text="mock response")

    real_client = httpx2.Client
    transport = httpx2.MockTransport(respond)

    def mock_client(*, verify, timeout, **kwargs):
        client_settings.append((verify, timeout))
        return real_client(
            transport=transport, verify=verify, timeout=timeout, **kwargs
        )

    monkeypatch.setattr(helper.httpx2, "Client", mock_client)
    return requests, client_settings


@pytest.mark.parametrize(
    "method", ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
)
def test_make_request_accepts_sdk_methods(http_calls, method):
    requests, _ = http_calls
    params = MakeRequestParams(http_method=method, endpoint="/apks/")
    asset = SimpleNamespace(api_key="mock-key", verify_server_cert=True)

    output = make_request(params, asset)

    assert [request.method for request in requests] == [method]
    assert output.model_dump(by_alias=True) == {
        "status_code": 200,
        "response_body": "mock response",
    }


def test_make_request_forwards_options_and_merges_query(http_calls):
    requests, client_settings = http_calls
    asset = SimpleNamespace(api_key="mock-key", verify_server_cert=True)
    params = MakeRequestParams(
        endpoint="/apks/?search=endpoint",
        http_method="post",
        query_parameters="search=input&blank=",
        headers='{"X-Request-ID": "test"}',
        body='{"comment": "test comment"}',
        timeout=7,
        verify_ssl=False,
    )

    make_request(params, asset)

    [sent] = requests
    assert sent.method == "POST"
    assert sent.url.host == "developer.koodous.com"
    assert sent.url.params.get_list("search") == ["endpoint", "input"]
    assert sent.url.params["blank"] == ""
    assert sent.headers["Authorization"] == "Token mock-key"
    assert sent.headers["X-Request-ID"] == "test"
    assert sent.headers["Content-Type"] == "application/json"
    assert json.loads(sent.content) == {"comment": "test comment"}
    assert client_settings == [(False, 7)]


def test_make_request_expands_json_arrays_and_preserves_endpoint_query(http_calls):
    requests, _ = http_calls
    asset = SimpleNamespace(api_key="mock-key", verify_server_cert=True)
    params = MakeRequestParams(
        http_method="GET",
        endpoint="/apks/?search=endpoint&search=&page=2",
        query_parameters='{"search":["input","another",""],"limit":10,"enabled":true,"blank":null,"page":[]}',
    )

    make_request(params, asset)

    [sent] = requests
    assert sent.url.params.get_list("search") == [
        "endpoint",
        "",
        "input",
        "another",
        "",
    ]
    assert sent.url.params.get_list("page") == ["2"]
    assert sent.url.params["limit"] == "10"
    assert sent.url.params["enabled"] == "true"
    assert sent.url.params["blank"] == ""


def test_make_request_uses_sdk_tls_default(http_calls):
    requests, client_settings = http_calls
    asset = SimpleNamespace(api_key="mock-key", verify_server_cert=False)

    make_request(MakeRequestParams(http_method="GET", endpoint="/apks/"), asset)

    assert [request.method for request in requests] == ["GET"]
    assert client_settings == [(True, 30)]


@pytest.mark.parametrize(
    ("location", "allowed"),
    [
        ("/apks/", True),
        ("https://developer.koodous.com:443/apks/", True),
        ("https://example.invalid/apks/", False),
        ("http://developer.koodous.com/apks/", False),
        ("https://developer.koodous.com:444/apks/", False),
    ],
)
def test_make_request_restricts_redirects_to_koodous_origin(
    monkeypatch, location, allowed
):
    requests = []

    def respond(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx2.Response(307, headers={"Location": location})
        return httpx2.Response(200, text="mock response")

    real_client = httpx2.Client
    transport = httpx2.MockTransport(respond)
    monkeypatch.setattr(
        helper.httpx2,
        "Client",
        lambda **kwargs: real_client(transport=transport, **kwargs),
    )
    asset = SimpleNamespace(api_key="mock-key", verify_server_cert=True)
    params = MakeRequestParams(
        endpoint="/apks", http_method="POST", body='{"comment":"test"}'
    )

    if allowed:
        assert make_request(params, asset).status_code == 200
        assert [request.url.path for request in requests] == ["/apks", "/apks/"]
        assert requests[1].method == "POST"
        assert requests[1].content == requests[0].content
    else:
        with pytest.raises(ActionFailure, match="outside the Koodous API origin"):
            make_request(params, asset)
        assert len(requests) == 1


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({"endpoint": "https://example.invalid/apks"}, "relative Koodous API path"),
        ({"endpoint": "//[invalid"}, "relative Koodous API path"),
        ({"endpoint": "apks"}, "must begin with a single"),
        ({"endpoint": "/apks/../feed"}, "must remain within the Koodous API"),
        ({"query_parameters": "{invalid"}, "must be a JSON object or query string"),
        ({"query_parameters": "[]"}, "must be a JSON object"),
        ({"query_parameters": '{"search":{"nested":true}}'}, "arrays of scalars"),
        ({"query_parameters": '{"search":[["nested"]]}'}, "arrays of scalars"),
        ({"headers": "{"}, "headers must contain a valid JSON object"),
        ({"headers": "[]"}, "headers must be a JSON object"),
        ({"headers": '{"X-Request-ID": 1}'}, "headers must contain only string values"),
        ({"headers": '{"authorization": "test"}'}, "Authorization header"),
        ({"body": "{"}, "body must contain a valid JSON object"),
        ({"body": "[]"}, "body must be a JSON object"),
        ({"timeout": 0}, "timeout must be a positive number"),
    ],
)
def test_make_request_rejects_invalid_options_without_sending(
    http_calls, params, message
):
    requests, _ = http_calls
    asset = SimpleNamespace(api_key="mock-key", verify_server_cert=True)
    request_params = MakeRequestParams(
        **{"http_method": "GET", "endpoint": "/apks/", **params}
    )

    with pytest.raises(ActionFailure, match=message):
        make_request(request_params, asset)

    assert requests == []
