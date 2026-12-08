# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Response validation for the Koodous connectivity check."""

from unittest.mock import Mock

import httpx2
import pytest

from src.app import app
from src.app import test_connectivity as check_connectivity
from src.asset import Asset


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (httpx2.Response(200, json={"username": "mock-user"}), None),
        (httpx2.Response(302), "HTTP 302"),
        (httpx2.Response(405), "HTTP 405"),
        (httpx2.Response(401, json={"detail": "Invalid token"}), "Invalid token"),
        (httpx2.Response(403), "HTTP 403"),
        (httpx2.Response(429), "HTTP 429"),
        (
            httpx2.Response(200, html="<html>Sign in</html>"),
            "JSON account with a username",
        ),
        (httpx2.Response(200, json={"results": []}), "JSON account with a username"),
        (httpx2.ConnectError("Connection refused"), "Could not connect to Koodous"),
    ],
)
def test_connectivity_requires_authenticated_account(monkeypatch, response, error):
    mock_request = Mock()
    if isinstance(response, httpx2.RequestError):
        mock_request.side_effect = response
    else:
        mock_request.return_value = response
    monkeypatch.setattr("src.app.request", mock_request)
    asset = Asset(api_key="mock-key")
    monkeypatch.setattr(app, "_asset", asset, raising=False)
    results = []
    monkeypatch.setattr(app.actions_manager, "add_result", results.append)

    assert check_connectivity() is (error is None)
    [result] = results
    if error is None:
        assert result.get_message() == "Test connectivity successful"
    else:
        assert error in result.get_message()

    mock_request.assert_called_once_with(
        asset, "GET", "/account/", return_response=True
    )
