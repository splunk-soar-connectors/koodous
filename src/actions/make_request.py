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
"""Make request action."""

import json
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from httpx2 import QueryParams
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams

from ..asset import Asset
from ..helper import request


def _parse_json_object(value: str | None, field_name: str) -> dict[str, Any] | None:
    if not value or not value.strip():
        return None
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as error:
        raise ActionFailure(f"{field_name} must contain a valid JSON object") from error
    if not isinstance(parsed, dict):
        raise ActionFailure(f"{field_name} must be a JSON object")
    return parsed


def make_request(params: MakeRequestParams, asset: Asset) -> MakeRequestOutput:
    """Send an authenticated request to a relative Koodous API path. Check status_code for HTTP errors even when the action succeeds."""
    endpoint = params.endpoint.strip()
    try:
        parsed_endpoint = urlsplit(endpoint)
    except ValueError as error:
        raise ActionFailure("endpoint must be a relative Koodous API path") from error
    if parsed_endpoint.scheme or parsed_endpoint.netloc:
        raise ActionFailure("endpoint must be a relative Koodous API path")
    path = parsed_endpoint.path
    if not path.startswith("/") or path.startswith("//"):
        raise ActionFailure("endpoint path must begin with a single '/'")
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise ActionFailure("endpoint must remain within the Koodous API")
    extra_query: str | dict[str, Any] = params.query_parameters or ""
    if extra_query.lstrip().startswith(("{", "[")):
        try:
            extra_query = json.loads(extra_query)
        except json.JSONDecodeError as error:
            raise ActionFailure(
                "query_parameters must be a JSON object or query string"
            ) from error
        if not isinstance(extra_query, dict):
            raise ActionFailure("query_parameters must be a JSON object")
        if any(
            isinstance(item, dict | list)
            for value in extra_query.values()
            for item in (value if isinstance(value, list) else [value])
        ):
            raise ActionFailure(
                "query_parameters values must be scalars or arrays of scalars"
            )
    else:
        extra_query = extra_query.lstrip("?")

    # Combine pairs so values for the same key survive from both sources.
    query_parameters = QueryParams(parsed_endpoint.query).multi_items()
    query_parameters.extend(QueryParams(extra_query).multi_items())

    headers = _parse_json_object(params.headers, "headers")
    if headers is not None:
        if any(not isinstance(value, str) for value in headers.values()):
            raise ActionFailure("headers must contain only string values")
        if any(name.lower() == "authorization" for name in headers):
            raise ActionFailure(
                "The Authorization header is set from the asset API key"
            )

    body = _parse_json_object(params.body, "body")
    if params.timeout is not None and params.timeout <= 0:
        raise ActionFailure("timeout must be a positive number of seconds")
    request_endpoint = urlunsplit(("", "", path, "", ""))
    response = request(
        asset,
        params.http_method,
        request_endpoint,
        headers=headers,
        json=body,
        params=query_parameters,
        timeout=params.timeout,
        verify_ssl=params.verify_ssl,
        return_response=True,
        restrict_to_koodous_origin=True,
    )
    return MakeRequestOutput(
        status_code=response.status_code,
        response_body=response.text,
    )
