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
"""Mocked API coverage for Koodous report output serialization."""

from __future__ import annotations

import io
from types import SimpleNamespace
from unittest.mock import Mock

import httpx2
import pytest
from pydantic import ValidationError
from soar_sdk.action_results import ActionResult, PermissiveActionOutput
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure, SoarAPIError

from src import helper
from src.actions.detonate_file import DetonateFileParams, detonate_file
from src.actions.get_report import GetReportParams, get_report

SHA256 = "a" * 64


def _api_payloads() -> tuple[dict, dict]:
    overview = {
        "sha256": SHA256,
        "is_static_analyzed": True,
        "is_dynamic_analyzed": True,
        "last_yara_analysis_at": "2026-11-18T10:00:00Z",
        "app": "Mock APK",
        "extra_overview_field": {"preserved": True},
    }
    # Deliberately sparse and irregular nested values emulate variable report
    # sections from Koodous while checking that the SDK output path keeps them.
    analysis = {
        "sha256": SHA256,
        "status": "analyzed",
        "androguard": {
            "app_name": {"unexpected": "object instead of string"},
            "api_key": "unexpected scalar instead of object",  # pragma: allowlist secret
            "unmodeled_section": {"preserved": True},
        },
        "dynamic": {
            "recvnet": [
                {"time": "not-a-float", "unmodeled_field": [1, 2, 3]},
            ],
            "unmodeled_section": "preserved",
        },
        "unmodeled_analysis_field": {"preserved": True},
    }
    return overview, analysis


def _install_mock_api(
    monkeypatch, overview: dict, analysis: dict | httpx2.Response
) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    transport = httpx2.MockTransport(
        lambda request: _mock_response(request, overview, analysis, calls)
    )
    real_client = httpx2.Client

    def client_with_mock_transport(**kwargs):
        return real_client(transport=transport, **kwargs)

    monkeypatch.setattr(helper.httpx2, "Client", client_with_mock_transport)
    return calls


def _install_case_api(
    monkeypatch,
    overview_responses: dict[str, list[dict | httpx2.Response]],
    analyses: dict[str, dict],
) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    response_indexes: dict[str, int] = {}
    transport = httpx2.MockTransport(
        lambda request: _case_response(
            request, overview_responses, analyses, response_indexes, calls
        )
    )
    real_client = httpx2.Client

    def client_with_mock_transport(**kwargs):
        return real_client(transport=transport, **kwargs)

    monkeypatch.setattr(helper.httpx2, "Client", client_with_mock_transport)
    monkeypatch.setattr(helper.time, "sleep", lambda _seconds: None)
    return calls


def _case_response(
    request: httpx2.Request,
    overview_responses: dict[str, list[dict | httpx2.Response]],
    analyses: dict[str, dict],
    response_indexes: dict[str, int],
    calls: list[tuple[str, str]],
) -> httpx2.Response:
    calls.append((request.method, request.url.path))
    path_parts = request.url.path.strip("/").split("/")
    match request.method, path_parts:
        case "GET", [
            "apks",
            sha256,
            "analyze_dynamic" | "analyze_static" | "analyze_yara",
        ] if sha256 in overview_responses:
            return httpx2.Response(204)
        case "GET", ["apks", sha256, "analysis"] if sha256 in analyses:
            return httpx2.Response(200, json=analyses[sha256])
        case "GET", ["apks", sha256] if sha256 in overview_responses:
            responses = overview_responses[sha256]
            index = response_indexes.get(sha256, 0)
            response_indexes[sha256] = index + 1
            response = responses[min(index, len(responses) - 1)]
            return (
                response
                if isinstance(response, httpx2.Response)
                else httpx2.Response(200, json=response)
            )
    return httpx2.Response(404, json={"detail": "Unexpected mocked endpoint"})


def _mock_response(
    request: httpx2.Request,
    overview: dict,
    analysis: dict | httpx2.Response,
    calls: list[tuple[str, str]],
) -> httpx2.Response:
    calls.append((request.method, request.url.path))
    if request.url.path == f"/apks/{SHA256}":
        return httpx2.Response(200, json=overview)
    if request.url.path == f"/apks/{SHA256}/analysis":
        return (
            analysis
            if isinstance(analysis, httpx2.Response)
            else httpx2.Response(200, json=analysis)
        )
    return httpx2.Response(404, json={"detail": "Unexpected mocked endpoint"})


def _asset() -> SimpleNamespace:
    return SimpleNamespace(
        api_key="mock-token",  # pragma: allowlist secret
        verify_server_cert=True,
    )


def _soar() -> SimpleNamespace:
    soar = SimpleNamespace(message="", summary=None)
    soar.set_message = lambda message: setattr(soar, "message", message)
    soar.set_summary = lambda summary: setattr(soar, "summary", summary)
    return soar


def _attachment(sha256: str) -> SimpleNamespace:
    return SimpleNamespace(
        name="mock.apk",
        metadata={"sha256": sha256},
        hash=sha256,
        open=lambda _mode: io.BytesIO(b"mock apk bytes"),
    )


def _run_action(action, params, soar, *, success=True) -> object:
    output = action(params, soar, _asset())
    if success:
        assert isinstance(output, PermissiveActionOutput)
    else:
        assert isinstance(output, ActionResult)
    added_results = []
    status = App._adapt_action_result(
        output,
        SimpleNamespace(add_result=added_results.append),
        params,
        message=soar.message,
        summary=soar.summary,
    )
    assert status is success
    assert len(added_results) == 1
    return added_results[0]


@pytest.mark.parametrize(
    "submitted_params",
    [
        {"sha256": SHA256},
        {"sha256": SHA256, "attempts": "1"},
    ],
    ids=["omitted-default", "preserve-submitted-type"],
)
def test_get_report_preserves_irregular_mocked_analysis(
    monkeypatch, submitted_params
) -> None:
    overview, analysis = _api_payloads()
    calls = _install_mock_api(monkeypatch, overview, analysis)

    params = GetReportParams(**submitted_params)
    output = _run_action(get_report, params, _soar())

    assert output.get_status() is True
    assert output.get_param() == params.model_dump()
    assert output.get_data() == [{"overview": overview, "analysis": analysis}]
    assert output.get_summary() == {"sha256": SHA256, "analysis_complete": True}
    assert output.get_message() == "Successfully retrieved overview and analysis"
    assert calls == [
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}/analysis"),
    ]


@pytest.mark.parametrize("action", [get_report, detonate_file])
@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx2.Response(404), "HTTP 404"),
        (httpx2.Response(405), "HTTP 405"),
        (httpx2.Response(429), "HTTP 429"),
        (httpx2.Response(500), "HTTP 500"),
        (httpx2.Response(200, text="not json"), "non-empty JSON object"),
        (httpx2.Response(200, json=[{"status": "analyzed"}]), "non-empty JSON object"),
        (httpx2.Response(200, json={}), "non-empty JSON object"),
        (httpx2.Response(204), "non-empty JSON object"),
    ],
)
def test_report_actions_preserve_overview_when_analysis_fetch_fails(
    monkeypatch, action, response, message
):
    overview, _ = _api_payloads()
    calls = _install_mock_api(monkeypatch, overview, response)
    soar = _soar()
    lookup = ("GET", f"/apks/{SHA256}")
    expected_calls = [lookup]
    if action is detonate_file:
        submitted_params = {"vault_id": "mock-vault-id", "attempts": 1}
        params = DetonateFileParams(**submitted_params)
        soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
        expected_calls.append(lookup)
    else:
        submitted_params = {"sha256": SHA256, "attempts": 1}
        params = GetReportParams(**submitted_params)

    result = _run_action(action, params, soar, success=False)

    assert result.get_data() == [{"overview": overview}]
    assert result.get_summary() == {"sha256": SHA256, "analysis_complete": False}
    assert result.get_param() == params.model_dump()
    assert message in result.get_message()
    assert calls == [*expected_calls, ("GET", f"/apks/{SHA256}/analysis")]


@pytest.mark.parametrize("action", [get_report, detonate_file])
@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx2.Response(200, json=["invalid overview"]), "non-empty JSON object"),
        (httpx2.Response(405), "HTTP 405"),
        (httpx2.Response(500), "HTTP 500"),
    ],
)
def test_report_actions_preserve_latest_overview_when_polling_fails(
    monkeypatch, action, response, message
):
    overview, _ = _api_payloads()
    overview.update(is_static_analyzed=False, is_dynamic_analyzed=False)
    first_poll = {**overview, "app": "Earlier APK overview"}
    soar = _soar()
    if action is detonate_file:
        soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
        params = DetonateFileParams(
            vault_id="mock-vault-id", attempts=3, analysis_type="dynamic"
        )
        responses = [{**overview, "app": "Initial APK"}, first_poll, overview, response]
    else:
        params = GetReportParams(sha256=SHA256, attempts=3)
        responses = [first_poll, overview, response]
    calls = _install_case_api(monkeypatch, {SHA256: responses}, {})

    result = _run_action(action, params, soar, success=False)

    assert result.get_data() == [{"overview": overview}]
    assert result.get_summary() == {"sha256": SHA256, "analysis_complete": False}
    assert result.get_param() == params.model_dump()
    assert message in result.get_message()
    assert calls.count(("GET", f"/apks/{SHA256}")) == len(responses)
    assert ("GET", f"/apks/{SHA256}/analysis") not in calls


@pytest.mark.parametrize(
    "attempt_params",
    [{}, {"attempts": 10}, {"attempts": "10"}],
    ids=["omitted-default", "submitted-integer", "preserve-submitted-type"],
)
def test_detonate_file_preserves_irregular_mocked_analysis(
    monkeypatch, attempt_params
) -> None:
    overview, analysis = _api_payloads()
    calls = _install_mock_api(monkeypatch, overview, analysis)
    attachment = SimpleNamespace(
        name="mock.apk",
        metadata={"sha256": SHA256},
        hash=SHA256,
        open=lambda _mode: io.BytesIO(b"mock apk bytes"),
    )
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda vault_id: [attachment])

    params = DetonateFileParams(vault_id="mock-vault-id", **attempt_params)
    output = _run_action(detonate_file, params, soar)

    assert output.get_status() is True
    assert output.get_param() == params.model_dump()
    assert output.get_data() == [{"overview": overview, "analysis": analysis}]
    assert output.get_summary() == {"sha256": SHA256, "analysis_complete": True}
    assert output.get_message() == "Successfully retrieved overview and analysis"
    assert calls == [
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}/analysis"),
    ]


@pytest.mark.parametrize("params_cls", [DetonateFileParams, GetReportParams])
@pytest.mark.parametrize(
    ("attempts", "expected"), [(-5, -5), (10.0, 10), ("10", 10), ("10.0", 10)]
)
def test_report_params_accept_whole_number_attempts(params_cls, attempts, expected):
    params = params_cls.model_validate(
        {"vault_id": "mock-vault-id", "attempts": attempts}
    )
    assert params.attempts == expected
    assert type(params.attempts) is int


@pytest.mark.parametrize("params_cls", [DetonateFileParams, GetReportParams])
@pytest.mark.parametrize("attempts", [10.56, -5.9])
def test_report_params_reject_fractional_attempts(params_cls, attempts):
    with pytest.raises(ValueError, match="fractional part"):
        params_cls.model_validate({"vault_id": "mock-vault-id", "attempts": attempts})


@pytest.mark.parametrize("params_cls", [DetonateFileParams, GetReportParams])
@pytest.mark.parametrize("attempts", ["10.56", "-12.345"])
def test_report_params_reject_decimal_attempt_strings(params_cls, attempts):
    with pytest.raises(ValidationError):
        params_cls.model_validate({"vault_id": "mock-vault-id", "attempts": attempts})


@pytest.mark.parametrize(
    ("params_cls", "expected"), [(DetonateFileParams, 10), (GetReportParams, 1)]
)
def test_report_params_keep_legacy_attempt_defaults(params_cls, expected):
    params = params_cls.model_validate({"vault_id": "mock-vault-id"})
    assert params.attempts == expected


@pytest.mark.parametrize(
    ("has_yara_result", "force_yara_analysis", "starts_yara"),
    [(True, False, False), (False, False, True), (True, True, True)],
    ids=["existing-result", "first-scan", "forced-rescan"],
)
def test_yara_detonation_returns_overview_when_ready(
    monkeypatch,
    has_yara_result: bool,
    force_yara_analysis: bool,
    starts_yara: bool,
) -> None:
    overview, _ = _api_payloads()
    overview.update(is_static_analyzed=False, is_dynamic_analyzed=False)
    if not has_yara_result:
        overview["last_yara_analysis_at"] = None
    completed = (
        {**overview, "last_yara_analysis_at": "2026-11-19T10:00:00Z"}
        if starts_yara
        else overview
    )
    overviews = [overview, overview, completed] if starts_yara else [overview]
    calls = _install_case_api(monkeypatch, {SHA256: overviews}, {})
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
    params = DetonateFileParams.model_validate(
        {
            "vault_id": "mock-vault-id",
            "attempts": 2,
            "analysis_type": "yara",
            "force_yara_analysis": force_yara_analysis,
        }
    )

    result = _run_action(detonate_file, params, soar)

    assert result.get_data() == [{"overview": completed}]
    assert result.get_summary() == {"sha256": SHA256, "analysis_complete": True}
    lookup = ("GET", f"/apks/{SHA256}")
    if starts_yara:
        assert calls == [
            lookup,
            ("GET", f"/apks/{SHA256}/analyze_yara/"),
            lookup,
            lookup,
        ]
    else:
        assert calls == [lookup, lookup]


@pytest.mark.parametrize("timestamp_fields", [{}, {"last_yara_analysis_at": None}])
def test_forced_yara_waits_for_a_new_timestamp(monkeypatch, timestamp_fields):
    overview, _ = _api_payloads()
    incomplete = {
        key: value for key, value in overview.items() if key != "last_yara_analysis_at"
    }
    incomplete.update(timestamp_fields)
    complete = {**overview, "last_yara_analysis_at": "2026-11-19T10:00:00Z"}
    calls = _install_case_api(
        monkeypatch, {SHA256: [overview, incomplete, complete]}, {}
    )
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
    params = DetonateFileParams(
        vault_id="mock-vault-id",
        analysis_type="yara",
        force_yara_analysis=True,
        attempts=2,
    )

    result = _run_action(detonate_file, params, soar)

    assert result.get_data() == [{"overview": complete}]
    lookup = ("GET", f"/apks/{SHA256}")
    assert calls == [lookup, ("GET", f"/apks/{SHA256}/analyze_yara/"), lookup, lookup]


@pytest.mark.parametrize("kind", ["dynamic", "static", "yara"])
def test_detonate_file_fails_on_analysis_submission_405(monkeypatch, kind):
    request = Mock(
        side_effect=[
            httpx2.Response(200, json={"sha256": SHA256}),
            httpx2.Response(405),
        ]
    )
    monkeypatch.setattr("src.actions.detonate_file.request", request)
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
    params = DetonateFileParams(
        vault_id="mock-vault-id", analysis_type=kind, attempts=1
    )

    result = _run_action(detonate_file, params, soar, success=False)

    assert (
        result.get_message()
        == f"Koodous rejected the {kind} analysis submission (HTTP 405)"
    )
    assert result.get_param() == params.model_dump()
    assert [call.args[1:] for call in request.call_args_list] == [
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}/analyze_{kind}/"),
    ]


@pytest.mark.parametrize("failure_stage", ["submission", "report"])
def test_detonate_file_preserves_progress_after_accepted_submission(
    monkeypatch, failure_stage
):
    overview, _ = _api_payloads()
    overview.update(is_dynamic_analyzed=False, is_static_analyzed=False)
    latest = {**overview, "is_dynamic_analyzed": True}
    calls = []
    real_client = httpx2.Client

    def respond(request):
        path = request.url.path
        calls.append((request.method, path))
        if path == f"/apks/{SHA256}":
            return httpx2.Response(200, json=overview if len(calls) == 1 else latest)
        if path == f"/apks/{SHA256}/analyze_dynamic/":
            return httpx2.Response(204)
        if failure_stage == "submission":
            assert path == f"/apks/{SHA256}/analyze_static/"
            return httpx2.Response(405)
        assert path == f"/apks/{SHA256}/analysis"
        return httpx2.Response(500)

    transport = httpx2.MockTransport(respond)
    monkeypatch.setattr(
        helper.httpx2,
        "Client",
        lambda **kwargs: real_client(transport=transport, **kwargs),
    )
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
    params = DetonateFileParams(
        vault_id="mock-vault-id",
        analysis_type="all" if failure_stage == "submission" else "dynamic",
    )

    result = _run_action(detonate_file, params, soar, success=False)

    assert result.get_summary() == {"sha256": SHA256, "analysis_complete": False}
    assert result.get_param()["vault_id"] == "mock-vault-id"
    assert "dynamic analysis submission accepted" in result.get_message()
    lookup = ("GET", f"/apks/{SHA256}")
    expected_calls = [lookup, ("GET", f"/apks/{SHA256}/analyze_dynamic/")]
    if failure_stage == "submission":
        assert result.get_data() == [{"overview": overview}]
        assert "static analysis submission (HTTP 405)" in result.get_message()
        expected_calls.append(("GET", f"/apks/{SHA256}/analyze_static/"))
    else:
        assert result.get_data() == [{"overview": latest}]
        assert "HTTP 500" in result.get_message()
        expected_calls.extend([lookup, ("GET", f"/apks/{SHA256}/analysis")])
    assert calls == expected_calls


def test_detonate_file_rejects_blank_analysis_type(monkeypatch):
    calls = _install_case_api(monkeypatch, {}, {})
    submitted = {"vault_id": "mock-vault-id", "analysis_type": ""}
    params = DetonateFileParams(**submitted)
    result = _run_action(detonate_file, params, _soar(), success=False)

    assert "valid analysis_type" in result.get_message()
    assert result.get_param() == params.model_dump()
    assert calls == []


def test_detonate_file_params_reject_null_analysis_type():
    with pytest.raises(ValueError, match="analysis_type"):
        DetonateFileParams(vault_id="mock-vault-id", analysis_type=None)


@pytest.mark.parametrize(
    ("action", "params"),
    [
        (detonate_file, DetonateFileParams(vault_id="mock-vault-id")),
        (get_report, GetReportParams(vault_id="mock-vault-id", sha256=SHA256)),
    ],
)
@pytest.mark.parametrize(
    ("metadata", "message"),
    [
        ({"sha1": "b" * 40}, "Vault attachment is missing its SHA-256 hash"),
        ({"sha256": 123}, "SHA-256 must contain exactly 64 hexadecimal characters"),
        (
            {"sha256": SHA256[:-1] + "/"},
            "SHA-256 must contain exactly 64 hexadecimal characters",
        ),
    ],
)
def test_vault_actions_reject_invalid_sha256_before_koodous_request(
    monkeypatch, action, params, metadata, message
):
    calls = _install_case_api(monkeypatch, {}, {})
    attachment = SimpleNamespace(name="mock.apk", metadata=metadata, hash="b" * 40)
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_: [attachment])

    result = _run_action(action, params, soar, success=False)

    assert result.get_message() == message
    assert result.get_param() == params.model_dump()
    assert calls == []


@pytest.mark.parametrize("sha256", [SHA256[:-1], SHA256[:-1] + "g", SHA256 + "\n"])
def test_get_report_rejects_invalid_direct_sha256_before_koodous_request(
    monkeypatch, sha256
):
    calls = _install_case_api(monkeypatch, {}, {})
    params = GetReportParams(sha256=sha256)

    result = _run_action(get_report, params, _soar(), success=False)

    assert (
        result.get_message() == "SHA-256 must contain exactly 64 hexadecimal characters"
    )
    assert result.get_param() == params.model_dump()
    assert calls == []


@pytest.mark.parametrize(
    ("action", "params_cls"),
    [(detonate_file, DetonateFileParams), (get_report, GetReportParams)],
)
@pytest.mark.parametrize(
    ("attachments", "error", "message"),
    [
        ([], None, "Vault file could not be found with supplied Vault ID"),
        ([SimpleNamespace(name="mock.txt")], None, "Please provide a valid apk file"),
        (
            [],
            SoarAPIError("Could not retrieve attachment information"),
            "Could not retrieve attachment information",
        ),
    ],
)
def test_report_actions_keep_parameters_on_vault_errors(
    monkeypatch, action, params_cls, attachments, error, message
):
    calls = _install_case_api(monkeypatch, {}, {})
    submitted = {"vault_id": "mock-vault-id", "attempts": 1}
    soar = _soar()
    soar.vault = SimpleNamespace(
        get_attachment=Mock(return_value=attachments, side_effect=error)
    )

    params = params_cls(**submitted)
    result = _run_action(action, params, soar, success=False)

    assert result.get_message() == message
    assert result.get_param() == params.model_dump()
    assert result.get_data() == []
    assert result.get_summary() == {}
    assert calls == []


@pytest.mark.parametrize(
    ("action", "params", "message"),
    [
        (
            get_report,
            GetReportParams(sha256="", vault_id="", attempts=1),
            "Please specify either sha256 or vault_id",
        ),
        (
            detonate_file,
            DetonateFileParams(vault_id="", attempts=1),
            "Vault file could not be found with supplied Vault ID",
        ),
    ],
)
def test_report_actions_keep_parameters_on_missing_file_identifier(
    monkeypatch, action, params, message
):
    calls = _install_case_api(monkeypatch, {}, {})

    result = _run_action(action, params, _soar(), success=False)

    assert result.get_message() == message
    assert result.get_param() == params.model_dump()
    assert calls == []


@pytest.mark.parametrize("action", [get_report, detonate_file])
@pytest.mark.parametrize("sha256", [SHA256, SHA256.upper()])
def test_report_actions_keep_parameters_on_initial_koodous_error(
    monkeypatch, action, sha256
):
    calls = _install_case_api(monkeypatch, {sha256: [httpx2.Response(500)]}, {})
    soar = _soar()
    if action is detonate_file:
        soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(sha256)])
        submitted = {"vault_id": "mock-vault-id", "attempts": 1}
        params = DetonateFileParams(**submitted)
    else:
        submitted = {"sha256": sha256, "attempts": 1}
        params = GetReportParams(**submitted)

    result = _run_action(action, params, soar, success=False)

    assert "HTTP 500" in result.get_message()
    assert result.get_param() == params.model_dump()
    assert result.get_summary() == {}
    assert calls == [("GET", f"/apks/{sha256}")]


@pytest.mark.parametrize(
    ("action", "submitted_params", "analysis_name", "expected_polls"),
    [
        (get_report, {"sha256": SHA256, "attempts": 1}, "analysis", 1),
        (get_report, {"vault_id": "mock-vault-id"}, "analysis", 1),
        (detonate_file, {"vault_id": "mock-vault-id"}, "analysis", 1),
        (detonate_file, {"vault_id": "mock-vault-id", "attempts": 1}, "analysis", 1),
        (detonate_file, {"vault_id": "mock-vault-id", "attempts": 10}, "analysis", 10),
        (
            detonate_file,
            {
                "vault_id": "mock-vault-id",
                "attempts": 1,
                "analysis_type": "yara",
                "force_yara_analysis": True,
            },
            "yara analysis",
            1,
        ),
    ],
)
def test_polling_timeout_preserves_partial_result(
    monkeypatch, action, submitted_params, analysis_name, expected_polls
) -> None:
    overview, _ = _api_payloads()
    overview.update(is_static_analyzed=False, is_dynamic_analyzed=False)
    calls = _install_case_api(monkeypatch, {SHA256: [overview]}, {})
    soar = _soar()
    if "vault_id" in submitted_params:
        soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
    params_class = DetonateFileParams if action is detonate_file else GetReportParams
    params = params_class.model_validate(submitted_params)

    result = _run_action(action, params, soar, success=False)

    assert result.get_data() == [{"overview": overview}]
    assert result.get_summary() == {"sha256": SHA256, "analysis_complete": False}
    assert (
        result.get_message()
        == f"Polling attempts were exhausted before the {analysis_name} completed"
    )
    assert result.get_param() == params.model_dump()
    initial_lookups = 1 if action is detonate_file else 0
    assert calls.count(("GET", f"/apks/{SHA256}")) == initial_lookups + expected_polls


@pytest.mark.parametrize(
    ("case_id", "attempts"),
    [
        ("detonate_file_0_retry_000", 0),
        ("detonate_file_negative_retry_000", -5),
    ],
    ids=["detonate_file_0_retry_000", "detonate_file_negative_retry_000"],
)
def test_detonate_file_nonpositive_attempts_use_one_mocked_poll(
    monkeypatch, case_id: str, attempts: int
) -> None:
    overview, analysis = _api_payloads()
    calls = _install_case_api(monkeypatch, {SHA256: [overview]}, {SHA256: analysis})
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda vault_id: [_attachment(SHA256)])

    result = _run_action(
        detonate_file,
        DetonateFileParams(vault_id="mock-vault-id", attempts=attempts),
        soar,
    )

    assert result.get_status() is True, case_id
    assert result.get_summary() == {"sha256": SHA256, "analysis_complete": True}
    assert calls == [
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}/analysis"),
    ]


def test_detonate_file_rejects_empty_force_yara_analysis():
    with pytest.raises(ValidationError):
        DetonateFileParams.model_validate(
            {"vault_id": "mock-vault-id", "force_yara_analysis": ""}
        )


def test_detonate_file_retries_rate_limit_without_upload(monkeypatch) -> None:
    overview, analysis = _api_payloads()
    calls: list[tuple[str, str]] = []
    sleep_delays: list[float] = []
    progress_messages: list[str] = []
    overview_requests = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal overview_requests
        calls.append((request.method, request.url.path))
        if request.url.path == f"/apks/{SHA256}":
            overview_requests += 1
            if overview_requests == 1:
                return httpx2.Response(
                    429,
                    json={
                        "detail": "Request was throttled. Expected available in 44 seconds."
                    },
                )
            return httpx2.Response(200, json=overview)
        if request.url.path == f"/apks/{SHA256}/analysis":
            return httpx2.Response(200, json=analysis)
        if request.url.path == f"/apks/{SHA256}/get_upload_url":
            return httpx2.Response(
                409, json={"detail": "This file has already been uploaded"}
            )
        return httpx2.Response(404, json={"detail": "Unexpected mocked endpoint"})

    real_client = httpx2.Client
    transport = httpx2.MockTransport(respond)

    def client_with_mock_transport(**kwargs):
        return real_client(transport=transport, **kwargs)

    monkeypatch.setattr(helper.httpx2, "Client", client_with_mock_transport)
    monkeypatch.setattr(helper.time, "sleep", sleep_delays.append)
    monkeypatch.setattr(helper, "progress", progress_messages.append)
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_kwargs: [_attachment(SHA256)])

    result = _run_action(
        detonate_file, DetonateFileParams(vault_id="mock-vault-id", attempts=1), soar
    )

    assert result.get_status() is True
    assert result.get_summary() == {"sha256": SHA256, "analysis_complete": True}
    assert sleep_delays == [44.0]
    assert progress_messages == [
        "Koodous rate limit; retrying the request; waiting 44 seconds"
    ]
    assert calls == [
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}/analysis"),
    ]


def test_long_rate_limit_wait_sends_repeated_progress(monkeypatch) -> None:
    sleep_intervals: list[float] = []
    progress_messages: list[str] = []
    monkeypatch.setattr(helper.time, "sleep", sleep_intervals.append)
    monkeypatch.setattr(helper, "progress", progress_messages.append)

    helper._sleep_with_progress(500, "Waiting for Koodous rate limit")

    assert sleep_intervals == [240, 240, 20]
    assert len(progress_messages) == 3


def test_24_hour_rate_limit_fails_without_waiting(monkeypatch) -> None:
    calls: list[httpx2.Request] = []

    def respond(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        return httpx2.Response(
            429,
            headers={"Retry-After": "86400"},
            json={"detail": "Expected available in 86400 seconds"},
        )

    real_client = httpx2.Client
    transport = httpx2.MockTransport(respond)

    def client_with_mock_transport(**kwargs):
        return real_client(transport=transport, **kwargs)

    sleep_intervals: list[float] = []
    monkeypatch.setattr(helper.httpx2, "Client", client_with_mock_transport)
    monkeypatch.setattr(helper.time, "sleep", sleep_intervals.append)

    with pytest.raises(ActionFailure, match="HTTP 429"):
        helper.request(_asset(), "GET", f"/apks/{SHA256}", retry_rate_limited=True)

    assert len(calls) == 1
    assert sleep_intervals == []


@pytest.mark.parametrize("refresh_status", [200, 405, 500])
def test_detonate_file_upload_and_refresh(monkeypatch, refresh_status):
    overview, analysis = _api_payloads()
    calls: list[tuple[str, str]] = []
    overview_requests = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal overview_requests
        calls.append((request.method, request.url.path))
        if request.url.path == f"/apks/{SHA256}":
            overview_requests += 1
            if overview_requests == 1:
                return httpx2.Response(404, json={"detail": "Not found"})
            return httpx2.Response(refresh_status, json=overview)
        if request.url.path == f"/apks/{SHA256}/get_upload_url":
            return httpx2.Response(
                200, json={"upload_url": "https://uploads.example/upload"}
            )
        if request.url.path == "/upload" and request.method == "POST":
            return httpx2.Response(201, text="APK received")
        if request.url.path == f"/apks/{SHA256}/analysis":
            return httpx2.Response(200, json=analysis)
        return httpx2.Response(404, json={"detail": "Unexpected mocked endpoint"})

    real_client = httpx2.Client
    transport = httpx2.MockTransport(respond)

    def client_with_mock_transport(**kwargs):
        return real_client(transport=transport, **kwargs)

    monkeypatch.setattr(helper.httpx2, "Client", client_with_mock_transport)
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_kwargs: [_attachment(SHA256)])

    result = _run_action(
        detonate_file,
        DetonateFileParams(vault_id="mock-vault-id", attempts=1),
        soar,
        success=refresh_status == 200,
    )

    expected_calls = [
        ("GET", f"/apks/{SHA256}"),
        ("GET", f"/apks/{SHA256}/get_upload_url"),
        ("POST", "/upload"),
        ("GET", f"/apks/{SHA256}"),
    ]
    if refresh_status == 200:
        expected_calls.extend(
            [("GET", f"/apks/{SHA256}"), ("GET", f"/apks/{SHA256}/analysis")]
        )
    else:
        assert result.get_data() == []
        assert result.get_summary() == {"sha256": SHA256, "analysis_complete": False}
        assert f"HTTP {refresh_status}" in result.get_message()
        assert "APK upload accepted" in result.get_message()
    assert calls == expected_calls


@pytest.mark.parametrize(
    ("status", "message"),
    [(405, "HTTP 405"), (409, "This file has already been uploaded")],
)
def test_detonate_file_stops_on_upload_error(monkeypatch, status, message):
    request = Mock(side_effect=[httpx2.Response(404), httpx2.Response(status)])
    monkeypatch.setattr("src.actions.detonate_file.request", request)
    monkeypatch.setattr(
        helper, "request", lambda *_: {"upload_url": "https://uploads.example/upload"}
    )
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])
    params = DetonateFileParams(vault_id="mock-vault-id")

    result = _run_action(detonate_file, params, soar, success=False)

    assert message in result.get_message()
    assert result.get_param() == params.model_dump()
    assert request.call_count == 2


@pytest.mark.parametrize(
    "response",
    [
        {"detail": "missing URL"},
        {"upload_url": 42},
        {"upload_url": "/not-a-signed-url"},
        {"upload_url": "https://uploads.example:bad-port/upload"},
    ],
)
def test_detonate_file_rejects_invalid_upload_url_before_post(monkeypatch, response):
    request = Mock(return_value=httpx2.Response(404))
    monkeypatch.setattr("src.actions.detonate_file.request", request)
    monkeypatch.setattr(helper, "request", lambda *_: response)
    soar = _soar()
    soar.vault = SimpleNamespace(get_attachment=lambda **_: [_attachment(SHA256)])

    params = DetonateFileParams(vault_id="mock-vault-id")
    result = _run_action(detonate_file, params, soar, success=False)

    assert result.get_message() == "Koodous API did not return a valid APK upload URL"
    assert result.get_param() == params.model_dump()
    request.assert_called_once()


@pytest.mark.parametrize(
    (
        "case_id",
        "sha256",
        "attempts",
        "vault_id",
        "attachment_sha256",
        "expected_sha256",
        "overview_sequence",
    ),
    [
        ("get_report_2_000", "", 1, "vault", SHA256, SHA256, None),
        ("get_report_12_000", SHA256, 1, "", None, SHA256, None),
        (
            "get_report_16_000",
            SHA256,
            1,
            "vault",
            "b" * 64,
            "b" * 64,
            None,
        ),
        (
            "get_report_17_000",
            "c" * 64,
            1,
            "vault",
            "b" * 64,
            "b" * 64,
            None,
        ),
        (
            "get_report_20_000",
            "d" * 64,
            6,
            "",
            None,
            "d" * 64,
            "complete_on_second_poll",
        ),
        ("get_report_22_000", "", -6, "vault", SHA256, SHA256, None),
        ("get_report_23_000", "", 0, "vault", SHA256, SHA256, None),
    ],
    ids=[
        "get_report_2_000",
        "get_report_12_000",
        "get_report_16_000",
        "get_report_17_000",
        "get_report_20_000",
        "get_report_22_000",
        "get_report_23_000",
    ],
)
def test_get_report_mocked_app_test_cases(
    monkeypatch,
    case_id: str,
    sha256: str,
    attempts: int,
    vault_id: str,
    attachment_sha256: str | None,
    expected_sha256: str,
    overview_sequence: str | None,
) -> None:
    progress_messages: list[str] = []
    monkeypatch.setattr(helper, "progress", progress_messages.append)
    overview, analysis = _api_payloads()
    ready_overview = {**overview, "sha256": expected_sha256}
    if overview_sequence == "complete_on_second_poll":
        pending_overview = {
            **ready_overview,
            "is_static_analyzed": False,
            "is_dynamic_analyzed": False,
        }
        overviews = [pending_overview, ready_overview]
    else:
        overviews = [ready_overview]
    calls = _install_case_api(
        monkeypatch,
        {expected_sha256: overviews},
        {expected_sha256: {**analysis, "sha256": expected_sha256}},
    )
    soar = _soar()
    if attachment_sha256:
        soar.vault = SimpleNamespace(
            get_attachment=lambda **kwargs: (
                [_attachment(attachment_sha256)]
                if kwargs["vault_id"] == vault_id
                else []
            )
        )

    result = _run_action(
        get_report,
        GetReportParams(
            sha256=sha256 or None,
            attempts=attempts,
            vault_id=vault_id or None,
        ),
        soar,
    )

    assert result.get_status() is True, case_id
    assert result.get_summary() == {
        "sha256": expected_sha256,
        "analysis_complete": True,
    }
    expected_poll_count = 2 if overview_sequence == "complete_on_second_poll" else 1
    assert calls == [
        *[("GET", f"/apks/{expected_sha256}")] * expected_poll_count,
        ("GET", f"/apks/{expected_sha256}/analysis"),
    ]
    if case_id == "get_report_20_000":
        assert progress_messages == [
            "Polling for report, on attempt 1 of 6; waiting 30 seconds"
        ]
