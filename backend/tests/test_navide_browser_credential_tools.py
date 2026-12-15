"""Navide Browser 1.2.0 password-vault agent tools: credentials, credential request, fill credential.

Every test runs against a fake bridge: no Host, no Electron, no real page, and
no real secret. Handles and usernames are built at runtime.
"""

from __future__ import annotations

import importlib.util
import json
import uuid
from pathlib import Path
from typing import Any

import pytest

ENTRY = Path(__file__).resolve().parents[1] / "browser_backend.py"
_spec = importlib.util.spec_from_file_location("navide_browser_backend_credential_tools", ENTRY)
assert _spec and _spec.loader
browser = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(browser)

PANE = "abcdef12-3456"
SPACE = browser.pane_space_name(PANE)
OTHER_SPACE = browser.pane_space_name("99999999-0000")

TOOLS = {
    "browser.credentials": ("browser_credentials", "credentials", "read"),
    "browser.credential.request": ("browser_credential_request", "requestCredential", "write"),
    "browser.credential.fill": ("browser_fill_credential", "fillCredential", "write"),
}


def _handle() -> str:
    return "h-" + uuid.uuid4().hex


class Bridge:
    def __init__(self, views: list[dict[str, Any]], answers: dict[str, Any] | None = None):
        self.views = views
        self.answers = answers or {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, operation: str, arguments: dict[str, Any]) -> Any:
        self.calls.append((operation, arguments))
        if operation == "list":
            return {"views": [dict(view) for view in self.views]}
        if operation in self.answers:
            answer = self.answers[operation]
            if isinstance(answer, Exception):
                raise answer
            return answer
        raise AssertionError(f"unexpected operation {operation}")

    def vault_calls(self) -> list[tuple[str, dict[str, Any]]]:
        return [call for call in self.calls if call[0] != "list"]


def _view(view_id: str, space: str = SPACE) -> dict[str, Any]:
    return {"viewId": view_id, "space": space, "owner": "agent", "control": "agent", "state": "running",
            "url": "https://example.com/login", "title": "Sign in", "loading": False}


@pytest.fixture(autouse=True)
def _fresh() -> None:
    browser._active_tabs.clear()


def _answers() -> dict[str, Any]:
    handle = _handle()
    return {
        "credentials": {
            "origin": "https://example.com",
            "items": [{"handle": handle, "username": "a***@example.com", "savedAt": "2026-12-15T00:00:00Z"}],
        },
        "requestCredential": {"status": "filled", "handle": _handle(), "username": "b***", "saved": True},
        "fillCredential": {"status": "filled", "username": "a***@example.com"},
    }


@pytest.mark.parametrize("method", list(TOOLS))
def test_each_tool_forwards_its_operation_for_the_resolved_tab_and_returns_the_host_answer_unchanged(method: str) -> None:
    answers = _answers()
    bridge = Bridge([_view("v1"), _view("v2")], answers)
    arguments: dict[str, Any] = {"tab": "v2"}
    expected_arguments: dict[str, Any] = {"viewId": "v2"}
    if method == "browser.credential.fill":
        handle = _handle()
        arguments["handle"] = handle
        expected_arguments["handle"] = handle
    operation = TOOLS[method][1]

    result = browser.run_tool(method, arguments, bridge, PANE)

    assert bridge.vault_calls() == [(operation, expected_arguments)]
    assert result == {"ok": True, **answers[operation]}


@pytest.mark.parametrize("method", list(TOOLS))
def test_without_a_tab_the_tool_acts_on_the_space_active_tab(method: str) -> None:
    answers = _answers()
    bridge = Bridge([_view("v1"), _view("vX", "other")], answers)
    arguments = {"handle": _handle()} if method == "browser.credential.fill" else {}
    result = browser.run_tool(method, arguments, bridge, PANE)
    assert result["ok"] is True
    assert bridge.vault_calls()[0][1]["viewId"] == "v1"


def test_every_request_status_passes_through_untouched() -> None:
    for status in ("filled", "cancelled", "not-https", "origin-mismatch", "no-field", "waiting"):
        bridge = Bridge([_view("v1")], {"requestCredential": {"status": status}})
        assert browser.run_tool("browser.credential.request", {}, bridge, PANE) == {"ok": True, "status": status}


def test_every_fill_status_passes_through_untouched() -> None:
    for status in ("filled", "declined", "not-found", "origin-mismatch", "not-https", "no-field", "unverified", "unavailable", "waiting"):
        bridge = Bridge([_view("v1")], {"fillCredential": {"status": status}})
        assert browser.run_tool("browser.credential.fill", {"handle": _handle()}, bridge, PANE) == {"ok": True, "status": status}


@pytest.mark.parametrize("handle", [None, "", 7, ["h"]])
def test_fill_needs_a_handle_and_never_calls_the_host_without_one(handle: Any) -> None:
    bridge = Bridge([_view("v1")], _answers())
    arguments = {} if handle is None else {"handle": handle}
    result = browser.run_tool("browser.credential.fill", arguments, bridge, PANE)
    assert result["ok"] is False and result["error"] == "INVALID_ARGUMENT"
    assert bridge.vault_calls() == []


@pytest.mark.parametrize("method", list(TOOLS))
def test_user_in_control_comes_back_with_its_reason(method: str) -> None:
    operation = TOOLS[method][1]
    bridge = Bridge([_view("v1")], {operation: browser.BridgeFailure("USER_IN_CONTROL", "manual_takeover")})
    arguments = {"handle": _handle()} if method == "browser.credential.fill" else {}
    result = browser.run_tool(method, arguments, bridge, PANE)
    assert result["ok"] is False and result["error"] == "USER_IN_CONTROL" and result["reason"] == "manual_takeover"
    assert "browser_wait_for_control" in result["message"]


@pytest.mark.parametrize("method", list(TOOLS))
def test_other_bridge_failures_stay_plugin_errors(method: str) -> None:
    operation = TOOLS[method][1]
    bridge = Bridge([_view("v1")], {operation: browser.BridgeFailure("INVALID_ARGUMENT")})
    arguments = {"handle": _handle()} if method == "browser.credential.fill" else {}
    with pytest.raises(browser.BridgeFailure) as raised:
        browser.run_tool(method, arguments, bridge, PANE)
    assert raised.value.code == "INVALID_ARGUMENT"


@pytest.mark.parametrize("method", list(TOOLS))
def test_a_host_answer_that_is_not_an_object_is_a_protocol_error(method: str) -> None:
    operation = TOOLS[method][1]
    bridge = Bridge([_view("v1")], {operation: None})
    arguments = {"handle": _handle()} if method == "browser.credential.fill" else {}
    with pytest.raises(browser.BridgeFailure) as raised:
        browser.run_tool(method, arguments, bridge, PANE)
    assert raised.value.code == "PROTOCOL_ERROR"


@pytest.mark.parametrize("method", list(TOOLS))
def test_another_panes_tab_or_space_is_refused_before_the_host_is_asked(method: str) -> None:
    bridge = Bridge([_view("v1"), _view("o1", OTHER_SPACE)], _answers())
    extra = {"handle": _handle()} if method == "browser.credential.fill" else {}
    by_tab = browser.run_tool(method, {"tab": "o1", **extra}, bridge, PANE)
    by_space = browser.run_tool(method, {"space": OTHER_SPACE, **extra}, bridge, PANE)
    assert by_tab["ok"] is False and by_tab["error"] == "OTHER_PANE_SPACE"
    assert by_space["ok"] is False and by_space["error"] == "OTHER_PANE_SPACE"
    assert bridge.vault_calls() == []


@pytest.mark.parametrize("method", list(TOOLS))
def test_a_bad_or_missing_tab_is_refused(method: str) -> None:
    extra = {"handle": _handle()} if method == "browser.credential.fill" else {}
    bridge = Bridge([_view("v1")], _answers())
    bad = browser.run_tool(method, {"tab": "", **extra}, bridge, PANE)
    assert bad["ok"] is False and bad["error"] == "INVALID_ARGUMENT"
    # A tab of another Space than the one named is refused here.
    other = Bridge([_view("v1"), _view("s1", "Research")], _answers())
    wrong_space = browser.run_tool(method, {"tab": "s1", "space": SPACE, **extra}, other, PANE)
    assert wrong_space["ok"] is False and wrong_space["error"] == "INVALID_ARGUMENT"
    # No Space yet, and no pane to default to.
    assert browser.run_tool(method, dict(extra), Bridge([], _answers()), PANE)["error"] == "NO_SPACE"
    assert browser.run_tool(method, dict(extra), Bridge([], _answers()), None)["error"] == "SPACE_REQUIRED"
    assert bridge.vault_calls() == [] and other.vault_calls() == []


def test_an_unknown_tab_is_left_to_the_host_which_refuses_it() -> None:
    # As with every tab tool, a viewId the list does not show goes to the Host,
    # which refuses a view that is not this caller's.
    bridge = Bridge([_view("v1")], {"credentials": browser.BridgeFailure("INVALID_ARGUMENT")})
    with pytest.raises(browser.BridgeFailure) as raised:
        browser.run_tool("browser.credentials", {"tab": "gone"}, bridge, PANE)
    assert raised.value.code == "INVALID_ARGUMENT"
    assert bridge.vault_calls() == [("credentials", {"viewId": "gone"})]


def test_the_manifest_declares_the_three_vault_tools() -> None:
    manifest = json.loads((ENTRY.parents[1] / "manifest.json").read_text(encoding="utf-8"))
    tools = {tool["method"]: tool for tool in manifest["backend"]["agentTools"]}
    for method, (name, _, risk) in TOOLS.items():
        tool = tools[method]
        assert tool["name"] == name and tool["risk"] == risk
        assert method in manifest["backend"]["methods"] and method in browser.TOOL_METHODS
        properties = tool["inputSchema"]["properties"]
        assert {"viewId", "space", "tab"} <= set(properties)
        assert "password" not in properties
    assert tools["browser.credential.fill"]["inputSchema"]["required"] == ["handle"]
    request = tools["browser.credential.request"]["description"]
    assert "browser_credentials" in request and "Never ask the user for a password in chat" in request
