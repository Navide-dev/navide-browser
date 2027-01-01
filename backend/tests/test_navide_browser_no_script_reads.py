"""Reading a page runs no script in it, and a verification that starts over is not one that passed.

Navide reloads a page the agent ran script in before it hands it to the user,
which starts a verification over.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any, Callable

import pytest

ENTRY = Path(__file__).resolve().parents[1] / "browser_backend.py"
_spec = importlib.util.spec_from_file_location("navide_browser_backend_no_script", ENTRY)
assert _spec and _spec.loader
browser = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(browser)

TURNSTILE = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0/rcv/x"
CHECK_SCRIPT = "/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?ray=x"
URL = "https://shop.example/signup"
WIDGET, EMPTY, CHECK_PAGE, UNREADABLE = "widget", "empty", "check-page", "unreadable"


class Page:
    """A fake Host. `pages` is what each DOM snapshot after a click shows; the last one stays."""

    def __init__(self, *, metrics: bool = True, loading: Any = False, control: str = "agent") -> None:
        self.metrics = metrics
        self.loading = loading
        self.control = control
        self.shown = WIDGET
        self.pages: list[str] = []
        self.clicked = False
        self.methods: list[str] = []

    def __call__(self, operation: str, arguments: dict[str, Any]) -> Any:
        if operation == "list":
            view = {"viewId": "v1", "space": "s", "owner": "agent", "control": self.control, "state": "running", "url": URL}
            loading = self.loading() if callable(self.loading) else self.loading
            return {"views": [view if loading is None else {**view, "loading": loading}]}
        method = arguments["method"]
        self.methods.append(method)
        if self.control == "user":
            raise browser.BridgeFailure("USER_IN_CONTROL", reason="manual_takeover")
        if method == "Page.getLayoutMetrics":
            if not self.metrics:
                raise browser.BridgeFailure("CAPABILITY_DENIED")
            return {"result": {"cssLayoutViewport": {"pageX": 0, "pageY": 0, "clientWidth": 1280, "clientHeight": 800}}}
        if method == "Runtime.evaluate":
            ready = arguments["params"]["expression"] == "document.readyState"
            return {"result": {"result": {"value": "complete" if ready else json.dumps([0, 0, 1280, 800])}}}
        if method == "Input.dispatchMouseEvent" and arguments["params"]["type"] == "mouseReleased":
            self.clicked = True
        if method == "Page.captureScreenshot":
            return {"result": {"data": "AAAA"}}
        if method == "DOMSnapshot.captureSnapshot":
            if self.clicked and self.pages:
                self.shown = self.pages.pop(0)
            if self.shown == UNREADABLE:
                raise browser.BridgeFailure("CDP_ERROR")
            strings = [URL, "DIV", "IFRAME", "SCRIPT", "src", TURNSTILE, CHECK_SCRIPT]
            names, attributes = [1], [[]]
            if self.shown == WIDGET:
                names.append(2)
                attributes.append([4, 5])
            if self.shown in (WIDGET, CHECK_PAGE):
                names.append(3)
                attributes.append([4, 6])
            return {"result": {"strings": strings, "documents": [{
                "documentURL": 0,
                "nodes": {"nodeName": names, "attributes": attributes, "backendNodeId": list(range(1, len(names) + 1))},
                "layout": {"nodeIndex": [0, 1][: len(names)], "bounds": [[0, 0, 1280, 800], [100, 200, 300, 65]][: len(names)]},
            }]}}
        return {"result": {}}


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(browser.time, "sleep", lambda _: None)
    browser._verify_tries.clear()  # noqa: SLF001


def _act(page: Page, **arguments: Any) -> dict[str, Any]:
    return browser.run_tool("browser.act", {"space": "s", **arguments}, page, None)


def _verify(pages: list[str]) -> dict[str, Any]:
    page = Page()
    page.pages = list(pages)
    return _act(page, action="verify")


READS: list[Callable[[Page], dict[str, Any]]] = [
    lambda page: browser.run_tool("browser.snapshot", {"space": "s"}, page, None),
    lambda page: browser.run_tool("browser.screenshot", {"space": "s"}, page, None),
    lambda page: browser.run_tool("browser.open", {"space": "s", "url": URL}, page, None),
    lambda page: _act(page, action="scroll"),
    lambda page: _act(page, action="press", key="Enter"),
    lambda page: _act(page, action="verify"),
]


@pytest.mark.parametrize("read", READS)
def test_reading_and_driving_a_page_runs_no_script_in_it(read: Callable[[Page], dict[str, Any]]) -> None:
    page = Page()
    assert read(page)["ok"] is True
    assert "Runtime.evaluate" not in page.methods
    assert "Runtime.callFunctionOn" not in page.methods


@pytest.mark.parametrize("read", READS)
def test_an_app_without_the_method_or_the_loading_state_still_works(read: Callable[[Page], dict[str, Any]]) -> None:
    assert read(Page(metrics=False, loading=None))["ok"] is True


def test_an_older_app_gives_the_same_snapshot_and_verification() -> None:
    new = browser.run_tool("browser.snapshot", {"space": "s"}, Page(), None)
    old = browser.run_tool("browser.snapshot", {"space": "s"}, Page(metrics=False, loading=None), None)
    assert new == old and new["verification"]["kind"] == "checkbox"


def test_waiting_follows_the_loading_state() -> None:
    states = iter([True, True, False])
    page = Page(loading=lambda: next(states))
    assert browser.wait_for_load(page, "v1", sleep=lambda _: None) is True
    assert page.methods == []


def test_a_complete_page_whose_frames_keep_loading_is_not_waited_out(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(browser.time, "monotonic", lambda: clock[0])

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    assert browser.wait_for_load(Page(loading=True), "v1", sleep=sleep) is True
    assert clock[0] < browser.LOAD_WAIT_ASK_PAGE_S + 1


def test_waiting_still_stops_when_the_user_takes_over() -> None:
    with pytest.raises(browser.ToolError) as refused:
        browser.wait_for_load(Page(control="user"), "v1", sleep=lambda _: None)
    assert refused.value.code == "USER_IN_CONTROL"


def test_a_verification_that_stays_away_passed() -> None:
    assert _verify([EMPTY])["verification"] == "passed"


@pytest.mark.parametrize("pages", [
    [EMPTY, WIDGET],
    [CHECK_PAGE],
    [CHECK_PAGE, WIDGET],
    [UNREADABLE, WIDGET],
    [WIDGET, WIDGET, WIDGET, EMPTY, WIDGET],
])
def test_a_verification_that_starts_over_did_not_pass(pages: list[str]) -> None:
    answer = _verify(pages)
    assert answer["verification"] == "unknown"
    if pages != [UNREADABLE, WIDGET]:
        assert "started over" in answer["next"] and "browser_handoff" in answer["next"]


def test_a_page_that_cannot_be_read_did_not_pass() -> None:
    assert _verify([UNREADABLE])["verification"] == "unknown"
