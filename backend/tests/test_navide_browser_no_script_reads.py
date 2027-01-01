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
# A widget in an ordinary page; the same on the next page; a page too big for the Host to pass on.
PLAIN_WIDGET, NEXT_WIDGET, BIG, NEXT_BIG = "plain-widget", "next-widget", "big", "next-big"
NEXT_URL = "https://shop.example/welcome"


class Page:
    """A fake Host on a screen of `density` device pixels to one of the page's,
    scrolled down 300. `pages` is what each DOM snapshot after a click shows;
    the last one stays."""

    def __init__(self, *, density: int = 2, document_box: bool = True, loading: Any = False, control: str = "agent") -> None:
        self.density = density
        self.document_box = document_box
        self.pressed: list[tuple[float, float]] = []
        self.wheel: list[tuple[float, float]] = []
        self.loading = loading
        self.control = control
        self.shown = WIDGET
        self.pages: list[str] = []
        self.clicked = False
        self.methods: list[str] = []

    def url(self) -> str:
        return NEXT_URL if self.shown in (NEXT_WIDGET, NEXT_BIG) else URL

    def __call__(self, operation: str, arguments: dict[str, Any]) -> Any:
        if operation == "list":
            view = {"viewId": "v1", "space": "s", "owner": "agent", "control": self.control, "state": "running", "url": self.url()}
            loading = self.loading() if callable(self.loading) else self.loading
            return {"views": [view if loading is None else {**view, "loading": loading}]}
        method = arguments["method"]
        self.methods.append(method)
        if self.control == "user":
            raise browser.BridgeFailure("USER_IN_CONTROL", reason="manual_takeover")
        params = arguments.get("params") or {}
        if method == "DOM.getBoxModel":
            # The page's own pixels, from the top of the viewport.
            x, y, w, h = {2: (0, -300, 1280, 3000), 3: (100, 200, 300, 65)}[params["backendNodeId"]]
            return {"result": {"model": {"content": [x, y, x + w, y, x + w, y + h, x, y + h], "width": w, "height": h}}}
        if method == "Input.dispatchMouseEvent" and params["type"] in ("mousePressed", "mouseWheel"):
            (self.pressed if params["type"] == "mousePressed" else self.wheel).append((params["x"], params["y"]))
        if method == "Runtime.evaluate":
            ready = arguments["params"]["expression"] == "document.readyState"
            return {"result": {"result": {"value": "complete" if ready else json.dumps([0, 300, 1280, 800])}}}
        if method == "Input.dispatchMouseEvent" and arguments["params"]["type"] == "mouseReleased":
            self.clicked = True
        if method == "Page.captureScreenshot":
            return {"result": {"data": "AAAA"}}
        if method == "DOMSnapshot.captureSnapshot":
            if self.clicked and self.pages:
                self.shown = self.pages.pop(0)
            if self.shown == UNREADABLE:
                raise browser.BridgeFailure("CDP_ERROR")
            if self.shown in (BIG, NEXT_BIG):
                raise browser.BridgeFailure("RESULT_TOO_LARGE")
            strings = [self.url(), "#document" if self.document_box else "DIV", "HTML", "IFRAME", "SCRIPT", "src", TURNSTILE, CHECK_SCRIPT, "P"]
            # Boxes are in device pixels, from the top of the document.
            rows: list[tuple[int, list[int], list[int]]] = [(1, [], [0, 0, 1280, 800]), (2, [], [0, 0, 1280, 3000])]
            if self.shown in (WIDGET, PLAIN_WIDGET, NEXT_WIDGET):
                rows.append((3, [5, 6], [100, 500, 300, 65]))
            if self.shown in (WIDGET, CHECK_PAGE):
                rows.append((4, [5, 7], [0, 0, 0, 0]))
            rows.append((8, [], [900, 1000, 100, 20]))
            return {"result": {"strings": strings, "documents": [{
                "documentURL": 0, "scrollOffsetX": 0, "scrollOffsetY": 300 * self.density,
                "nodes": {"nodeName": [row[0] for row in rows], "attributes": [row[1] for row in rows],
                          "backendNodeId": list(range(1, len(rows) + 1))},
                "layout": {"nodeIndex": list(range(len(rows))),
                           "bounds": [[side * self.density for side in row[2]] for row in rows]},
            }]}}
        return {"result": {}}


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(browser.time, "sleep", lambda _: None)
    # The wait after a click is bound when the module loads: same reads, shorter.
    monkeypatch.setattr(browser, "VERIFY_SETTLE_S", browser.VERIFY_SETTLE_S / 100)
    monkeypatch.setattr(browser, "VERIFY_POLL_S", browser.VERIFY_POLL_S / 100)
    browser._verify_tries.clear()  # noqa: SLF001


def _act(page: Page, **arguments: Any) -> dict[str, Any]:
    return browser.run_tool("browser.act", {"space": "s", **arguments}, page, None)


def _verify(pages: list[str], first: str = WIDGET) -> dict[str, Any]:
    page = Page()
    page.shown = first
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
def test_an_app_that_does_not_give_the_loading_state_or_the_document_box_still_works(read: Callable[[Page], dict[str, Any]]) -> None:
    assert read(Page(density=1, document_box=False, loading=None))["ok"] is True


@pytest.mark.parametrize("density", [1, 2, 3])
def test_the_checkbox_is_clicked_where_it_is_on_any_screen(density: int) -> None:
    page = Page(density=density)
    _act(page, action="verify")
    assert page.pressed == [(130.0, 232.5)]


@pytest.mark.parametrize("density", [1, 2, 3])
def test_everything_on_screen_counts_as_on_screen_on_any_screen(density: int) -> None:
    visible, _ = browser._viewport_nodes(Page(density=density), "v1")  # noqa: SLF001
    assert visible == {1, 2, 3, 5}  # the last one is in the lower right part


@pytest.mark.parametrize("density", [1, 2, 3])
def test_a_scroll_without_a_ref_happens_in_the_middle_of_the_page(density: int) -> None:
    page = Page(density=density)
    _act(page, action="scroll")
    assert page.wheel == [(640.0, 400.0)]


@pytest.mark.parametrize("density", [1, 2])
def test_a_page_too_big_to_read_can_still_be_scrolled_and_captured(density: int) -> None:
    page = Page(density=density)
    page.shown = BIG
    assert browser.run_tool("browser.screenshot", {"space": "s"}, page, None)["ok"] is True
    assert _act(page, action="scroll")["ok"] is True
    assert page.wheel == [(640.0, 400.0)]


@pytest.mark.parametrize("read", [READS[1], READS[3]])
def test_a_page_the_user_took_over_is_not_asked_instead(read: Callable[[Page], dict[str, Any]]) -> None:
    page = Page(control="user")
    page.shown = BIG
    assert read(page)["error"] == "USER_IN_CONTROL"
    assert "Runtime.evaluate" not in page.methods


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


@pytest.mark.parametrize(("first", "pages"), [
    (WIDGET, [BIG]),
    (WIDGET, [UNREADABLE, NEXT_BIG]),
])
def test_a_full_page_check_that_gave_way_to_a_big_page_passed(first: str, pages: list[str]) -> None:
    assert _verify(pages, first)["verification"] == "passed"


@pytest.mark.parametrize("pages", [[BIG], [NEXT_BIG]])
def test_a_page_that_grew_too_big_may_still_show_its_verification(pages: list[str]) -> None:
    # A page can change its own address without being replaced.
    answer = _verify(pages, PLAIN_WIDGET)
    assert answer["verification"] == "unknown" and "screenshot" in answer["next"]


@pytest.mark.parametrize(("first", "pages"), [
    (WIDGET, [PLAIN_WIDGET]),
    (WIDGET, [NEXT_WIDGET]),
    (WIDGET, [UNREADABLE, EMPTY, NEXT_WIDGET]),
    (PLAIN_WIDGET, [NEXT_WIDGET]),
])
def test_the_next_page_s_own_verification_is_not_the_first_one_starting_over(first: str, pages: list[str]) -> None:
    answer = _verify(pages, first)
    assert answer["verification"] == "unknown"
    assert "moved on" in answer["next"] and "browser_snapshot" in answer["next"]


def test_a_check_that_starts_over_after_the_page_moved_on_goes_to_the_user() -> None:
    assert "started over" in _verify([NEXT_WIDGET, WIDGET])["next"]
