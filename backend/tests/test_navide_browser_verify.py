"""Checkbox verification tried once by the agent, and search pacing (1.1.9)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

ENTRY = Path(__file__).resolve().parents[1] / "browser_backend.py"
_spec = importlib.util.spec_from_file_location("navide_browser_backend_verify", ENTRY)
assert _spec and _spec.loader
browser = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(browser)

ANCHOR = "https://www.google.com/recaptcha/api2/anchor?k=x"
BFRAME = "https://www.google.com/recaptcha/api2/bframe?k=x"
TURNSTILE = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0/rcv/x"
SORRY = "https://www.google.com/sorry/index?continue=x"


class VerifyBridge:
    """A fake Host page holding iframes; a test swaps them as the page changes.

    `old_app`: one that gives neither the loading state nor the document box."""

    def __init__(
        self, frames: list[tuple[str, list[float]]], url: str = SORRY, href: str | None = None, old_app: bool = False,
    ) -> None:
        self.old_app = old_app
        self.frames = frames
        self.url = url
        self.href = href or url
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.on_click: Any = None

    def __call__(self, operation: str, arguments: dict[str, Any]) -> Any:
        self.calls.append((operation, arguments))
        if operation == "list":
            view = {"viewId": "v1", "space": "s", "owner": "agent", "control": "agent", "state": "running", "url": self.url}
            return {"views": [view if self.old_app else {**view, "loading": False}]}
        assert operation == "cdp", operation
        method = arguments["method"]
        params = arguments.get("params") or {}
        if method == "Runtime.evaluate":
            expression = params["expression"]
            if expression == "location.href":
                value = self.href
            elif expression == "document.readyState":
                value = "complete"
            else:
                value = json.dumps([0, 0, 1280, 800])
            return {"result": {"result": {"type": "string", "value": value}}}
        if method == "DOMSnapshot.captureSnapshot":
            strings = [self.url, "IFRAME", "src", "DIV" if self.old_app else "#document"]
            names, attributes, indexes, bounds = [3], [[]], [0], [[0, 0, 1280, 800]]
            for src, box in self.frames:
                strings.append(src)
                names.append(1)
                attributes.append([2, len(strings) - 1])
                indexes.append(len(names) - 1)
                bounds.append(box)
            document = {
                "documentURL": 0,
                "nodes": {"nodeName": names, "attributes": attributes, "backendNodeId": list(range(1, len(names) + 1))},
                "layout": {"nodeIndex": indexes, "bounds": bounds},
            }
            return {"result": {"documents": [document], "strings": strings}}
        if method == "DOM.getBoxModel":
            x, y, w, h = self.frames[params["backendNodeId"] - 2][1]
            return {"result": {"model": {"content": [x, y, x + w, y, x + w, y + h, x, y + h], "width": w, "height": h}}}
        if method == "Input.dispatchMouseEvent" and params.get("type") == "mouseReleased" and self.on_click:
            self.on_click(self)
        return {"result": {}}

    def clicks(self) -> list[dict[str, Any]]:
        return [
            arguments["params"] for operation, arguments in self.calls
            if operation == "cdp" and arguments["method"] == "Input.dispatchMouseEvent"
            and arguments["params"]["type"] == "mousePressed"
        ]


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(browser.time, "sleep", lambda _: None)
    # The wait after a click is bound when the module loads: same reads, shorter.
    monkeypatch.setattr(browser, "VERIFY_SETTLE_S", browser.VERIFY_SETTLE_S / 100)
    monkeypatch.setattr(browser, "VERIFY_POLL_S", browser.VERIFY_POLL_S / 100)
    browser._verify_tries.clear()  # noqa: SLF001
    browser._search_times.clear()  # noqa: SLF001


def _snapshot(bridge: VerifyBridge) -> dict[str, Any]:
    return browser.run_tool("browser.snapshot", {"space": "s"}, bridge, None)


def test_a_checkbox_is_reported_with_verify_as_the_next_step() -> None:
    answer = _snapshot(VerifyBridge([(ANCHOR, [100, 200, 304, 78])]))
    assert answer["verification"] == {
        "kind": "checkbox", "provider": "recaptcha", "tried": False,
        "next": "Call browser_act with action verify, once.",
    }


def test_turnstile_counts_as_a_checkbox() -> None:
    assert _snapshot(VerifyBridge([(TURNSTILE, [0, 0, 300, 65])]))["verification"]["provider"] == "turnstile"


def test_a_visible_picture_challenge_goes_to_the_user() -> None:
    answer = _snapshot(VerifyBridge([(ANCHOR, [100, 200, 304, 78]), (BFRAME, [100, 100, 400, 580])]))
    assert answer["verification"]["kind"] == "challenge"
    assert "browser_handoff" in answer["verification"]["next"]


@pytest.mark.parametrize("old_app", [False, True])
def test_a_hidden_challenge_frame_is_ignored(old_app: bool) -> None:
    # reCAPTCHA keeps its picture frame off screen until it is needed.
    answer = _snapshot(VerifyBridge([(ANCHOR, [100, 200, 304, 78]), (BFRAME, [0, -10000, 400, 580])], old_app=old_app))
    assert answer["verification"]["kind"] == "checkbox"


def test_a_plain_page_has_no_verification_field() -> None:
    assert "verification" not in _snapshot(VerifyBridge([], url="https://example.com/"))


def test_the_unusual_traffic_page_without_a_widget_says_not_to_search_again() -> None:
    assert _snapshot(VerifyBridge([]))["verification"]["kind"] == "blocked"


@pytest.mark.parametrize("old_app", [False, True])
def test_verify_clicks_the_checkbox_once_and_sees_it_pass(old_app: bool) -> None:
    bridge = VerifyBridge([(ANCHOR, [100, 200, 304, 78])], old_app=old_app)

    def passed(page: VerifyBridge) -> None:
        page.frames, page.url = [], "https://www.google.com/search?q=hotel"

    bridge.on_click = passed
    answer = browser.run_tool("browser.act", {"space": "s", "action": "verify"}, bridge, None)
    assert answer["ok"] is True and answer["verification"] == "passed"
    assert bridge.clicks() == [
        {"type": "mousePressed", "x": 130.0, "y": 239.0, "button": "left", "clickCount": 1}
    ]


@pytest.mark.parametrize("old_app", [False, True])
def test_verify_reports_a_challenge_that_appears_after_the_click(old_app: bool) -> None:
    bridge = VerifyBridge([(ANCHOR, [100, 200, 304, 78])], old_app=old_app)
    bridge.on_click = lambda page: page.frames.append((BFRAME, [100, 100, 400, 580]))
    answer = browser.run_tool("browser.act", {"space": "s", "action": "verify"}, bridge, None)
    assert answer["verification"] == "challenge"


def test_verify_never_clicks_twice_on_the_same_page() -> None:
    bridge = VerifyBridge([(ANCHOR, [100, 200, 304, 78])])
    first = browser.run_tool("browser.act", {"space": "s", "action": "verify"}, bridge, None)
    assert first["verification"] == "unknown"
    second = browser.run_tool("browser.act", {"space": "s", "action": "verify"}, bridge, None)
    assert second == {
        "ok": False, "error": "ALREADY_TRIED",
        "message": "verify already tried once on this page: call browser_handoff.",
    }
    assert len(bridge.clicks()) == 1
    assert _snapshot(bridge)["verification"]["tried"] is True


def test_verify_refuses_a_picture_challenge_and_a_page_without_one() -> None:
    challenge = VerifyBridge([(BFRAME, [100, 100, 400, 580])])
    assert browser.run_tool("browser.act", {"space": "s", "action": "verify"}, challenge, None)["error"] == "NEEDS_USER"
    plain = VerifyBridge([], url="https://example.com/")
    assert browser.run_tool("browser.act", {"space": "s", "action": "verify"}, plain, None)["error"] == "NO_VERIFICATION"
    assert challenge.clicks() == [] and plain.clicks() == []


@pytest.mark.parametrize(
    ("url", "engine"),
    [
        ("https://www.google.com/search?q=hotel", "google.com"),
        ("https://www.google.com.tw/search?q=x", "google.com.tw"),
        ("https://duckduckgo.com/?q=x", "duckduckgo.com"),
        ("https://www.bing.com/search?q=x", "bing.com"),
        ("https://www.google.com/maps/place/x", None),
        ("https://www.google.com/", None),
        ("https://example.com/search?q=x", None),
    ],
)
def test_search_engine_urls(url: str, engine: str | None) -> None:
    assert browser._search_engine(url) == engine  # noqa: SLF001


def test_searches_are_spaced_eight_seconds_apart_and_five_a_minute(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(round(seconds, 3))
        clock[0] += seconds

    monkeypatch.setattr(browser.time, "monotonic", lambda: clock[0])
    paced = [browser._pace_search("google.com", sleep) for _ in range(3)]  # noqa: SLF001
    assert paced == [0, 8000, 8000]
    clock[0] += 30.0  # quiet time does not let a burst through
    assert browser._pace_search("bing.com", sleep) == 0  # noqa: SLF001
    for _ in range(3):
        browser._pace_search("google.com", sleep)  # noqa: SLF001
    # The sixth google search inside a minute waits for the first to age out.
    times = browser._search_times["google.com"]  # noqa: SLF001
    assert len([stamp for stamp in times if stamp > times[-1] - 60.0]) <= 5


def test_goto_a_search_waits_and_says_how_long(monkeypatch: pytest.MonkeyPatch) -> None:
    # A frozen clock: the page loads take real time, the pacing only 10 ms.
    monkeypatch.setattr(browser.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(browser, "SEARCH_MIN_INTERVAL_S", 0.01)
    bridge = VerifyBridge([], url="https://example.com/")
    first = browser.run_tool("browser.act", {"space": "s", "action": "goto", "url": "https://www.google.com/search?q=a"}, bridge, None)
    second = browser.run_tool("browser.act", {"space": "s", "action": "goto", "url": "https://www.google.com/search?q=b"}, bridge, None)
    assert "pacedMs" not in first
    assert second["pacedMs"] > 0


def test_enter_in_a_search_engine_box_is_paced_but_elsewhere_is_not(monkeypatch: pytest.MonkeyPatch) -> None:
    # A frozen clock: the page loads take real time, the pacing only 10 ms.
    monkeypatch.setattr(browser.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(browser, "SEARCH_MIN_INTERVAL_S", 0.01)
    engine_page = VerifyBridge([], url="https://www.google.com/", href="https://www.google.com/")
    browser.run_tool("browser.act", {"space": "s", "action": "press", "key": "Enter"}, engine_page, None)
    second = browser.run_tool("browser.act", {"space": "s", "action": "press", "key": "Enter"}, engine_page, None)
    assert second["pacedMs"] > 0
    shop = VerifyBridge([], url="https://shop.example/", href="https://shop.example/")
    for _ in range(2):
        answer = browser.run_tool("browser.act", {"space": "s", "action": "press", "key": "Enter"}, shop, None)
    assert "pacedMs" not in answer


@pytest.mark.parametrize(
    "src",
    [
        "https://evil.example/recaptcha/api2/anchor?k=x",
        "https://www.google.com.evil.example/recaptcha/api2/anchor",
        "http://www.google.com/recaptcha/api2/anchor",
        "https://evil.example/?u=https://challenges.cloudflare.com/x",
        "https://evil.example/hcaptcha.com/captcha/#frame=checkbox",
    ],
)
def test_a_lookalike_frame_on_another_host_is_not_a_verification(src: str) -> None:
    bridge = VerifyBridge([(src, [100, 200, 304, 78])], url="https://example.com/")
    assert "verification" not in _snapshot(bridge)
    assert browser.run_tool("browser.act", {"space": "s", "action": "verify"}, bridge, None)["error"] == "NO_VERIFICATION"
    assert bridge.clicks() == []


def test_hcaptcha_is_told_apart_by_its_frame_name() -> None:
    checkbox = "https://newassets.hcaptcha.com/captcha/v1/abc/static/hcaptcha.html#frame=checkbox&id=1"
    assert _snapshot(VerifyBridge([(checkbox, [0, 0, 303, 78])], url="https://example.com/"))["verification"]["kind"] == "checkbox"
