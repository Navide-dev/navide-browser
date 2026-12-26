"""browser_markdown and browser_read_pages: text in parts, limits, failures, clean-up.

Every test runs against a fake bridge: no Host, no Electron, no real page and
no name lookup.
"""

from __future__ import annotations

import importlib.util
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest

ENTRY = Path(__file__).resolve().parents[1] / "browser_backend.py"
_spec = importlib.util.spec_from_file_location("navide_browser_backend_read_pages", ENTRY)
assert _spec and _spec.loader
browser = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(browser)

PANE = "abcdef12-3456"
SPACE = browser.pane_space_name(PANE)
PLENTY = 64 * 1024**3


class Site:
    """The Host with fake pages: address -> page fields, or a callable to run on navigate."""

    def __init__(self, pages: dict[str, Any] | None = None, views: list[dict[str, Any]] | None = None, room: int = 100):
        self.pages = pages or {}
        self.views = views or []
        self.room = room
        self.lock = threading.Lock()
        self.created = 0
        self.closed: list[str] = []
        self.most_open = 0
        self.gone = threading.Event()

    def _view(self, view_id: str) -> dict[str, Any]:
        view = next((view for view in self.views if view["viewId"] == view_id), None)
        if view is None:
            raise browser.BridgeFailure("INVALID_ARGUMENT")
        return view

    def __call__(self, operation: str, arguments: dict[str, Any]) -> Any:
        with self.lock:
            if operation == "list":
                return {"views": [dict(view) for view in self.views]}
            if operation == "create":
                if len(self.views) >= self.room:
                    raise browser.BridgeFailure("LIMIT_REACHED")
                self.created += 1
                self.views.append(view(f"n{self.created}", arguments["space"]))
                self.most_open = max(self.most_open, len(self.views))
                return {"viewId": f"n{self.created}"}
            target = self._view(arguments["viewId"])
            if target["control"] == "user" and operation != "list":
                raise browser.BridgeFailure("USER_IN_CONTROL", target.get("reason", "manual_takeover"))
            if operation == "close":
                self.views.remove(target)
                self.closed.append(target["viewId"])
                return {"ok": True}
            if operation == "setState":
                target["state"] = arguments["state"]
                return {"ok": True}
        assert operation == "cdp", operation
        method, params = arguments["method"], arguments.get("params") or {}
        if method == "Page.navigate":
            target["url"] = params["url"]
            page = self.pages.get(params["url"], {})
            if callable(page):
                page = page(self, target) or {}
                self.pages[params["url"]] = page
            return {"result": {"errorText": page["errorText"]} if "errorText" in page else {}}
        page = self.pages.get(target["url"], {})
        text = page.get("text", "Hello")
        if method == "Runtime.evaluate":
            if params["expression"] == "document.readyState":
                return {"result": {"result": {"value": "complete"}}}
            if params["expression"].startswith("document.body ?"):
                return {"result": {"result": {"value": 5}}}
            return {"result": {"result": {"type": "object", "objectId": target["viewId"]}}}
        if method == "Runtime.callFunctionOn":
            if "this.meta" in params["functionDeclaration"]:
                value: Any = {"title": "Title", "url": page.get("final", target["url"]), "status": page.get("status", 200),
                              "scope": "main", "chars": len(text), "signIn": page.get("signIn", False),
                              "frames": page.get("frames", [])}
            else:
                start, size = (item["value"] for item in params["arguments"])
                value = {"text": text[start:start + size], "next": min(start + size, len(text)), "done": start + size >= len(text)}
            return {"result": {"result": {"value": value}}}
        raise AssertionError(method)


def view(view_id: str, space: str = SPACE, owner: str = "agent", **extra: Any) -> dict[str, Any]:
    return {"viewId": view_id, "space": space, "owner": owner, "control": owner, "state": "running",
            "url": "https://example.com/", "title": "Example", "loading": False, **extra}


def names(_host: str, *_args: Any, **_kwargs: Any) -> list[Any]:
    known = {"intra.example": "10.0.0.7", "proxied.example": "198.18.0.9", "127.1": "127.0.0.1", "198.0x12.0.9": "198.18.0.9", "0xc6120009": "198.18.0.9", "[::1]": "::1"}
    _host.encode("idna")  # as the real lookup: a name that cannot be written raises UnicodeError
    if _host in {"nowhere.example", "999.1.1.1"}:
        raise socket.gaierror
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (known.get(_host, _host if _host[0].isdigit() or ":" in _host else "93.184.216.34"), 0))]


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(browser.socket, "getaddrinfo", names)
    monkeypatch.setattr(browser, "READ_PAGE_SETTLE_POLL_S", 0.0)
    monkeypatch.setattr(browser, "READ_PAGES_POLL_S", 0.01)
    monkeypatch.setattr(browser, "READ_PAGES_LOOK_S", 0.0)
    monkeypatch.setattr(browser, "READ_PAGE_GRACE_S", 0.05)
    for state in (browser._reading_tabs, browser._left_open_tabs, browser._asked_tabs, browser._active_tabs, browser._handoffs):
        state.clear()


def read(site: Site, urls: list[Any], memory: int | None = PLENTY, pane: str | None = PANE, **more: Any) -> dict[str, Any]:
    options = {key: more.pop(key) for key in ("budget_s", "page_s") if key in more}
    return browser.read_pages(site, {"urls": urls, **more}, pane, memory=lambda: memory, **options)


def reasons(result: dict[str, Any]) -> list[str]:
    return [page.get("reason", "ok") for page in result["pages"]]


def test_every_page_comes_back_in_order_and_no_tab_stays() -> None:
    site = Site({f"https://example.com/{i}": {"text": f"Page {i}"} for i in range(12)}, views=[view("mine"), view("theirs", "Shopping", "user")])
    result = read(site, [f"https://example.com/{i}" for i in range(12)])
    assert result["read"] == 12 and result["failed"] == 0
    assert [page["markdown"] for page in result["pages"]] == [f"Page {i}" for i in range(12)]
    assert [item["viewId"] for item in site.views] == ["mine", "theirs"]
    assert 1 <= result["atOnce"] <= browser.READ_PAGES_AT_ONCE and site.most_open <= 2 + browser.READ_PAGES_AT_ONCE
    assert not browser._reading_tabs


def test_low_memory_reads_one_page_at_a_time() -> None:
    result = read(Site(), [f"https://example.com/{i}" for i in range(4)], memory=100)
    assert result["read"] == 4 and result["atOnce"] == 1


@pytest.mark.parametrize(("available", "slots"), [(None, 2), (0, 1), (1024**3, 1), (1024**3 + 900 * 1024**2, 3), (PLENTY, 5)])
def test_page_slots(available: int | None, slots: int) -> None:
    assert browser.page_slots(available) == slots


def test_available_memory_answers_on_this_system() -> None:
    available = browser.available_memory()
    assert available is not None and available > 0


def test_a_full_browser_reads_with_the_tabs_there_are() -> None:
    site = Site(room=2)
    result = read(site, [f"https://example.com/{i}" for i in range(6)])
    assert result["read"] == 6 and site.most_open == 2
    assert reasons(read(Site(room=0), ["https://example.com/"])) == ["too-many-tabs"]


def test_each_failure_has_its_reason() -> None:
    check = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b"
    site = Site({
        "https://example.com/down": {"errorText": "net::ERR_CONNECTION_REFUSED"},
        "https://example.com/404": {"status": 404},
        "https://example.com/check": {"status": 403, "frames": [check]},
        "https://example.com/blank": {"text": " "},
        "https://example.com/login": {"signIn": True, "frames": [check], "text": "x" * 600},
        "https://example.com/moved": {"final": "http://10.0.0.7/admin"},
    })
    result = read(site, ["https://example.com/down", "https://example.com/404", "https://example.com/check", "https://example.com/blank",
                         "https://example.com/login", "https://example.com/moved", "ftp://example.com/", 7, "https://www.google.com/search?q=a"])
    assert reasons(result) == ["navigation", "http-error", "verification", "empty", "ok", "private-address", "invalid-url", "invalid-url", "search-page"]
    assert result["pages"][1]["status"] == 404 and result["pages"][4]["signIn"] is True
    assert "markdown" not in result["pages"][5] and site.views == []


@pytest.mark.parametrize("url", [
    "http://localhost:3000/", "http://app.localhost/", "http://printer.local/", "http://127.0.0.1/", "http://127.1/", "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data", "http://100.64.0.1/", "http://[::1]/", "http://[::ffff:10.0.0.1]/",
    "http://%31%32%37.0.0.1/", "http://loc%61lhost/", "http://\uff11\uff12\uff17.0.0.1/", "http://a%2fb/", "http://198.18.0.9/", "http://[::ffff:198.18.0.9]/", "http://198.0x12.0.9/", "http://0xc6120009/", "http://" + "a" * 70 + "/", "https://intra.example/", "http://127.0.0.1\\@example.com/", "http://localhost./", "http://999.1.1.1/",
])
def test_addresses_on_the_own_network_are_not_opened(url: str) -> None:
    site = Site()
    assert reasons(read(site, [url])) == ["private-address"]
    assert site.created == 0


def test_public_and_proxied_names_are_opened() -> None:
    assert read(Site(), ["https://example.com/", "https://proxied.example/", "https://nowhere.example/"])["read"] == 3


def test_a_slow_page_times_out_and_the_rest_are_read() -> None:
    def hang(site: Site, target: dict[str, Any]) -> None:
        for _ in range(500):
            if target not in site.views:
                raise browser.BridgeFailure("CDP_ERROR", None, "target closed")
            time.sleep(0.01)

    site = Site({"https://example.com/slow": hang})
    result = read(site, ["https://example.com/slow", "https://example.com/ok"], page_s=0.2)
    assert reasons(result) == ["timeout", "ok"] and site.views == []


def test_a_dialog_ends_its_page_at_once() -> None:
    def alert(site: Site, target: dict[str, Any]) -> None:
        target["dialog"] = {"type": "alert", "message": "hi"}
        for _ in range(500):
            if target not in site.views:
                raise browser.BridgeFailure("CDP_ERROR", None, "target closed")
            time.sleep(0.01)

    site = Site({"https://example.com/alert": alert})
    started = time.monotonic()
    assert reasons(read(site, ["https://example.com/alert"])) == ["dialog"]
    assert time.monotonic() - started < 3 and site.views == []


def test_pages_left_when_time_runs_out_are_named() -> None:
    result = read(Site(), ["https://example.com/a", "https://example.com/b"], budget_s=1.0)
    assert reasons(result) == ["not-read", "not-read"]


def test_a_tab_the_user_drives_stops_the_call_before_it_opens_one() -> None:
    site = Site(views=[view("mine", control="user")])
    result = browser.run_tool("browser.pages.read", {"urls": ["https://example.com/"]}, site, PANE)
    assert result["ok"] is False and result["error"] == "USER_IN_CONTROL" and site.created == 0


def test_a_tab_the_user_drives_in_a_named_space_stops_the_call() -> None:
    """The panel follows any tab of the pane, its own Space or one it named."""
    site = Site(views=[view("mine", space="Shopping", control="user")])
    result = browser.run_tool("browser.pages.read", {"urls": ["https://example.com/"]}, site, PANE)
    assert result["ok"] is False and result["error"] == "USER_IN_CONTROL" and site.created == 0


def test_a_page_the_user_takes_over_stays_open() -> None:
    def take(site: Site, target: dict[str, Any]) -> None:
        target["control"] = "user"

    site = Site({"https://example.com/": take})
    assert reasons(read(site, ["https://example.com/"])) == ["user-in-control"]
    assert [item["viewId"] for item in site.views] == ["n1"] and not browser._reading_tabs


def test_taking_over_one_page_stops_the_ones_being_read() -> None:
    """Every command moves the pane's panel to its tab, so none may follow a takeover."""
    late: list[str] = []
    slow_started = threading.Event()

    def slow(site: Site, target: dict[str, Any]) -> None:
        slow_started.set()
        for _ in range(200):
            if target not in site.views:
                raise browser.BridgeFailure("INVALID_ARGUMENT")
            time.sleep(0.01)
        late.append(target["viewId"])

    def take(site: Site, target: dict[str, Any]) -> None:
        slow_started.wait(2)
        target["control"] = "user"
        time.sleep(0.1)

    site = Site({"https://example.com/slow": slow, "https://example.com/mine": take})
    started = time.monotonic()
    result = read(site, ["https://example.com/slow", "https://example.com/mine"])
    assert reasons(result) == ["not-read", "user-in-control"]
    assert late == [] and time.monotonic() - started < 1.5
    assert [item["url"] for item in site.views] == ["https://example.com/mine"]


def test_taking_over_the_pane_own_tab_stops_the_ones_being_read() -> None:
    def slow(site: Site, target: dict[str, Any]) -> None:
        site.views[0]["control"] = "user"
        for _ in range(200):
            if target not in site.views:
                raise browser.BridgeFailure("INVALID_ARGUMENT")
            time.sleep(0.01)

    site = Site({"https://example.com/slow": slow}, views=[view("mine")])
    assert reasons(read(site, ["https://example.com/slow"])) == ["not-read"]
    assert [item["viewId"] for item in site.views] == ["mine"]


def test_taking_over_in_the_last_seconds_still_stops_the_ones_being_read() -> None:
    def slow(site: Site, target: dict[str, Any]) -> None:
        time.sleep(0.1)
        site.views[0]["control"] = "user"
        for _ in range(300):
            if target not in site.views:
                raise browser.BridgeFailure("INVALID_ARGUMENT")
            time.sleep(0.01)

    # Time is too short for the second page before the first is done.
    site = Site({"https://example.com/slow": slow}, views=[view("mine", space="Shopping")])
    started = time.monotonic()
    result = read(site, ["https://example.com/slow", "https://example.com/b"], memory=100, budget_s=browser.READ_PAGE_MIN_S + 0.05)
    assert reasons(result) == ["not-read", "not-read"] and time.monotonic() - started < 2


def test_waiting_for_a_page_ends_once_it_is_given_up_on() -> None:
    page = browser._PageRead(0, "https://example.com/")
    page.expired = True
    with pytest.raises(browser._PageFailure):
        browser.wait_for_load(Site(), "gone", max_s=30.0, sleep=page._sleep)


def test_a_page_asking_for_a_permission_fails_alone() -> None:
    """Navide gives such a tab to the user; the other pages and later calls go on."""
    def ask(site: Site, target: dict[str, Any]) -> None:
        target.update(control="user", state="need-action", reason="permission")
        time.sleep(0.05)

    urls = ["https://example.com/ask", *(f"https://example.com/{index}" for index in range(8))]
    site = Site({urls[0]: ask})
    assert reasons(read(site, urls)) == ["permission", *["ok"] * 8]
    left = [item["viewId"] for item in site.views]
    assert len(left) == 1 and browser._asked_tabs == set(left)
    assert read(site, urls[1:3])["read"] == 2
    # Not the Space's own tab until the user hands it back.
    assert browser._named_view(site.views, SPACE) is None
    site.views[0].update(control="agent", state="running")
    assert browser._named_view(site.views, SPACE) == left[0] and not browser._asked_tabs


def test_pages_asking_for_a_permission_leave_only_a_few_tabs() -> None:
    def ask(site: Site, target: dict[str, Any]) -> None:
        target.update(control="user", state="need-action", reason="permission")

    urls = [f"https://example.com/{index}" for index in range(20)]
    site = Site({url: ask for url in urls})
    result = read(site, urls, memory=100)
    limit = browser.READ_PAGES_MAX_ASKED
    assert reasons(result) == ["permission"] * limit + ["not-read"] * (20 - limit) and len(site.views) == limit
    # Tabs an earlier call left do not count against the next.
    assert read(site, ["https://example.com/ok"], memory=100)["read"] == 1


def test_a_window_of_a_page_asking_for_a_permission_is_not_the_user_driving() -> None:
    browser._asked_tabs.add("n1")
    asking = view("n1", control="user", state="need-action")
    popup = view("p1", control="user", openerViewId="n1")
    assert browser._user_is_driving([asking, popup]) is False
    assert browser._user_is_driving([asking, popup, view("mine", control="user")]) is True


def test_windows_a_page_opens_are_closed_with_it() -> None:
    def popup(site: Site, target: dict[str, Any]) -> None:
        site.views.append(view("p1", openerViewId=target["viewId"]))
        site.views.append(view("p2", openerViewId="p1"))

    site = Site({"https://example.com/": popup}, views=[view("mine")])
    assert read(site, ["https://example.com/"])["read"] == 1
    assert [item["viewId"] for item in site.views] == ["mine"]


def test_a_tab_a_cancelled_call_left_is_closed_by_the_next() -> None:
    def cancelled(site: Site, target: dict[str, Any]) -> None:
        raise browser.BridgeFailure("USER_CANCELLED")

    site = Site({"https://example.com/a": cancelled})
    failing = {"on": True}

    def bridge(operation: str, arguments: dict[str, Any]) -> Any:
        if operation == "close" and failing["on"]:
            raise browser.BridgeFailure("BACKEND_UNAVAILABLE")
        return site(operation, arguments)

    first = browser.read_pages(bridge, {"urls": ["https://example.com/a", "https://example.com/b"]}, PANE, memory=lambda: 100)
    assert reasons(first)[1] == "not-read" and [item["viewId"] for item in site.views] == ["n1"]
    failing["on"] = False
    browser.read_pages(bridge, {"urls": ["https://example.com/b"]}, PANE, memory=lambda: 100)
    assert site.views == []


def test_a_tab_being_read_is_not_the_space_own_tab() -> None:
    browser._reading_tabs.add("n1")
    views = [view("n1"), view("v2")]
    assert browser._named_view(views, SPACE) == "v2"
    assert browser._named_view(views[:1], SPACE) is None
    assert browser._named_view([views[0], view("popup", openerViewId="n1")], SPACE) is None


def test_fifty_long_addresses_leave_the_answer_within_its_size() -> None:
    urls = [f"https://example.com/{index}?q=" + "x" * 8000 for index in range(50)]
    result = read(Site({url: {"text": "字" * 20_000} for url in urls}), urls)
    assert result["read"] == 50
    assert len(browser.json.dumps(result, ensure_ascii=False).encode("utf-8")) < 800_000


def test_an_at_sign_in_a_query_is_not_a_user_name() -> None:
    assert browser.redact_urls("https://example.com?mail=a@b.com") == "https://example.com?mail=a@b.com"


def test_long_text_comes_in_parts_that_join_up() -> None:
    text = "漢字 and text. " * 9_000
    site = Site({"https://example.com/": {"text": text}}, views=[view("v1")])
    parts, offset = [], 0
    while True:
        value = browser.run_tool("browser.markdown", {"offset": offset, "maxChars": 50_000}, site, PANE)
        assert value["ok"] is True and value["chars"] == len(text) and value["offset"] == offset
        parts.append(value["markdown"])
        assert value["truncated"] is ("nextOffset" in value)
        if not value["truncated"]:
            break
        offset = value["nextOffset"]
    assert len(parts) == 3 and "".join(parts) == text


def test_a_batch_fits_one_answer_and_says_what_was_cut() -> None:
    urls = [f"https://example.com/{i}" for i in range(10)]
    site = Site({url: {"text": "漢" * 100_000} for url in urls})
    result = read(site, urls, maxChars=100_000)
    assert len(browser.json.dumps(result, ensure_ascii=False).encode()) < browser.MAX_FRAME_BYTES
    assert result["pages"][0]["truncated"] is False
    last = result["pages"][-1]
    assert last["truncated"] is True and last["nextOffset"] == len(last["markdown"]) and last["chars"] == 100_000


def test_sign_in_values_leave_the_addresses() -> None:
    secret = "s3cr" + "3t"
    text = (f"[a](https://e.com/?q=1&access_token={secret}&x=2) https://e.com/cb?code={secret}#id_token={secret} "
            f"https://me:{secret}@e.com/ https://e.com/a;jsessionid={secret} https://l.com/?next=https%3A%2F%2Fe.com%3Ftoken%3D{secret}%26y%3D1 "
            f"https://b.s3.com/k?X-Amz-Signature={secret}")
    clean = browser.redact_urls(text)
    assert secret not in clean
    assert "?q=1&access_token=REDACTED&x=2)" in clean and "%26y%3D1" in clean and "https://e.com/ " in clean
    assert browser.redact_urls("https://e.com/?q=tokens&page=2") == "https://e.com/?q=tokens&page=2"


@pytest.mark.parametrize("name", ["auth_code", "oobCode", "private_key", "code_verifier", "SAMLResponse", "client_assertion", "PHPSESSID", "connect.sid", "user_pwd", "id_jwt"])
def test_other_sign_in_names_are_redacted(name: str) -> None:
    assert browser.redact_urls(f"https://e.com/?{name}=v4lue") == f"https://e.com/?{name}=REDACTED"


def test_a_page_that_never_ends_its_text_is_stopped() -> None:
    calls = {"pieces": 0}

    def bridge(operation: str, arguments: dict[str, Any]) -> Any:
        if operation == "list":
            return {"views": [view("v1")]}
        if arguments["method"] == "Runtime.evaluate":
            return {"result": {"result": {"objectId": "o"}}}
        if "this.meta" in arguments["params"]["functionDeclaration"]:
            return {"result": {"result": {"value": {"title": "t", "url": "https://e.com/", "chars": 1}}}}
        calls["pieces"] += 1
        start, size = (item["value"] for item in arguments["params"]["arguments"])
        return {"result": {"result": {"value": {"text": "x" * size * 2, "next": start + size, "done": False}}}}

    result = browser.run_tool("browser.markdown", {}, bridge, PANE)
    assert result["ok"] is True and calls["pieces"] == browser.MARKDOWN_PAGE_MAX_CHARS // browser.MARKDOWN_PIECE_CHARS
    assert result["chars"] <= browser.MARKDOWN_PAGE_MAX_CHARS + calls["pieces"]


def test_a_filled_sign_in_keeps_the_page_unread() -> None:
    def bridge(operation: str, arguments: dict[str, Any]) -> Any:
        if operation == "list":
            return {"views": [view("v1")]}
        raise browser.BridgeFailure("CAPABILITY_DENIED")

    result = browser.run_tool("browser.markdown", {}, bridge, PANE)
    assert result["ok"] is False and result["error"] == "PAGE_NOT_READABLE"


@pytest.mark.parametrize("arguments", [{"urls": []}, {"urls": ["https://e.com"] * 51}, {}, {"urls": ["https://e.com"], "offset": -1},
                                       {"urls": ["https://e.com"], "maxChars": 0}, {"urls": ["https://e.com"], "scope": "all"}])
def test_bad_arguments_open_nothing(arguments: dict[str, Any]) -> None:
    site = Site()
    result = browser.run_tool("browser.pages.read", arguments, site, PANE)
    assert result["ok"] is False and result["error"] == "INVALID_ARGUMENT" and site.created == 0
