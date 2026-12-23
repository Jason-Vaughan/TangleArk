"""Reader-facing GitHub issues, offline cache and request boundaries."""

import json

import pytest

from tangleark import roadmap

ISSUE = {
    "state": "open",
    "author_association": "OWNER",
    "number": 9,
    "title": "[feature] Add downloadable regional maps",
    "body": "## What\r\n\r\nSave a map for offline use. More detail.\r\n## Tasks\r\n- internal",
}


def test_cards_format_and_filter():
    assert roadmap._cards([ISSUE]) == [
        {
            "number": 9,
            "title": "Downloadable regional maps",
            "summary": "Save a map for offline use.",
        }
    ]
    custom = dict(ISSUE, body="## Coming soon\n\nMaps\nFind places offline.\n\n## Notes\nprivate")
    assert roadmap._cards([custom]) == [
        {"number": 9, "title": "Maps", "summary": "Find places offline."}
    ]
    for change in [
        {"pull_request": {}},
        {"author_association": "NONE"},
        {"state": "closed"},
        {"number": 2},
        {"title": "<script>"},
        {"body": "## What\n\n[link](https://example.org)"},
        {"body": None},
        {"body": "## What\n\n" + "x" * 221},
    ]:
        assert roadmap._cards([ISSUE | change]) == []


def test_refresh_edits_closure_and_offline_restart(tmp_path, monkeypatch):
    now = 100
    path = tmp_path / "coming-soon.json"
    monkeypatch.setattr(roadmap, "time", type("Clock", (), {"monotonic": lambda: now}))
    rows = [ISSUE]
    calls = []

    def issues():
        calls.append(now)
        if rows is None:
            raise TimeoutError
        return rows

    monkeypatch.setattr(roadmap, "_issues", issues)
    assert roadmap.Roadmap(path, offline=True).read() == {"items": None}
    feed = roadmap.Roadmap(path, offline=False)
    first = feed.read()
    assert first["items"][0]["number"] == 9
    rows = [dict(ISSUE, title="Offline maps")]
    assert feed.read() == first
    assert calls == [100]
    now += 900
    updated = feed.read()
    assert updated["items"][0]["title"] == "Offline maps"
    rows = None
    now += 900
    assert feed.read() == updated
    assert roadmap.Roadmap(path, offline=True).read() == updated
    assert calls == [100, 1000, 1900]
    rows = []
    now += 900
    assert feed.read() == {"items": []}
    assert json.loads(path.read_bytes()) == []


@pytest.mark.parametrize(
    "status, data", [(302, b"[]"), (403, b"[]"), (200, b"{}"), (200, b"x" * 2000001)]
)
def test_fixed_origin_no_redirects_and_bounded_response(monkeypatch, status, data):
    class Client:
        def __init__(self, host, timeout):
            assert host == "api.github.com" and timeout <= 10
            self.status = status

        def request(self, method, url, headers):
            assert method == "GET"
            assert url.startswith("/repos/Jason-Vaughan/TangleArk/issues?state=open&labels=")
            assert "Authorization" not in headers

        def getresponse(self):
            return self

        def read(self, size):
            assert size == 2000001
            return data

        def close(self):
            pass

    monkeypatch.setattr(roadmap, "HTTPSConnection", Client)
    with pytest.raises(ValueError):
        roadmap._issues()
