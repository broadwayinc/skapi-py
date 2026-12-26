"""Lists read page by page with fetchMore while the same query is started over: no page is lost,
repeated or read for ever. The server is a stub, no network.   python3 -m unittest tests.test_paging"""
import json
import os
import sys
import threading
import unittest

sys.path.insert(0, os.environ.get("SRC") or os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "src"))

from skapi._http import Requester  # noqa: E402

PAGES = 5
WHOLE = [f"item{i}" for i in range(PAGES)]


class Stub(Requester):
    hold = None  # an Event the next answer for page `hold_at` waits for
    hold_at = 1

    def _send(self, url, method, headers, payload, raw=False):
        p = (json.loads(payload).get("startKey") or {}).get("p", 0)
        if json.loads(payload).get("post"):
            return {"record_id": "r"}
        hold, self.hold = (self.hold, None) if p == self.hold_at and self.hold else (None, self.hold)
        if hold:
            self.waiting.set()
            hold.wait(5)
        return {"list": [f"item{p}"], "startKey": {"p": p + 1} if p + 1 < PAGES else "end", "endOfList": p + 1 >= PAGES}


class Paging(unittest.TestCase):
    def setUp(self):
        self.r = Stub("s", "o", "test")
        self.r._admin, self.r._record = {}, {}

    def page(self, more):
        return self.r.request("https://stub.test/list", {"id": 1}, fetch_options={"limit": 1, "fetchMore": more})

    def to_end(self, before_page=lambda i: None):
        got = []
        for i in range(20):
            before_page(i)
            res = self.page(i > 0)
            got += res["list"]
            if res["endOfList"]:
                return got
        self.fail(f"never ended: {got}")

    def test_every_page_once(self):
        self.assertEqual(self.to_end(), WHOLE)

    def test_started_over_while_a_page_was_on_its_way(self):
        for answers_at in range(4):
            self.page(False)
            self.r.hold, self.r.waiting = threading.Event(), threading.Event()
            hold = self.r.hold
            old = threading.Thread(target=self.page, args=(True,))
            old.start()
            self.r.waiting.wait(5)

            def late(i):
                if i == answers_at:
                    hold.set()
                    old.join()
            self.assertEqual(self.to_end(late), WHOLE, answers_at)

    def test_asked_for_again_before_its_first_page_came(self):
        self.r.hold_at, self.r.hold, self.r.waiting = 0, threading.Event(), threading.Event()
        hold = self.r.hold
        other = threading.Thread(target=self.page, args=(False,))
        other.start()
        self.r.waiting.wait(5)
        got = self.page(False)["list"] + self.page(True)["list"]
        hold.set()
        other.join()
        self.assertEqual(got, WHOLE[:2])

    def test_a_call_that_is_no_list_keeps_nothing(self):
        for i in range(20):
            self.r.request("https://stub.test/list", {"post": i + 1})
        self.assertEqual(sum(map(len, self.r._start_key_history.values())), 0)


if __name__ == "__main__":
    unittest.main()
