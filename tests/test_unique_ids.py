"""The unique_id -> record_id cache: the answers of the walk it replaces, at any size, within a part
of the free memory. No network.   python3 -m unittest tests.test_unique_ids"""
import os
import random
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "src"))

from skapi import _unique_ids as u  # noqa: E402

MB = 1024 * 1024


def free(n):
    return mock.patch.object(u, "available_memory", lambda: n)


class UniqueIds(unittest.TestCase):
    def test_answers_of_the_walk(self):
        rnd = random.Random(7)
        with free(10**12):
            c, old = u.UniqueIdCache(), {}
            for _ in range(40000):
                scope, uid, rid, what = f"s{rnd.randrange(3)}", f"u{rnd.randrange(40)}", f"r{rnd.randrange(25)}", rnd.randrange(10)
                known = old.setdefault(scope, {})
                if what < 5:
                    c.set(scope, uid, rid)
                    known[uid] = rid
                elif what < 8:
                    rids = {rid, f"r{rnd.randrange(25)}"}
                    c.forget_records(scope, rids)
                    for k in [k for k, v in known.items() if v in rids]:
                        del known[k]
                else:
                    c.remove(scope, uid)
                    known.pop(uid, None)
                self.assertEqual(c.get(scope, uid), known.get(uid))
            for scope, known in old.items():
                self.assertEqual({k: c.get(scope, k) for k in known}, known)
            self.assertEqual(len(c), sum(map(len, old.values())))
            c.clear()
            self.assertEqual((len(c), c._total), (0, 0))

    def test_no_slower_when_large(self):
        with free(10**12):
            c = u.UniqueIdCache()
            for i in range(100000):
                c.set("s", f"src::folder/file {i}", f"record{i}")
            t = time.time()
            for i in range(100):
                c.forget_records("s", (f"new{i}",))
                c.set("s", f"n{i}", f"new{i}")
            self.assertLess(time.time() - t, 0.1)

    def test_within_its_part_of_the_free_memory(self):
        with free(100 * MB):
            c = u.UniqueIdCache()
            c.set("old", "a", "r")
            for i in range(20000):
                c.set("s", f"src::folder/file {i}", f"record{i}")
            self.assertLessEqual(c._total, MB)
            self.assertTrue(1000 < len(c) < 3000, len(c))
            self.assertIsNone(c.get("old", "a"))
            self.assertIsNone(c.get("s", "src::folder/file 0"))
            self.assertEqual(c.get("s", "src::folder/file 19999"), "record19999")

    def test_takes_less_when_memory_runs_out(self):
        c = u.UniqueIdCache()
        with free(10**12):
            for i in range(10000):
                c.set("s", f"f{i}", f"r{i}")
        self.assertEqual(len(c), 10000)
        with free(0):
            for i in range(1000):
                c.set("s", f"g{i}", f"q{i}")
        self.assertTrue(100 < len(c) < 1500, len(c))

    def test_memory_is_estimated(self):
        self.assertGreater(u.available_memory(), 10 * MB)
        with mock.patch.object(u, "_linux_free", lambda: None), mock.patch.object(u, "_container_free", lambda: None):
            self.assertGreater(u.available_memory(), 10 * MB)  # macOS: a quarter of what is installed
            with mock.patch.object(u, "_installed_quarter", lambda: None):
                self.assertEqual(u.available_memory(), 512 * MB)
        with mock.patch.object(u, "_container_free", lambda: 5 * MB):
            self.assertEqual(u.available_memory(), 5 * MB)


if __name__ == "__main__":
    unittest.main()
