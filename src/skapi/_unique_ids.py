"""
The unique_id -> record_id cache.

It used to gain an entry for every record with a unique_id and lose none, and dropping the ids a
record had before meant walking all of it, for every record posted or deleted: a program that posts
for days became slower with every record. Now

- an index by record_id finds a record's ids at once, whatever the size of the cache;
- the cache takes a small part of the memory that is free, and drops the ids it cached longest ago
  when it has grown past that. Dropping one is always safe: an id that is not cached goes to the
  backend to resolve.

Mirrors skapi-js src/utils/unique_ids.ts.
"""
import os
import sys
import threading
from typing import Dict, Iterable, Optional, Set

MB = 1024 * 1024
MEMORY_PART = 0.01
"""The part of the free memory the cache may take."""
ASSUMED_FREE = 512 * MB
"""Free memory assumed where the system does not tell."""
LEAST_BUDGET = MB // 4
WRITES_PER_CHECK = 1000
"""The free memory is looked at again after this many new ids."""
KEEP = 0.75
"""How much of the budget is kept when ids are dropped, so that it is not done for every new one."""
ENTRY_BYTES = 400
"""The entries of the dicts, the set and the string headers of one id, beside its letters."""


def _linux_free() -> Optional[int]:
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def _container_free() -> Optional[int]:
    """What a container may still take (cgroup v2, then v1)."""
    for limit, used in (
        ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.current"),
        ("/sys/fs/cgroup/memory/memory.limit_in_bytes", "/sys/fs/cgroup/memory/memory.usage_in_bytes"),
    ):
        try:
            with open(limit, encoding="ascii") as a, open(used, encoding="ascii") as b:
                return max(0, int(a.read()) - int(b.read()))
        except (OSError, ValueError):  # not there, or "max": no limit
            continue
    return None


def _windows_free() -> Optional[int]:
    if sys.platform != "win32":
        return None
    try:
        import ctypes

        class Status(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                (name, ctypes.c_ulonglong)
                for name in ("total", "free", "total_page", "free_page", "total_virtual", "free_virtual", "extended")
            ]

        status = Status()
        status.length = ctypes.sizeof(Status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.free)
    except Exception:
        pass
    return None


def _installed_quarter() -> Optional[int]:
    """macOS tells what is installed, not what is free: a quarter of it."""
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 4
    except (AttributeError, OSError, ValueError):
        return None


def available_memory() -> int:
    """An estimate of the memory this program can still take, in bytes."""
    free = _linux_free()
    if free is None:
        free = _windows_free()
    if free is None:
        free = _installed_quarter()
    found = [n for n in (free, _container_free()) if n is not None and n >= 0]
    return min(found) if found else ASSUMED_FREE


def _budget() -> float:
    return max(LEAST_BUDGET, available_memory() * MEMORY_PART)


def _size(unique_id: str, record_id: str) -> int:
    return ENTRY_BYTES + 2 * (len(unique_id) + len(record_id))


class UniqueIdCache:
    """Per scope ("service/owner"): the record_id each unique_id was last seen on."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ids: Dict[str, Dict[str, str]] = {}
        self._of_record: Dict[str, Dict[str, Set[str]]] = {}
        self._bytes: Dict[str, int] = {}
        self._total = 0
        self._writes = 0
        self._budget: Optional[float] = None

    def get(self, scope: str, unique_id) -> Optional[str]:
        with self._lock:
            return self._ids.get(scope, {}).get(unique_id) if isinstance(unique_id, str) else None

    def set(self, scope: str, unique_id: str, record_id: str) -> None:
        with self._lock:
            # taken out first: an id written again is the newest, and goes last when memory is short
            self.remove(scope, unique_id)
            self._ids.setdefault(scope, {})[unique_id] = record_id
            self._of_record.setdefault(scope, {}).setdefault(record_id, set()).add(unique_id)
            # the scope written last is the last to be dropped
            self._bytes[scope] = self._bytes.pop(scope, 0) + _size(unique_id, record_id)
            self._total += _size(unique_id, record_id)
            self._writes += 1
            if self._budget is None or self._writes >= WRITES_PER_CHECK:
                self._writes = 0
                self._budget = _budget()
            if self._total > self._budget:
                self._shrink(self._budget * KEEP)

    def remove(self, scope: str, unique_id) -> None:
        with self._lock:
            ids = self._ids.get(scope)
            record_id = ids.pop(unique_id, None) if ids and isinstance(unique_id, str) else None
            if record_id is None:
                return
            known = self._of_record[scope]
            known[record_id].discard(unique_id)
            if not known[record_id]:
                del known[record_id]
            self._bytes[scope] -= _size(unique_id, record_id)
            self._total -= _size(unique_id, record_id)

    def forget_records(self, scope: str, record_ids: Iterable[str]) -> None:
        """Drops every unique_id that points at one of these records (renamed or deleted)."""
        with self._lock:
            known = self._of_record.get(scope)
            if known:
                for record_id in record_ids:
                    for unique_id in list(known.get(record_id, ())):
                        self.remove(scope, unique_id)

    def clear(self) -> None:
        with self._lock:
            self._ids.clear()
            self._of_record.clear()
            self._bytes.clear()
            self._total = 0

    def __len__(self) -> int:
        with self._lock:
            return sum(len(ids) for ids in self._ids.values())

    def _shrink(self, most: float) -> None:
        """Drops the oldest ids, whole scopes first."""
        scopes = list(self._bytes)
        for scope in scopes[:-1]:
            if self._total <= most:
                return
            self._total -= self._bytes.pop(scope)
            self._ids.pop(scope, None)
            self._of_record.pop(scope, None)
        last = self._ids.get(scopes[-1], {})
        old = []
        left = self._total
        for unique_id, record_id in last.items():
            if left <= most:
                break
            old.append(unique_id)
            left -= _size(unique_id, record_id)
        for unique_id in old:
            self.remove(scopes[-1], unique_id)
