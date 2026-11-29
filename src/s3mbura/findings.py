"""The FindingBus: a tiny streaming pub/sub for Findings.

Checks call ``bus.emit(finding)`` the moment they discover something. Reporters
(console, JSON, ...) subscribe and react immediately, so a long scan prints
results as they happen instead of only at the end. This streaming shape is what
lets the tool handle buckets with millions of objects without buffering
everything in memory.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Iterator

from .models import Finding, Severity

Subscriber = Callable[[Finding], None]


class FindingBus:
    """Central hub every check emits to and every reporter listens on.

    ``emit`` is guarded by a lock so checks that fan out across threads
    (Phase 8 concurrency) can record findings and print to the console without
    interleaving or racing on the list.
    """

    def __init__(self) -> None:
        self._subscribers: list[Subscriber] = []
        self._findings: list[Finding] = []
        self._lock = threading.Lock()

    def subscribe(self, callback: Subscriber) -> None:
        """Register a reporter to be called for every future finding."""
        self._subscribers.append(callback)

    def emit(self, finding: Finding) -> None:
        """Record a finding and notify all subscribers synchronously."""
        with self._lock:
            self._findings.append(finding)
            for callback in self._subscribers:
                callback(finding)

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    def max_severity(self) -> Severity | None:
        if not self._findings:
            return None
        return max((f.severity for f in self._findings), key=lambda s: s.rank)

    def __iter__(self) -> Iterator[Finding]:
        return iter(self._findings)

    def __len__(self) -> int:
        return len(self._findings)
