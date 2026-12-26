import threading
from collections import defaultdict


class WorkerState:
    """State shared by the event loop's tasks and the two worker threads."""

    def __init__(self) -> None:
        self.pending: dict[str, list] = defaultdict(list)
        self.counts: dict[str, int] = {}
        self.tasks: set = set()
        self.lock = threading.Lock()

    def record(self, batch_id: str, payload: dict) -> None:
        # Only the event loop's tasks call this, and nothing awaits between the read and the write.
        self.pending[batch_id].append(payload)

    def bump(self, name: str) -> None:
        # Called from the uploader thread.
        self.counts[name] = self.counts.get(name, 0) + 1

    def bump_locked(self, name: str) -> None:
        # Called from the parser thread.
        with self.lock:
            self.counts[name] = self.counts.get(name, 0) + 1


STATE = WorkerState()
