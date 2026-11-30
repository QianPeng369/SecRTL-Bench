import fcntl
import json
from pathlib import Path


class Budget:
    def __init__(self, path: Path, max_attempts=5, total=50):
        if type(max_attempts) != int or type(total) != int or min(max_attempts, total) < 1:
            raise ValueError('Budget limits must be positive integers')
        self.path = path
        self.max_attempts = max_attempts
        self.total = total
        self.counts = self._read()

    def _read(self):
        counts = json.loads(self.path.read_text()) if self.path.exists() else {}
        if (not isinstance(counts, dict) or any(
                not isinstance(stage, str) or type(count) != int or count < 0
                for stage, count in counts.items())):
            raise ValueError('Invalid persisted budget')
        return counts

    def remaining_total(self):
        """Return the currently available case-wide reservation budget."""
        self.counts = self._read()
        return max(0, self.total - sum(self.counts.values()))

    def remaining_stage(self, stage):
        """Return the available reservations for one stage."""
        if not isinstance(stage, str) or not stage:
            raise ValueError('Budget stage must be a nonempty string')
        self.counts = self._read()
        return max(0, self.max_attempts - self.counts.get(stage, 0))

    def consume(self, stage):
        if not isinstance(stage, str) or not stage:
            raise ValueError('Budget stage must be a nonempty string')
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.with_suffix(self.path.suffix + '.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            # Reload under the lock: resumed and concurrent clients share one ledger.
            self.counts = self._read()
            if (self.counts.get(stage, 0) >= self.max_attempts
                    or sum(self.counts.values()) >= self.total):
                raise RuntimeError('budget_exhausted')
            self.counts[stage] = self.counts.get(stage, 0) + 1
            temp = self.path.with_suffix(self.path.suffix + '.tmp')
            temp.write_text(json.dumps(self.counts))
            temp.replace(self.path)

    def refund(self, stage):
        """Refund a reservation that produced no semantic output.

        A provider/transport failure is external and must not consume the
        agent's revision budget.  The refund is bounded by the persisted count.
        """
        if not isinstance(stage, str) or not stage:
            raise ValueError('Budget stage must be a nonempty string')
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.with_suffix(self.path.suffix + '.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.counts = self._read()
            if self.counts.get(stage, 0) > 0:
                self.counts[stage] -= 1
                if self.counts[stage] == 0:
                    self.counts.pop(stage, None)
                temp = self.path.with_suffix(self.path.suffix + '.tmp')
                temp.write_text(json.dumps(self.counts))
                temp.replace(self.path)
