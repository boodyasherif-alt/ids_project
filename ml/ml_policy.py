import time
from collections import defaultdict, deque

CONF_HIGH = 0.60   # one flow at this confidence is enough
CONF_LOW = 0.40    # weaker evidence: needs a repeated pattern
AGG_COUNT = 10     # at least 10 weak flows...
AGG_WINDOW = 60    # ...from the same source with the same label within 60 seconds


class AlertPolicy:
    def __init__(self):
        self.buf = defaultdict(deque)   # (src, label) -> timestamps of weak flows
        self.active = {}                # (src, label) -> last time the pattern was confirmed

    def decide(self, ts, src, label, conf):
        """Return how many alerts this flow should raise (0 = none)."""
        if label == "BENIGN" or conf < CONF_LOW:
            return 0
        if conf >= CONF_HIGH:
            return 1
        key = (src, label)
        last = self.active.get(key)
        if last is not None and ts - last <= AGG_WINDOW:   # pattern already confirmed
            self.active[key] = ts
            return 1
        q = self.buf[key]
        q.append(ts)
        while q and ts - q[0] > AGG_WINDOW:
            q.popleft()
        if len(q) >= AGG_COUNT:
            self.active[key] = ts
            n = len(q)                  # count the buffered weak flows too
            q.clear()
            return n
        return 0
