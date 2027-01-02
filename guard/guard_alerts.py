"""The rules for alerts: which event opens one, which does not and why, and when an alert comes back.

No window code here, so every rule can be tested. The window thread is the only one that uses an AlertCenter.

- Every event that needs attention opens an alert at once. Open alerts never wait behind each other.
- The same thing happening again while its alert is open joins that alert.
- "Allow this time" for an address is quiet for at least an hour, and after that until the program is closed.
- "Later" (closing the alert) brings it back after ten minutes if it is still going on.
- People connecting, screen sharing, links, downloads and startup entries always open a new alert.
"""

from __future__ import annotations

import time

from guard_core import Event, first_start

ALLOW_SECONDS = 3600
LATER_SECONDS = 600


def key_of(event: Event) -> str:
    """Events with the same key are about the same thing."""
    if event.kind == "address":
        return f"ip {event.ip}" if event.level == "danger" else f"program {event.path or event.program}".lower()
    if event.kind in ("remote", "rdp", "share", "screen"):
        return f"{event.kind} {event.live} {event.tool} {event.path or event.ip}".lower()
    return "test" if event.kind == "test" else event.event_id


def urgency(event: Event) -> int:
    """0 comes first: somebody may be looking at this screen right now. 1: a browser waits for the answer."""
    if event.kind in ("rdp", "share", "screen") or event.live:
        return 0
    return 1 if event.kind == "link" else 2 if event.level == "danger" else 3


def clock_time(moment: float) -> str:
    return time.strftime("%H:%M", time.localtime(moment))


class AlertCenter:
    def __init__(self, started=first_start, now=time.time):
        self.started, self.now = started, now
        self.open: list[Event] = []
        self.aside: dict[str, tuple[Event, float]] = {}  # key -> (event, when it comes back)
        self.allowed: dict[str, float] = {}  # key -> when "Allow this time" was chosen
        self.more: dict[str, set[str]] = {}  # event id -> further addresses of the same program

    def clear(self):
        for part in (self.open, self.aside, self.allowed, self.more):
            part.clear()

    def waiting(self) -> int:
        return len(self.open) + len(self.aside)

    def _insert(self, event: Event):
        self.open.append(event)
        self.open.sort(key=urgency)  # keeps the order of equally urgent ones

    def offer(self, event: Event) -> str:
        """'' when this opened an alert, otherwise the reason why not (shown in the Connections list)."""
        key = key_of(event)
        same = next((e for e in self.open if key_of(e) == key), None)
        if same is not None:
            if event.ip and event.ip != same.ip:
                self.more.setdefault(same.event_id, set()).add(event.ip)
            if event.live:
                same.reasons = event.reasons  # the newest visitor
            return "Part of the open alert"
        if key in self.aside:
            if event.kind != "address":  # a new session or a new sharing, not the one that was put aside
                self.aside.pop(key)
            else:
                return f"Put aside until {clock_time(self.aside[key][1])}"
        if event.kind == "address" and key in self.allowed:
            answered = self.allowed[key]
            if self.now() - answered < ALLOW_SECONDS:
                return f"You allowed it at {clock_time(answered)}"
            if self.started(event.program, event.path) < answered:
                return "You allowed it until the program closes"
            del self.allowed[key]
        self._insert(event)
        return ""

    def answer(self, event: Event, choice: str):
        """`choice` is "later", "allowed" or anything else that ends the matter."""
        key = key_of(event)
        self.open = [e for e in self.open if e is not event]
        self.aside.pop(key, None)
        if choice == "later":
            self.aside[key] = (event, self.now() + LATER_SECONDS)
            return
        self.more.pop(event.event_id, None)
        if choice == "allowed" and event.kind == "address":
            self.allowed[key] = self.now()

    def reopen(self, event_id: str) -> bool:
        """The user wants to see one again that was put aside."""
        for key, (event, _due) in list(self.aside.items()):
            if event.event_id == event_id:
                del self.aside[key]
                self._insert(event)
        return any(e.event_id == event_id for e in self.open)

    def reopen_all(self):
        for event, _due in list(self.aside.values()):
            self.reopen(event.event_id)

    def due(self, still) -> list[Event]:
        """Bring back what was put aside long enough ago. Returns the events that ended by themselves in the meantime."""
        over = []
        for key, (event, due) in list(self.aside.items()):
            if self.now() >= due:
                del self.aside[key]
                if still(event):
                    self._insert(event)
                else:
                    self.more.pop(event.event_id, None)
                    over.append(event)
        return over
