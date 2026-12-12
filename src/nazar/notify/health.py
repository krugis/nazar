"""Health state tracking: notify on confirmed changes, repeat while down (LLD 11)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from nazar.core.clock import Clock
from nazar.core.log import get_logger
from nazar.notify.base import Notifier
from nazar.notify.messages import HealthNote

log = get_logger(__name__)

State = Literal["up", "down", "warning"]
REPEAT_EVERY = timedelta(minutes=15)
CONFIRM_AFTER = 3
"""Consecutive bad checks before a problem is reported. The daemon checks every minute, so a
component must be failing for about three minutes. Found live: a host under memory pressure
answered health checks slowly now and then, and reporting every blip sent 220 alerts a day."""


@dataclass
class _Entry:
    observed: State
    """The latest check result."""
    streak: int
    """How many checks in a row returned ``observed``."""
    reported: State
    """What the operator was last told (``up`` until a problem is confirmed)."""
    detail: str
    sent_at: datetime | None


class HealthMonitor:
    def __init__(self, clock: Clock, notifier: Notifier) -> None:
        self._clock = clock
        self._notifier = notifier
        self._state: dict[str, _Entry] = {}

    def snapshot(self) -> dict[str, str]:
        """The latest observed state of each component."""
        return {k: v.observed for k, v in self._state.items()}

    async def update(
        self,
        component: str,
        state: State,
        detail: str = "",
        *,
        confirm_after: int = CONFIRM_AFTER,
    ) -> None:
        """Record one check result.

        A problem (``down`` or ``warning``) is reported once it has been seen ``confirm_after``
        times in a row, and repeated every 15 minutes while it lasts. Recovery is reported only
        after a problem was reported; a short blip that recovers in time stays silent.
        """
        now = self._clock.now()
        prev = self._state.get(component)
        if prev is None:
            prev = _Entry(observed="up", streak=0, reported="up", detail="", sent_at=None)
        streak = prev.streak + 1 if prev.observed == state else 1
        entry = _Entry(state, streak, prev.reported, detail, prev.sent_at)

        send = False
        if state == "up":
            send = prev.reported != "up"
            entry.reported = "up"
        elif streak >= confirm_after:
            if prev.reported != state:
                send = True
            elif prev.sent_at is None or now - prev.sent_at >= REPEAT_EVERY:
                send = True  # still failing: remind
            entry.reported = state

        if send:
            await self._notifier.send(HealthNote(component=component, state=state, detail=detail))
            entry.sent_at = now
            log.info("health_changed", component=component, state=state, detail=detail)
        self._state[component] = entry
