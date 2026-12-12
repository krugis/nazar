from __future__ import annotations

from nazar.core.clock import FrozenClock
from nazar.notify import HealthMonitor, HealthNote, Note
from nazar.notify.health import CONFIRM_AFTER


class _Collect:
    name = "collect"

    def __init__(self) -> None:
        self.sent: list[HealthNote] = []

    async def send(self, note: Note) -> str | None:
        assert isinstance(note, HealthNote)
        self.sent.append(note)
        return None


async def _checks(mon: HealthMonitor, clock: FrozenClock, *states: str) -> None:
    for state in states:
        await mon.update("lapi", state)  # type: ignore[arg-type]
        clock.advance(minutes=1)


async def test_short_blips_stay_silent(clock: FrozenClock) -> None:
    out = _Collect()
    mon = HealthMonitor(clock, out)
    # the pattern seen live: a check fails now and then under memory pressure
    await _checks(mon, clock, "up", "down", "up", "down", "down", "up", "down", "up")
    assert out.sent == []


async def test_confirmed_outage_then_recovery(clock: FrozenClock) -> None:
    out = _Collect()
    mon = HealthMonitor(clock, out)
    await _checks(mon, clock, *["down"] * CONFIRM_AFTER)
    assert [n.state for n in out.sent] == ["down"]
    await _checks(mon, clock, "down")  # still down, no repeat yet
    await _checks(mon, clock, "up")  # recovery after a reported outage is reported
    assert [n.state for n in out.sent] == ["down", "up"]
    await _checks(mon, clock, "up", "up")
    assert len(out.sent) == 2


async def test_long_outage_repeats_every_15_minutes(clock: FrozenClock) -> None:
    out = _Collect()
    mon = HealthMonitor(clock, out)
    await _checks(mon, clock, *["down"] * (CONFIRM_AFTER + 16))
    assert [n.state for n in out.sent] == ["down", "down"]


async def test_event_style_warning_is_immediate(clock: FrozenClock) -> None:
    out = _Collect()
    mon = HealthMonitor(clock, out)
    await mon.update("volume", "warning", "budget reached", confirm_after=1)
    assert [(n.component, n.state) for n in out.sent] == [("volume", "warning")]
    await mon.update("volume", "up")
    assert [n.state for n in out.sent] == ["warning", "up"]
    assert mon.snapshot() == {"volume": "up"}
