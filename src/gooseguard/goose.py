"""GOOSE subscriber supervision and acceptance policy.

One publisher stream is handled through four stages: frame parsing, publisher
policy, subscriber state transition, and event rendering.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

APPID = re.compile(r"0x[0-9A-F]{4}\Z")
GOCB = re.compile(r"[A-Za-z0-9]+/LLN0\$GO\$[A-Za-z0-9]+\Z")
ENTRY = re.compile(r"[A-Za-z][A-Za-z0-9_]*\Z")
DECIMAL = re.compile(r"(0|[1-9][0-9]*)\Z")


class GooseError(ValueError):
    """Raised when a frame or a session cannot be handled."""


class PolicyError(ValueError):
    """Raised when the subscriber policy document is malformed."""


@dataclass(frozen=True)
class Frame:
    appid: int
    gocb: str
    conf_rev: int
    ttl: int
    st_num: int
    sq_num: int
    test: bool
    nds: bool
    data: tuple


@dataclass(frozen=True)
class Event:
    appid: int
    st_num: int
    sq_num: int
    action: str
    reason: str = ""


@dataclass
class Subscriber:
    st_num: int = 0
    sq_num: int = -1
    dataset: tuple = ()
    deadline: int = 0
    started: bool = False
    accepted: int = 0
    rejected: int = 0
    stale: int = 0


@dataclass(frozen=True)
class Policy:
    allow_appid: frozenset
    conf_rev: object = None
    test_mode: bool = False
    max_data: int = 16


@dataclass(frozen=True)
class Report:
    events: tuple
    accepted: int
    rejected: int
    stale: int
    st_num: int
    sq_num: int
    verdict: str


def parse_frame(text):
    """Parse one canonical nine field GOOSE frame."""
    if not isinstance(text, str):
        raise GooseError("frame must be text")
    parts = text.split()
    if len(parts) != 9:
        raise GooseError("a frame carries nine fields")
    (appid_text, gocb, conf_text, ttl_text, st_text, sq_text,
     test_text, nds_text, data_text) = parts
    if not APPID.match(appid_text):
        raise GooseError("appid must be 0x and four uppercase hex digits")
    if not GOCB.match(gocb):
        raise GooseError("gocb reference is malformed")
    numbers = []
    for label, raw in (
        ("confRev", conf_text),
        ("timeAllowedToLive", ttl_text),
        ("stNum", st_text),
        ("sqNum", sq_text),
    ):
        if not DECIMAL.match(raw):
            raise GooseError("%s must be a canonical decimal" % label)
        numbers.append(int(raw))
    conf_rev, ttl, st_num, sq_num = numbers
    if not 1 <= ttl <= 60000:
        raise GooseError("timeAllowedToLive is out of range")
    if st_num < 1:
        raise GooseError("stNum must be positive")
    if test_text not in ("0", "1") or nds_text not in ("0", "1"):
        raise GooseError("test and nds are zero or one")
    entries = data_text.split(",")
    if not 1 <= len(entries) <= 16:
        raise GooseError("the dataset holds one to sixteen entries")
    for entry in entries:
        if not ENTRY.match(entry):
            raise GooseError("dataset entry is malformed")
    if len(set(entries)) != len(entries):
        raise GooseError("dataset entries must be unique")
    if entries != sorted(entries):
        raise GooseError("dataset entries must be ordered")
    return Frame(
        appid=int(appid_text[2:], 16),
        gocb=gocb,
        conf_rev=conf_rev,
        ttl=ttl,
        st_num=st_num,
        sq_num=sq_num,
        test=test_text == "1",
        nds=nds_text == "1",
        data=tuple(entries),
    )


def parse_policy(text):
    """Parse the subscriber policy document."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    allow = None
    conf = None
    test_mode = None
    max_data = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword, values = parts[0], parts[1:]
        if keyword == "allow_appid":
            if allow is not None:
                raise PolicyError("duplicate allow_appid line")
            if not values:
                raise PolicyError("allow_appid needs at least one appid")
            appids = set()
            for value in values:
                if not APPID.match(value):
                    raise PolicyError("appid must be 0x and four uppercase hex digits")
                appids.add(int(value[2:], 16))
            allow = frozenset(appids)
            continue
        if keyword not in ("conf_rev", "test_mode", "max_data"):
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if len(values) != 1:
            raise PolicyError("%s takes one value" % keyword)
        if not DECIMAL.match(values[0]):
            raise PolicyError("%s must be a canonical decimal" % keyword)
        number = int(values[0])
        if keyword == "conf_rev":
            if conf is not None:
                raise PolicyError("duplicate conf_rev line")
            if number < 1:
                raise PolicyError("conf_rev must be positive")
            conf = number
        elif keyword == "test_mode":
            if test_mode is not None:
                raise PolicyError("duplicate test_mode line")
            if number not in (0, 1):
                raise PolicyError("test_mode is zero or one")
            test_mode = bool(number)
        else:
            if max_data is not None:
                raise PolicyError("duplicate max_data line")
            if not 1 <= number <= 16:
                raise PolicyError("max_data is out of range")
            max_data = number
    if allow is None:
        raise PolicyError("policy needs an allow_appid line")
    return Policy(
        allow_appid=allow,
        conf_rev=conf,
        test_mode=False if test_mode is None else test_mode,
        max_data=16 if max_data is None else max_data,
    )


def new_subscriber():
    """Return a fresh subscriber state."""
    return Subscriber()


def _accept(state, frame, now_ms):
    state.st_num = frame.st_num
    state.sq_num = frame.sq_num
    state.dataset = frame.data
    state.deadline = now_ms + frame.ttl
    state.started = True
    state.accepted += 1


def _reject(state, frame, reason):
    state.rejected += 1
    return Event(
        appid=frame.appid, st_num=frame.st_num, sq_num=frame.sq_num,
        action="reject", reason=reason,
    )


def _stale(state, frame, reason):
    state.stale += 1
    return Event(
        appid=frame.appid, st_num=frame.st_num, sq_num=frame.sq_num,
        action="stale", reason=reason,
    )


def ingest(state, frame, now_ms, policy):
    """Feed one parsed frame to one subscriber at the given arrival time."""
    if not isinstance(state, Subscriber):
        raise GooseError("ingest needs a subscriber state")
    if not isinstance(policy, Policy):
        raise GooseError("ingest needs a policy")
    if not isinstance(now_ms, int) or now_ms < 0:
        raise GooseError("arrival time must be a non negative integer")
    if frame.appid not in policy.allow_appid:
        return _reject(state, frame, "appid is not allowed")
    if policy.conf_rev is not None and frame.conf_rev != policy.conf_rev:
        return _reject(state, frame, "configuration revision mismatch")
    if frame.test and not policy.test_mode:
        return _reject(state, frame, "test frame is not accepted")
    if frame.nds and not policy.test_mode:
        return _reject(state, frame, "commissioning frame is not accepted")
    if len(frame.data) > policy.max_data:
        return _reject(state, frame, "dataset exceeds the policy limit")
    expired = state.started and now_ms > state.deadline
    if not state.started:
        if frame.sq_num != 0:
            return _reject(state, frame, "the first frame must carry sqNum zero")
        _accept(state, frame, now_ms)
        return Event(
            appid=frame.appid, st_num=frame.st_num, sq_num=frame.sq_num,
            action="accept", reason="initial state",
        )
    if frame.st_num > state.st_num:
        if frame.sq_num != 0:
            return _reject(state, frame, "a new state must reset sqNum to zero")
        _accept(state, frame, now_ms)
        return Event(
            appid=frame.appid, st_num=frame.st_num, sq_num=frame.sq_num,
            action="accept", reason="new state",
        )
    if frame.st_num == state.st_num:
        if frame.data != state.dataset:
            return _reject(state, frame, "the dataset changed without a state change")
        if expired:
            return _stale(state, frame, "the stream expired before this retransmission")
        if frame.sq_num > state.sq_num:
            _accept(state, frame, now_ms)
            return Event(
                appid=frame.appid, st_num=frame.st_num, sq_num=frame.sq_num,
                action="accept", reason="retransmission",
            )
        return _stale(state, frame, "duplicate or older sqNum")
    return _stale(state, frame, "state number went backwards")


def run_stream(frames, times, policy):
    """Run a whole stream with monotonic arrival times."""
    policy_doc = policy if isinstance(policy, Policy) else parse_policy(policy)
    if not isinstance(times, (list, tuple)) or len(times) != len(frames):
        raise GooseError("one arrival time per frame is required")
    state = new_subscriber()
    events = []
    previous = -1
    for raw, now_ms in zip(frames, times):
        frame = raw if isinstance(raw, Frame) else parse_frame(raw)
        if now_ms < previous:
            raise GooseError("arrival times must not decrease")
        previous = now_ms
        events.append(ingest(state, frame, now_ms, policy_doc))
    if not state.started:
        verdict = "idle"
    elif previous > state.deadline:
        verdict = "expired"
    else:
        verdict = "synchronized"
    return Report(
        events=tuple(events),
        accepted=state.accepted,
        rejected=state.rejected,
        stale=state.stale,
        st_num=state.st_num,
        sq_num=state.sq_num,
        verdict=verdict,
    )


def encode_summary(report):
    """Render the subscriber summary as one stable line."""
    return "verdict=%s st=%d sq=%d accepted=%d rejected=%d stale=%d" % (
        report.verdict,
        report.st_num,
        report.sq_num,
        report.accepted,
        report.rejected,
        report.stale,
    )


def format_events(report):
    """Render each subscriber event as one line."""
    return "\n".join(
        "appid=0x%04X st=%d sq=%d action=%s reason=%s"
        % (event.appid, event.st_num, event.sq_num, event.action, event.reason)
        for event in report.events
    )


__all__ = [
    "Event",
    "Frame",
    "GooseError",
    "Policy",
    "PolicyError",
    "Report",
    "Subscriber",
    "encode_summary",
    "format_events",
    "ingest",
    "new_subscriber",
    "parse_frame",
    "parse_policy",
    "run_stream",
]