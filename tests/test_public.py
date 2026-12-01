"""Public contract tests for the GOOSE subscriber."""

from __future__ import annotations

import pytest

from gooseguard import (
    GooseError,
    PolicyError,
    encode_summary,
    ingest,
    new_subscriber,
    parse_frame,
    parse_policy,
    run_stream,
)

POLICY = parse_policy(
    """
allow_appid 0x0001
conf_rev 7
"""
)


def frame(st_num, sq_num, data="a"):
    return "0x0001 IED1/LLN0$GO$gcb 7 100 %d %d 0 0 %s" % (st_num, sq_num, data)


def test_frame_fields_and_canonical_encoding() -> None:
    parsed = parse_frame("0x0001 IED1/LLN0$GO$gcb 7 100 1 0 0 0 a,b")
    assert (parsed.appid, parsed.gocb, parsed.conf_rev, parsed.ttl) == (
        1,
        "IED1/LLN0$GO$gcb",
        7,
        100,
    )
    assert (parsed.st_num, parsed.sq_num, parsed.test, parsed.nds, parsed.data) == (
        1,
        0,
        False,
        False,
        ("a", "b"),
    )
    for bad in (
        "0x00af IED1/LLN0$GO$gcb 7 100 1 0 0 0 a",
        "0x0001 IED1/LLN0$GO$gcb 7 100 1 0 0 0 b,a",
        "0x0001 IED1/LLN0$GO$gcb 7 100 1 0 0 0 a,a",
        "0x0001 IED1/LLN0$GO$gcb 07 100 1 0 0 0 a",
        "0x0001 IED1/LLN0$GO$gcb 7 100 1 0 0 0",
    ):
        with pytest.raises(GooseError):
            parse_frame(bad)
    with pytest.raises(PolicyError):
        parse_policy("conf_rev 7")


def test_first_frame_and_retransmission_rules() -> None:
    state = new_subscriber()
    first = ingest(state, parse_frame(frame(1, 1)), 0, POLICY)
    good = ingest(state, parse_frame(frame(1, 0)), 0, POLICY)
    duplicate = ingest(state, parse_frame(frame(1, 0)), 0, POLICY)
    following = ingest(state, parse_frame(frame(1, 1)), 10, POLICY)
    jumped = ingest(state, parse_frame(frame(2, 2)), 20, POLICY)
    fresh = ingest(state, parse_frame(frame(2, 0)), 30, POLICY)
    assert (first.action, good.action, duplicate.action) == (
        "reject",
        "accept",
        "stale",
    )
    assert (following.action, jumped.action, fresh.action) == (
        "accept",
        "reject",
        "accept",
    )
    assert (state.st_num, state.sq_num) == (2, 0)


def test_publisher_policy_gates_test_nds_and_confrev() -> None:
    policy = parse_policy(
        """
allow_appid 0x0001 0x0002
conf_rev 7
test_mode 0
max_data 4
"""
    )
    frames = [
        "0x0003 IED1/LLN0$GO$gcb 7 100 1 0 0 0 a",
        "0x0001 IED1/LLN0$GO$gcb 8 100 1 0 0 0 a",
        "0x0001 IED1/LLN0$GO$gcb 7 100 1 0 1 0 a",
        "0x0001 IED1/LLN0$GO$gcb 7 100 1 0 0 1 a",
        "0x0001 IED1/LLN0$GO$gcb 7 100 1 0 0 0 a,b,c,d,e",
    ]
    report = run_stream(frames, [0] * 5, policy)
    assert [event.action for event in report.events] == ["reject"] * 5
    assert (report.accepted, report.rejected) == (0, 5)


def test_supervision_deadline_marks_retransmissions_stale() -> None:
    frames = [frame(1, 0), frame(1, 1), frame(1, 2), frame(2, 0)]
    report = run_stream(frames, [0, 50, 151, 151], POLICY)
    assert [event.action for event in report.events] == [
        "accept",
        "accept",
        "stale",
        "accept",
    ]
    assert report.verdict == "synchronized"


def test_rejected_frame_does_not_change_state_and_counters() -> None:
    frames = [
        frame(1, 0),
        "0x0002 IED1/LLN0$GO$gcb 7 100 5 0 0 0 a",
        frame(2, 0),
        frame(2, 0),
        frame(1, 0),
    ]
    report = run_stream(frames, [0] * 5, POLICY)
    assert [event.action for event in report.events] == [
        "accept",
        "reject",
        "accept",
        "stale",
        "stale",
    ]
    assert (report.st_num, report.sq_num) == (2, 0)
    assert (
        encode_summary(report)
        == "verdict=synchronized st=2 sq=0 accepted=2 rejected=1 stale=2"
    )