from dataclasses import replace

import pytest

from examples.fake_network import SPECS, FakeController
from guardrails import ActionError, ActionGuard

MAC = "00:00:5e:00:53:01"
SESSION = "operator-session"


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def env():
    ctl, clock = FakeController(), Clock()
    return ctl, clock, ActionGuard(SPECS, ctl, dedupe_seconds=60, clock=clock)


# --- 잘못된 요청은 장비에 닿기 전에 막힌다 --------------------------------------

@pytest.mark.parametrize(
    "action, params, code",
    [
        ("delete_all_config", {"mac": MAC}, "NOT_ALLOWED"),
        ("port_shutdown", {"mac": "00:00:5e:00:53", "port": "1/0/3"}, "BAD_MAC"),
        ("port_shutdown", {"mac": MAC}, "MISSING_PARAM"),
        ("port_shutdown", {"mac": MAC, "port": "1/0/3", "force": True}, "UNKNOWN_PARAM"),
        ("rate_limit", {"mac": MAC, "port": "1/0/3", "kbps": "512"}, "BAD_TYPE"),
        ("rate_limit", {"mac": MAC, "port": "1/0/3", "kbps": 10}, "OUT_OF_RANGE"),
        ("port_shutdown", {"mac": "00:00:5e:00:53:99", "port": "1/0/3"}, "NO_DEVICE"),
        ("port_shutdown", {"mac": MAC, "port": "9/9/9"}, "NO_PORT"),
    ],
)
def test_rejected_before_device(env, action, params, code):
    ctl, _, guard = env
    with pytest.raises(ActionError) as e:
        guard.dry_run(action, params)
    assert e.value.code == code
    assert ctl.calls == []


def test_port_name_is_resolved_to_id_once(env):
    _, _, guard = env
    plan = guard.dry_run("port_shutdown", {"mac": MAC.upper(), "port": "1/0/3"})
    assert plan.params == {"mac": MAC, "port": "3"}


# --- 승인은 계획 · 세션 · 내용에 묶인다 -----------------------------------------

def test_happy_path(env):
    ctl, _, guard = env
    plan = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/3"})
    result = guard.execute(plan, guard.approve(plan, SESSION), SESSION)
    assert result.ok and result.after["ports"]["3"]["admin"] == "down"
    assert ctl.calls == [(MAC, "port_shutdown", {"mac": MAC, "port": "3"})]


def test_tampered_plan_is_refused(env):
    ctl, _, guard = env
    plan = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/3"})
    approval = guard.approve(plan, SESSION)
    tampered = replace(plan, params={"mac": MAC, "port": "1"})
    with pytest.raises(ActionError, match="modified"):
        guard.execute(tampered, approval, SESSION)
    assert ctl.calls == []


def test_approval_from_other_session_is_refused(env):
    _, _, guard = env
    plan = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/3"})
    with pytest.raises(ActionError) as e:
        guard.execute(plan, guard.approve(plan, "someone-else"), SESSION)
    assert e.value.code == "APPROVAL_MISMATCH"


def test_approval_for_other_plan_is_refused(env):
    _, _, guard = env
    p1 = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/3"})
    p2 = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/1"})
    with pytest.raises(ActionError):
        guard.execute(p2, guard.approve(p1, SESSION), SESSION)


# --- 실행 직전 확인 · 중복 차단 -------------------------------------------------

def test_device_removed_after_dry_run(env):
    ctl, _, guard = env
    plan = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/3"})
    approval = guard.approve(plan, SESSION)
    del ctl.devices[MAC]
    with pytest.raises(ActionError) as e:
        guard.execute(plan, approval, SESSION)
    assert e.value.code == "NO_DEVICE"


def test_duplicate_within_window_then_allowed_after(env):
    _, clock, guard = env
    plan = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/3"})
    approval = guard.approve(plan, SESSION)
    guard.execute(plan, approval, SESSION)
    clock.now = 30
    with pytest.raises(ActionError) as e:
        guard.execute(plan, approval, SESSION)
    assert e.value.code == "DUPLICATE"
    clock.now = 61
    assert guard.execute(plan, approval, SESSION).ok


# --- 재조회 불일치면 실행 전 상태로 되돌린다 -------------------------------------

def test_post_check_failure_rolls_back(env):
    ctl, _, guard = env
    plan = guard.dry_run("rate_limit", {"mac": MAC, "port": "1/0/1", "kbps": 512})
    ctl.ignore_next_apply = True
    result = guard.execute(plan, guard.approve(plan, SESSION), SESSION)
    assert not result.ok and result.rolled_back
    assert ctl.calls[-1] == (MAC, "rate_limit", {"port": "1", "kbps": None})
    assert result.after["ports"]["1"]["rate_kbps"] is None


def test_explicit_rollback_restores_previous_state(env):
    ctl, _, guard = env
    plan = guard.dry_run("port_shutdown", {"mac": MAC, "port": "1/0/3"})
    result = guard.execute(plan, guard.approve(plan, SESSION), SESSION)
    guard.rollback(result)
    assert ctl.devices[MAC]["ports"]["3"]["admin"] == "up"
