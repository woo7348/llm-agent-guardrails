"""처음부터 끝까지 한 번 돌려 보는 시연.

    python -m examples.demo
"""

from __future__ import annotations

import asyncio
import json

from guardrails import ActionError, ActionGuard, Egress, find_leaks, gather_with_budget, passthrough, pick, sanitize
from examples.fake_network import SPECS, FakeController


def show(title: str, obj: object) -> None:
    print(f"\n## {title}")
    print(obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, indent=2))


def demo_egress() -> None:
    egress = Egress({"devices": pick("name", "mac", "status"), "device_detail": passthrough})
    wireless = {"ssid": "example-5g", "security": {"akm": "PSK", "wpa_psk": "plain-text-key"}}
    show("상세 조회도 비밀값은 가려진다", egress.to_llm("device_detail", {"name": "ap-01", **wireless}))
    show("허용 목록이 없는 새 자원은 요약만", egress.to_llm("wireless_profiles", wireless))


def demo_actions() -> None:
    ctl = FakeController()
    guard = ActionGuard(SPECS, ctl)

    for bad in [
        ("delete_all_config", {"mac": "00:00:5e:00:53:01"}),
        ("port_shutdown", {"mac": "00:00:5e:00:53", "port": "1/0/3"}),
        ("rate_limit", {"mac": "00:00:5e:00:53:01", "port": "1/0/3", "kbps": 10}),
        ("port_shutdown", {"mac": "00:00:5e:00:53:99", "port": "1/0/3"}),
    ]:
        try:
            guard.dry_run(*bad)
        except ActionError as e:
            print(f"차단  {bad[0]:<18} → {e.code}: {e.message}")

    plan = guard.dry_run("port_shutdown", {"mac": "00:00:5E:00:53:01", "port": "1/0/3"})
    show("드라이런: 실제로 보낼 내용 (포트 이름 → ID 변환 포함)", {"action": plan.action, "params": plan.params})
    approval = guard.approve(plan, session_id="operator-session")
    result = guard.execute(plan, approval, session_id="operator-session")
    show("실행 결과", {"ok": result.ok, "port_3_after": result.after["ports"]["3"]})

    plan2 = guard.dry_run("rate_limit", {"mac": "00:00:5e:00:53:01", "port": "1/0/1", "kbps": 512})
    ctl.ignore_next_apply = True  # 장비가 반영하지 않은 상황
    r2 = guard.execute(plan2, guard.approve(plan2, "operator-session"), "operator-session")
    show("재조회 불일치 → 자동 롤백", {"ok": r2.ok, "rolled_back": r2.rolled_back, "detail": r2.detail})


async def demo_timeouts() -> None:
    async def device_facts():
        await asyncio.sleep(0.05)
        return {"cpu": 93}

    async def knowledge_search():
        await asyncio.sleep(10)  # LLM 서버가 느려진 날

    results, degraded = await gather_with_budget(
        {"device_facts": device_facts()}, {"knowledge": knowledge_search()}, timeout=0.2
    )
    show("부가 단계는 늦으면 빼고 진행", {"results": results, "degraded": degraded})


def demo_answer_guard() -> None:
    answer = '포트 1/0/3 을 차단했습니다.\n<tool_call>{"name": "port_shutdown", "arguments": {}}</tool_call>'
    show("최종 답변의 도구 호출 표기", {"leaks": find_leaks(answer), "sanitized": sanitize(answer)})


if __name__ == "__main__":
    demo_egress()
    demo_actions()
    asyncio.run(demo_timeouts())
    demo_answer_guard()
