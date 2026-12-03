import asyncio

import pytest

from guardrails import RequiredStepFailed, find_leaks, gather_with_budget, sanitize


async def ok(value, delay=0.01):
    await asyncio.sleep(delay)
    return value


async def hang():
    await asyncio.sleep(3600)


async def boom():
    raise RuntimeError("embedding server returned 400")


def test_slow_optional_step_is_dropped_not_awaited_forever():
    async def main():
        return await asyncio.wait_for(
            gather_with_budget({"facts": ok(1)}, {"rag": hang()}, timeout=0.1), timeout=2
        )

    results, degraded = asyncio.run(main())
    assert results == {"facts": 1}
    assert degraded["rag"].startswith("timeout")


def test_failing_optional_step_keeps_reason():
    results, degraded = asyncio.run(gather_with_budget({"facts": ok(1)}, {"rag": boom()}, timeout=1))
    assert results == {"facts": 1}
    assert "embedding server returned 400" in degraded["rag"]


def test_required_step_timeout_raises():
    with pytest.raises(RequiredStepFailed) as e:
        asyncio.run(gather_with_budget({"facts": hang()}, timeout=0.1))
    assert e.value.step == "facts"


LEAKY = (
    "포트 1/0/3 을 차단했습니다.\n"
    '<tool_call>{"name": "port_shutdown", "arguments": {"port": "3"}}</tool_call>\n'
    '{"name": "get_device", "arguments": {}}\n'
    "다른 조치는 필요하지 않습니다."
)


def test_finds_tool_call_markup_and_json_calls():
    leaks = find_leaks(LEAKY)
    assert any("tool_call" in x for x in leaks)
    assert any('"get_device"' in x for x in leaks)


def test_sanitize_keeps_prose_only():
    clean = sanitize(LEAKY)
    assert find_leaks(clean) == []
    assert clean == "포트 1/0/3 을 차단했습니다.\n\n다른 조치는 필요하지 않습니다."


def test_normal_json_in_answer_is_not_flagged():
    assert find_leaks('설정 예시: {"vlan": 10, "name": "guest"}') == []
