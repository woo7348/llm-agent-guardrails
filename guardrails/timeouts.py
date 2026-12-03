"""LLM 호출이 섞인 병렬 단계에 시간 예산을 건다.

`asyncio.gather` 로 여러 단계를 기다릴 때 하나라도 시간 제한이 빠지면,
LLM 서버가 느려진 날 파이프라인 전체가 로그 한 줄 없이 영구 대기에 빠진다.
필수 단계와 부가 단계를 나눠, 부가 단계는 늦으면 빼고 진행한다.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Mapping


class RequiredStepFailed(Exception):
    def __init__(self, step: str, reason: str) -> None:
        super().__init__(f"required step '{step}' failed: {reason}")
        self.step = step
        self.reason = reason


async def _run(name: str, aw: Awaitable[Any], timeout: float) -> tuple[str, Any, str | None]:
    try:
        return name, await asyncio.wait_for(aw, timeout), None
    except asyncio.TimeoutError:
        return name, None, f"timeout after {timeout}s"
    except Exception as exc:  # noqa: BLE001 - 사유를 남기고 호출자가 판단한다
        return name, None, f"{type(exc).__name__}: {exc}"


async def gather_with_budget(
    required: Mapping[str, Awaitable[Any]],
    optional: Mapping[str, Awaitable[Any]] | None = None,
    *,
    timeout: float,
) -> tuple[dict[str, Any], dict[str, str]]:
    """모든 단계에 같은 시간 제한을 건다.

    반환: (결과, 빠진 부가 단계와 사유). 필수 단계가 실패하면 예외.
    결과에 빠진 단계를 표시해 "지식 문서 없이 분석함"처럼 사용자에게 알릴 수 있다.
    """
    optional = optional or {}
    jobs = [_run(n, a, timeout) for n, a in {**required, **optional}.items()]
    results: dict[str, Any] = {}
    degraded: dict[str, str] = {}
    for name, value, err in await asyncio.gather(*jobs):
        if err is None:
            results[name] = value
        elif name in required:
            raise RequiredStepFailed(name, err)
        else:
            degraded[name] = err
    return results, degraded
