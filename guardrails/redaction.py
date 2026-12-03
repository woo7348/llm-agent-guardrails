"""LLM으로 나가는 데이터의 단일 출구와 비밀값 차단.

요약·축약(shaping)과 비밀 차단(redaction)을 분리한다. 어떤 자원이든
`Egress.to_llm()` 한 곳을 지나야 LLM 컨텍스트에 들어갈 수 있고,
차단은 shaping 결과에 예외 없이 마지막으로 적용된다.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Mapping

REDACTED = "[REDACTED]"

# 키 이름 패턴: 벤더마다 이름이 달라도 범주로 잡는다.
SECRET_KEY_RE = re.compile(
    r"(pass|secret|psk|pre_?shared|shared_?key|token|communit|private_?key|api_?key|pin$)",
    re.IGNORECASE,
)
# 이 범주 아래의 값은 기본적으로 가린다. 이름에 포함되면 해당한다(security_extra, credentials …).
SECRET_SCOPE_RE = re.compile(r"(security|auth|credential|radius)", re.IGNORECASE)
# 범주 안에 있어도 분석에 필요한, 비밀이 아닌 값.
ALLOWED_IN_SCOPE = frozenset({"akm", "auth_type", "cipher", "mode"})

Shaper = Callable[[Any], Any]


def _is_leaf_value(value: Any) -> bool:
    """가릴 대상이 되는 말단 값: 문자열과 숫자. 참/거짓과 None 은 비밀이 아니다."""
    return isinstance(value, (str, int, float)) and not isinstance(value, bool)


def redact(node: Any, in_scope: bool = False) -> Any:
    """비밀로 보이는 값을 `[REDACTED]`로 바꾼다. 키와 구조는 남긴다.

    - 비밀 키(`password`, `community` …) 아래는 값의 모양과 상관없이 전부 가린다.
      문자열뿐 아니라 숫자(`pin: 1234`)와 리스트(`keys: ["a", "b"]`)도 포함한다.
    - 비밀 범주(`security`, `radius` …) 아래도 같다. 분석에 필요한 값만 예외로 둔다.
    - 키까지 지우면 LLM이 "보안 설정이 없다"고 잘못 추론할 수 있으므로,
      "설정은 있으나 값은 가려짐"이라는 정보를 남긴다.
    """
    if isinstance(node, Mapping):
        out = {}
        for key, value in node.items():
            name = str(key).lower()
            if name in ALLOWED_IN_SCOPE:
                out[key] = value
                continue
            secret = in_scope or bool(SECRET_SCOPE_RE.search(name) or SECRET_KEY_RE.search(name))
            out[key] = redact(value, secret)
        return out
    if isinstance(node, (list, tuple)):
        return [redact(v, in_scope) for v in node]
    if in_scope and _is_leaf_value(node):
        return REDACTED
    return node


def _summary_only(resource: str, body: Any) -> dict:
    """필드 허용 목록이 정의되지 않은 자원의 기본값: 요약만 넘긴다(기본 거부)."""
    summary: dict[str, Any] = {
        "resource": resource,
        "note": "field allowlist not defined for this resource; summary only",
    }
    if isinstance(body, list):
        summary["count"] = len(body)
    elif isinstance(body, Mapping):
        summary["keys"] = sorted(str(k) for k in body.keys())
    return summary


class Egress:
    """도구 응답이 LLM 컨텍스트로 들어가는 유일한 출구."""

    def __init__(self, shapers: Mapping[str, Shaper] | None = None) -> None:
        self._shapers = dict(shapers or {})

    @property
    def resources(self) -> list[str]:
        return sorted(self._shapers)

    def register(self, resource: str, shaper: Shaper) -> None:
        self._shapers[resource] = shaper

    def to_llm(self, resource: str, body: Any) -> Any:
        shaper = self._shapers.get(resource)
        shaped = shaper(body) if shaper else _summary_only(resource, body)
        return redact(shaped)  # shaping 이 무엇이든 차단은 예외 없이 마지막에


def pick(*fields: str) -> Shaper:
    """필드 허용 목록 shaper. 목록 응답이면 항목마다 적용한다."""

    def _pick_one(item: Any) -> Any:
        if not isinstance(item, Mapping):
            return item
        return {k: item[k] for k in fields if k in item}

    def shaper(body: Any) -> Any:
        if isinstance(body, list):
            return [_pick_one(x) for x in body]
        return _pick_one(body)

    return shaper


def passthrough(body: Any) -> Any:
    """상세 조회처럼 원본이 필요한 경우. 그래도 차단은 Egress 가 건다."""
    return body
