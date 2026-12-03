"""최종 답변 검사: 도구 호출 표기가 글자로 새어 나오는 것을 잡는다.

모델이 도구 호출을 구조화된 필드가 아니라 본문 텍스트로 내보내면
`<tool_call>{...}</tool_call>` 같은 문자열이 사용자 화면에 그대로 찍힌다.
도구 호출 정규화 단계가 놓쳐도 최종 답변 경로에서 한 번 더 막는다.
"""

from __future__ import annotations

import json
import re

_BLOCK_RE = re.compile(
    r"<\s*(tool_call|function_call|tool_response)\b[^>]*>.*?<\s*/\s*\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<\s*/?\s*(tool_call|function_call|tool_response)\b[^>]*>", re.IGNORECASE)
_JSON_LINE_RE = re.compile(r"^\s*\{.*\}\s*$", re.MULTILINE)


def _looks_like_call(line: str) -> bool:
    try:
        obj = json.loads(line)
    except ValueError:
        return False
    return isinstance(obj, dict) and "name" in obj and ("arguments" in obj or "parameters" in obj)


def find_leaks(text: str) -> list[str]:
    """답변에 섞인 도구 호출 흔적을 돌려준다. 비어 있으면 통과."""
    leaks = [m.group(0) for m in _TAG_RE.finditer(text)]
    leaks += [m.group(0).strip() for m in _JSON_LINE_RE.finditer(text) if _looks_like_call(m.group(0))]
    return leaks


def sanitize(text: str) -> str:
    """도구 호출 블록과 남은 태그, 호출 형태의 JSON 줄을 걷어 낸다."""
    text = _BLOCK_RE.sub("", text)
    text = _TAG_RE.sub("", text)
    lines = [ln for ln in text.splitlines() if not (_JSON_LINE_RE.fullmatch(ln) and _looks_like_call(ln))]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
