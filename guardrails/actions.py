"""LLM이 제안한 장비 조치가 실장비에 닿기 전에 지나는 관문.

규칙은 프롬프트가 아니라 코드에 둔다. LLM에게는 거절 사유만 돌려준다.

흐름:  validate → dry_run → (사람) approve → execute
execute 안:  승인 대조 → 중복 차단 → 대상 실재 확인 → 실행 → 재조회 확인 → 실패 시 롤백
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class ActionError(Exception):
    """LLM에 그대로 돌려줄 수 있는 거절 사유."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class Controller(Protocol):
    """장비를 실제로 다루는 쪽(컨트롤러 API 등)의 최소 계약."""

    def has_device(self, mac: str) -> bool: ...
    def resolve_port(self, mac: str, port: str) -> str | None: ...
    def read(self, mac: str) -> dict: ...
    def apply(self, mac: str, action: str, params: dict) -> None: ...


@dataclass(frozen=True)
class ActionSpec:
    """허용 목록의 항목 하나. 목록에 없는 조치는 존재하지 않는 것으로 본다."""

    name: str
    params: dict[str, type]
    checks: dict[str, Callable[[Any], bool]] = field(default_factory=dict)
    # 실행 후 재조회한 상태가 기대와 맞는지
    expect: Callable[[dict, dict], bool] = lambda state, params: True
    # 되돌리기: (실행 파라미터, 실행 전 상태) -> (조치 이름, 파라미터)
    inverse: Callable[[dict, dict], tuple[str, dict]] | None = None


@dataclass(frozen=True)
class Plan:
    plan_id: str
    action: str
    params: dict
    digest: str
    before: dict


@dataclass(frozen=True)
class Approval:
    plan_id: str
    session_id: str
    token: str


@dataclass
class Result:
    ok: bool
    action: str
    params: dict
    before: dict
    after: dict | None = None
    rolled_back: bool = False
    detail: str = ""


def _digest(action: str, params: dict) -> str:
    raw = json.dumps({"action": action, "params": params}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


class ActionGuard:
    def __init__(
        self,
        specs: list[ActionSpec],
        controller: Controller,
        *,
        dedupe_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        secret: bytes | None = None,
    ) -> None:
        self._specs = {s.name: s for s in specs}
        self._ctl = controller
        self._dedupe = dedupe_seconds
        self._clock = clock
        self._secret = secret or secrets.token_bytes(32)
        self._recent: dict[tuple[str, str, str], float] = {}

    # 1. 형식 검증 ----------------------------------------------------------
    def validate(self, action: str, params: dict) -> dict:
        spec = self._specs.get(action)
        if spec is None:
            raise ActionError("NOT_ALLOWED", f"'{action}' is not in the action allowlist")

        unknown = set(params) - set(spec.params)
        if unknown:
            raise ActionError("UNKNOWN_PARAM", f"unexpected params: {sorted(unknown)}")
        missing = set(spec.params) - set(params)
        if missing:
            raise ActionError("MISSING_PARAM", f"missing params: {sorted(missing)}")

        clean: dict[str, Any] = {}
        for name, typ in spec.params.items():
            value = params[name]
            if not isinstance(value, typ) or isinstance(value, bool) and typ is not bool:
                raise ActionError("BAD_TYPE", f"{name} must be {typ.__name__}")
            if name == "mac":
                value = value.lower()
                if not MAC_RE.match(value):
                    raise ActionError("BAD_MAC", f"invalid MAC address: {params[name]!r}")
            check = spec.checks.get(name)
            if check and not check(value):
                raise ActionError("OUT_OF_RANGE", f"{name}={value!r} is outside the allowed range")
            clean[name] = value
        return clean

    # 2. 드라이런: 실제로 보낼 내용을 확정하고 사람에게 보여 준다 ---------------
    def dry_run(self, action: str, params: dict) -> Plan:
        clean = self.validate(action, params)
        mac = clean["mac"]
        if not self._ctl.has_device(mac):
            raise ActionError("NO_DEVICE", f"device {mac} is not managed by this controller")
        if "port" in clean:
            # 사람이 쓰는 포트 이름("1/0/3")과 장비 내부 ID("3")를 여기서 한 번만 바꾼다.
            port_id = self._ctl.resolve_port(mac, clean["port"])
            if port_id is None:
                raise ActionError("NO_PORT", f"port {clean['port']!r} not found on {mac}")
            clean["port"] = port_id
        return Plan(
            plan_id=secrets.token_hex(8),
            action=action,
            params=clean,
            digest=_digest(action, clean),
            before=self._ctl.read(mac),
        )

    # 3. 승인: 세션 · 계획 ID · 요청 내용 해시에 묶는다 -------------------------
    def _sign(self, session_id: str, plan: Plan) -> str:
        msg = f"{session_id}|{plan.plan_id}|{plan.digest}".encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def approve(self, plan: Plan, session_id: str) -> Approval:
        return Approval(plan.plan_id, session_id, self._sign(session_id, plan))

    # 4. 실행 ---------------------------------------------------------------
    def execute(self, plan: Plan, approval: Approval, session_id: str) -> Result:
        # 승인한 것과 다른 요청(파라미터 바꿔치기, 다른 세션)은 실행되지 않는다.
        if approval.session_id != session_id or approval.plan_id != plan.plan_id:
            raise ActionError("APPROVAL_MISMATCH", "approval does not belong to this plan/session")
        if plan.digest != _digest(plan.action, plan.params):
            raise ActionError("APPROVAL_MISMATCH", "plan was modified after approval")
        if not hmac.compare_digest(approval.token, self._sign(session_id, plan)):
            raise ActionError("APPROVAL_MISMATCH", "invalid approval token")

        mac = plan.params["mac"]
        key = (mac, plan.action, plan.digest)
        now = self._clock()
        last = self._recent.get(key)
        if last is not None and now - last < self._dedupe:
            raise ActionError("DUPLICATE", "same action was executed moments ago")

        # 명령 직전에 대상이 정말 이 컨트롤러에 있는지 다시 본다.
        if not self._ctl.has_device(mac):
            raise ActionError("NO_DEVICE", f"device {mac} disappeared before execution")

        before = self._ctl.read(mac)
        self._ctl.apply(mac, plan.action, plan.params)
        self._recent[key] = now
        after = self._ctl.read(mac)

        spec = self._specs[plan.action]
        if spec.expect(after, plan.params):
            return Result(True, plan.action, plan.params, before, after)

        result = Result(False, plan.action, plan.params, before, after,
                        detail="post-check failed")
        self.rollback(result)
        return result

    # 5. 롤백: 실행 전 상태를 기준으로 되돌린다 --------------------------------
    def rollback(self, result: Result) -> None:
        spec = self._specs[result.action]
        if spec.inverse is None:
            result.detail += "; no inverse defined, manual recovery required"
            return
        inv_action, inv_params = spec.inverse(result.params, result.before)
        self._ctl.apply(result.params["mac"], inv_action, inv_params)
        result.rolled_back = True
        result.after = self._ctl.read(result.params["mac"])
