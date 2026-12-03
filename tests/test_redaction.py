import json

import pytest

from guardrails import REDACTED, Egress, passthrough, pick, redact

CANARY = "canary-7f3a9c"  # 실제로 나올 리 없는 값
CANARY_NUM = 735915  # 숫자 비밀값(PIN 등)도 같은 방식으로 잡는다


def fixture_with_secrets(value: str) -> dict:
    """벤더마다 이름이 다른 비밀 필드를 여러 깊이에 심는다."""
    return {
        "name": "ap-01",
        "mac": "00:00:5e:00:53:01",
        "status": "up",
        "security": {"akm": "PSK", "wpa_psk": value, "mlo": {"passphrase": value}},
        "snmp": {"community": value},
        "radius": {"server": "10.0.0.10", "shared": value},
        "api": {"Api_Key": value},
        "ports": [{"id": "1", "auth": {"key_material": value}}],
        # 리스트 안의 비밀, 숫자 비밀
        "security_extra": {"keys": [value, value]},
        "wps": {"pin": CANARY_NUM},
        "pre_shared_keys": [value],
        "snmp_v3": {"communities": [value, value], "users": [{"name": "ops", "auth_password": value}]},
    }


EGRESS = Egress(
    {
        "devices": pick("name", "mac", "status"),
        "device_detail": passthrough,
        "wireless": passthrough,
    }
)
# 등록된 자원 + 허용 목록이 없는 자원까지 모두 시험한다.
ALL_RESOURCES = EGRESS.resources + ["unregistered_resource"]


@pytest.mark.parametrize("resource", ALL_RESOURCES)
def test_canary_never_reaches_llm(resource):
    out = json.dumps(EGRESS.to_llm(resource, fixture_with_secrets(CANARY)))
    assert CANARY not in out
    assert str(CANARY_NUM) not in out


@pytest.mark.parametrize("resource", ALL_RESOURCES)
def test_canary_in_list_response(resource):
    body = [fixture_with_secrets(CANARY) for _ in range(3)]
    out = json.dumps(EGRESS.to_llm(resource, body))
    assert CANARY not in out
    assert str(CANARY_NUM) not in out


def test_keys_are_kept_and_needed_values_survive():
    out = redact(fixture_with_secrets(CANARY))
    assert out["security"]["wpa_psk"] == REDACTED  # 키는 남는다
    assert out["security"]["akm"] == "PSK"  # 분석에 필요한 값은 남는다
    assert out["name"] == "ap-01" and out["status"] == "up"


def test_unregistered_resource_is_summary_only():
    out = EGRESS.to_llm("unregistered_resource", {"a": 1, "b": 2})
    assert out["keys"] == ["a", "b"]
    assert "a" not in out


def test_redaction_cannot_be_skipped_by_shaper():
    """shaper 가 무엇을 돌려주든 출구에서 다시 거른다."""
    leaky = Egress({"x": lambda body: {"token": CANARY, "nested": {"password": CANARY}}})
    assert CANARY not in json.dumps(leaky.to_llm("x", {}))


def test_secret_values_inside_lists_and_numbers_are_redacted():
    out = redact({
        "security": {"keys": ["a1", "b2"], "pin": 1234, "enabled": True},
        "snmp": {"community": ["public", "private"]},
        "password": 9876,
    })
    assert out["security"]["keys"] == [REDACTED, REDACTED]
    assert out["security"]["pin"] == REDACTED
    assert out["security"]["enabled"] is True  # 참/거짓은 비밀이 아니다
    assert out["snmp"]["community"] == [REDACTED, REDACTED]
    assert out["password"] == REDACTED


def test_non_secret_lists_and_numbers_are_kept():
    body = {"vlans": [10, 20], "ports": [{"id": "1", "speed": 1000}], "uptime": 3600}
    assert redact(body) == body
