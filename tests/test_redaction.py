import json

import pytest

from guardrails import REDACTED, Egress, passthrough, pick, redact

CANARY = "canary-7f3a9c"  # 실제로 나올 리 없는 값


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


@pytest.mark.parametrize("resource", ALL_RESOURCES)
def test_canary_in_list_response(resource):
    body = [fixture_with_secrets(CANARY) for _ in range(3)]
    assert CANARY not in json.dumps(EGRESS.to_llm(resource, body))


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
