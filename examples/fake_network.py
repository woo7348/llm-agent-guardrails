"""시연·시험용 가짜 컨트롤러와 조치 허용 목록.

실제 장비 대신 메모리 안의 상태를 바꾼다. MAC 주소는 문서 예시용 대역(00:00:5e:00:53:xx)만 쓴다.
"""

from __future__ import annotations

import copy

from guardrails import ActionSpec


class FakeController:
    def __init__(self) -> None:
        self.devices = {
            "00:00:5e:00:53:01": {
                "name": "edge-sw-01",
                "ports": {
                    "1": {"name": "1/0/1", "admin": "up", "rate_kbps": None},
                    "3": {"name": "1/0/3", "admin": "up", "rate_kbps": None},
                },
            }
        }
        self.calls: list[tuple[str, str, dict]] = []
        self.ignore_next_apply = False  # 장비가 명령을 받고도 반영하지 않는 상황 재현

    def has_device(self, mac: str) -> bool:
        return mac in self.devices

    def resolve_port(self, mac: str, port: str) -> str | None:
        ports = self.devices[mac]["ports"]
        if port in ports:
            return port
        for pid, p in ports.items():
            if p["name"] == port:
                return pid
        return None

    def read(self, mac: str) -> dict:
        return copy.deepcopy(self.devices[mac])

    def apply(self, mac: str, action: str, params: dict) -> None:
        self.calls.append((mac, action, dict(params)))
        if self.ignore_next_apply:
            self.ignore_next_apply = False
            return
        port = self.devices[mac]["ports"][params["port"]]
        if action == "port_shutdown":
            port["admin"] = "down"
        elif action == "port_enable":
            port["admin"] = "up"
        elif action == "rate_limit":
            port["rate_kbps"] = params["kbps"]
        else:
            raise ValueError(f"controller does not support {action}")


def _port(state: dict, params: dict) -> dict:
    return state["ports"][params["port"]]


SPECS = [
    ActionSpec(
        name="port_shutdown",
        params={"mac": str, "port": str},
        expect=lambda s, p: _port(s, p)["admin"] == "down",
        inverse=lambda p, before: ("port_enable", {"port": p["port"]}),
    ),
    ActionSpec(
        name="port_enable",
        params={"mac": str, "port": str},
        expect=lambda s, p: _port(s, p)["admin"] == "up",
        inverse=lambda p, before: ("port_shutdown", {"port": p["port"]}),
    ),
    ActionSpec(
        name="rate_limit",
        params={"mac": str, "port": str, "kbps": int},
        checks={"kbps": lambda v: 64 <= v <= 1_000_000},
        expect=lambda s, p: _port(s, p)["rate_kbps"] == p["kbps"],
        inverse=lambda p, before: (
            "rate_limit",
            {"port": p["port"], "kbps": before["ports"][p["port"]]["rate_kbps"]},
        ),
    ),
]
