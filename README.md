# llm-agent-guardrails

LLM 에이전트를 **운영 중인 시스템**에 붙일 때 필요한 작은 안전장치 네 가지를, 의존성 없는 파이썬으로 구현한 예제입니다.

네트워크 관리 시스템에 LLM 에이전트(알람 분석 → 조치 제안 → 승인 → 실장비 반영)를 붙이며 겪은 문제를 바탕으로, 회사 코드 없이 **처음부터 다시 작성**했습니다. 실제 제품 코드가 아니라, 같은 설계를 누구나 돌려 보고 시험할 수 있게 만든 재현본입니다.

```bash
python -m pip install pytest
python -m pytest -q          # 36 passed
python -m examples.demo      # 처음부터 끝까지 한 번 돌려 보기
```

Python 3.10 이상, 런타임 의존성 없음.

## 무엇이 들어 있나

| 모듈 | 막는 문제 | 핵심 아이디어 | 관련 글 |
| --- | --- | --- | --- |
| [`redaction.py`](guardrails/redaction.py) | 도구 응답에 섞인 비밀번호·키가 LLM 컨텍스트로 들어감 | 출구 하나, 범주 차단, 새 자원 기본 거부, 카나리 시험 | [LLM 도구 응답에서 비밀값 거르기](https://woo7348.github.io/portfolio/blog/llm-tool-output-secret-redaction/) |
| [`actions.py`](guardrails/actions.py) | LLM이 제안한 잘못된 조치가 실장비에 반영됨 | 허용 목록 · 형식 검증 · 드라이런 · 승인 묶기 · 실재 확인 · 중복 차단 · 재조회 · 롤백 | [알람에서 실장비 조치까지](https://woo7348.github.io/portfolio/work/ai-remediation/) |
| [`timeouts.py`](guardrails/timeouts.py) | 병렬 단계 하나에 타임아웃이 빠져 파이프라인이 로그 없이 영구 정지 | 필수/부가 단계 분리, 부가 단계는 늦으면 빼고 사유를 남김 | [에러 한 줄 없이 멈춘 서비스](https://woo7348.github.io/portfolio/blog/asyncio-gather-timeout/) |
| [`answer_guard.py`](guardrails/answer_guard.py) | `<tool_call>` 이 사용자 답변에 글자로 찍힘 | 최종 답변 경로에서 한 번 더 검사·제거 | [LLM 답변에 tool_call이 글자로](https://woo7348.github.io/portfolio/blog/tool-call-text-leak/) |

## 1. 조치 관문 — 규칙은 프롬프트가 아니라 코드에

```mermaid
sequenceDiagram
    participant LLM as LLM 에이전트
    participant G as ActionGuard
    participant OP as 운영자
    participant C as 컨트롤러 / 장비
    LLM->>G: dry_run(action, params)
    G->>G: 허용 목록 · 형식 · 범위 검증
    G->>C: 대상 장비 실재 확인, 포트 이름→ID 변환
    G-->>OP: 실제로 보낼 내용 (Plan)
    OP->>G: approve(plan, session) — 세션·계획·내용 해시에 서명
    G->>G: 승인 대조 · 중복 차단
    G->>C: 실재 재확인 → 실행 → 재조회
    alt 재조회가 기대와 다름
        G->>C: 실행 전 상태로 롤백
    end
```

- 허용 목록에 없는 조치는 **존재하지 않는 것**으로 본다. 거절 사유(`NOT_ALLOWED`, `BAD_MAC`, `OUT_OF_RANGE` …)는 LLM에 그대로 돌려줄 수 있는 문장이다.
- 승인은 세션 · 계획 ID · 요청 내용 해시에 HMAC으로 묶는다. 승인 뒤 파라미터를 바꾸거나 다른 세션에서 쓰면 실행되지 않는다.
- 포트 이름(`1/0/3`)과 장비 내부 ID(`3`)의 변환은 드라이런에서 **한 번만** 한다. 양쪽이 서로 다른 표기를 비교해 성공이 0건이던 실제 경험에서 나온 규칙이다.
- 실행 후 재조회해서 기대 상태가 아니면, 실행 전 상태를 기준으로 되돌린다.

## 2. 비밀값 차단 — 무엇을보다 어디에서

```python
egress = Egress({"devices": pick("name", "mac", "status"), "device_detail": passthrough})
egress.to_llm("device_detail", body)        # 원본이 필요해도 비밀값은 [REDACTED]
egress.to_llm("wireless_profiles", body)    # 허용 목록이 없는 자원은 요약만
```

시험은 키 이름이 아니라 **심어 둔 값**(카나리)으로 한다. 등록된 모든 자원과 미등록 자원에 같은 값을 심고, 출력 어디에도 없는지 확인한다([`tests/test_redaction.py`](tests/test_redaction.py)).

## 3. 시간 예산

```python
results, degraded = await gather_with_budget(
    required={"device_facts": fetch_facts()},
    optional={"knowledge": rag_search()},
    timeout=25,
)
# degraded == {"knowledge": "timeout after 25s"} → "지식 문서 없이 분석함" 표시
```

## 시험 구성 (36건)

| 파일 | 내용 |
| --- | --- |
| `test_actions.py` | 잘못된 요청 8종이 장비 호출 0회로 차단, 승인 위조 3종, 실행 직전 장비 사라짐, 중복 창, 재조회 실패 시 자동 롤백 |
| `test_redaction.py` | 모든 자원 × 단건/목록 카나리 시험(문자열·숫자·리스트·변형된 키 이름), 필요한 값 보존, shaper 가 새도 출구에서 차단 |
| `test_timeouts_and_answer.py` | 부가 단계 영구 대기 방지, 필수 단계 실패, 도구 호출 표기 탐지·제거, 일반 JSON 오탐 없음 |

## 범위와 한계

- 장비는 메모리 안의 가짜 컨트롤러([`examples/fake_network.py`](examples/fake_network.py))다. MAC 주소는 문서 예시용 대역(`00:00:5e:00:53:xx`)만 쓴다.
- 실제 운영에서는 승인 비밀키 보관, 감사 로그, 여러 인스턴스 사이의 중복 차단 상태 공유가 더 필요하다.

## License

MIT
