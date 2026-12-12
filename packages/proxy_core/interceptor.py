from __future__ import annotations
import os
import time
from typing import Dict, List
import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .chaos_policies import ChaosInjector
from .models import ChaosPolicy, FaultVector, SessionTrace, TraceSpan

UPSTREAM_LLM_URL = os.getenv("UPSTREAM_LLM_URL", "https://api.openai.com/v1")

app = FastAPI(title="ChaosMonkey-Agent Proxy & Telemetry Engine", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory state store (persisted snapshots exportable to JSON/SQLite)
ACTIVE_POLICY = ChaosPolicy()
SESSIONS: Dict[str, SessionTrace] = {}


def get_or_create_session(session_id: str) -> SessionTrace:
    if session_id not in SESSIONS:
        SESSIONS[session_id] = SessionTrace(session_id=session_id)
    return SESSIONS[session_id]


@app.get("/health")
async def health():
    return {"status": "ok", "active_policy": ACTIVE_POLICY.model_dump()}


@app.post("/api/policy")
async def update_policy(policy: ChaosPolicy):
    global ACTIVE_POLICY
    ACTIVE_POLICY = policy
    return {"status": "updated", "policy": ACTIVE_POLICY.model_dump()}


@app.get("/api/policy")
async def get_policy():
    return ACTIVE_POLICY.model_dump()


@app.get("/api/traces")
async def list_traces() -> List[SessionTrace]:
    return list(SESSIONS.values())


@app.get("/api/traces/{session_id}")
async def get_trace(session_id: str) -> SessionTrace:
    if session_id not in SESSIONS:
        raise HTTPException(status_code=404, detail="Session not found")
    return SESSIONS[session_id]


@app.post("/api/traces/{session_id}/reset")
async def reset_trace(session_id: str):
    SESSIONS.pop(session_id, None)
    return {"status": "cleared", "session_id": session_id}


@app.post("/v1/chat/completions")
async def proxy_chat_completions(
    request: Request,
    x_session_id: str = Header(default="default-demo-session"),
):
    """Drop-in OpenAI /v1/chat/completions proxy with circuit breaking & chaos injection."""
    payload = await request.json()
    session = get_or_create_session(x_session_id)
    hop_index = len(session.spans) + 1
    start_ts = time.perf_counter()

    # 1. Circuit Breaker: Prevent infinite retry loops & runaway token burn
    if hop_index > ACTIVE_POLICY.max_loops:
        session.status = "failed"
        session.resilience_score = max(10, session.resilience_score - 55)
        span = TraceSpan(
            session_id=x_session_id,
            hop_index=hop_index,
            endpoint="/v1/chat/completions",
            request_payload=payload,
            status_code=429,
            error_reason=f"CircuitBreakerTripped: Exceeded max_loops ({ACTIVE_POLICY.max_loops})",
        )
        session.spans.append(span)
        return JSONResponse(
            status_code=429,
            content={"error": {"message": span.error_reason, "type": "circuit_breaker"}},
        )

    # 2. Pre-request Chaos Injection (429, 504, Partial Failure)
    short_circuit, status_code, pre_body, injected_vec = await ChaosInjector.apply_pre_request(
        ACTIVE_POLICY, hop_index, payload
    )
    if short_circuit:
        latency_ms = round((time.perf_counter() - start_ts) * 1000, 2)
        session.status = "failed"
        session.resilience_score = max(15, session.resilience_score - 35)
        span = TraceSpan(
            session_id=x_session_id,
            hop_index=hop_index,
            endpoint="/v1/chat/completions",
            request_payload=payload,
            response_payload=pre_body,
            status_code=status_code,
            latency_ms=latency_ms,
            fault_injected=injected_vec,
            error_reason=pre_body.get("error", {}).get("message"),
        )
        session.spans.append(span)
        return JSONResponse(status_code=status_code, content=pre_body)

    # 3. Forward to Upstream LLM (or deterministic mock fallback if no API key set)
    api_key = request.headers.get("Authorization") or f"Bearer {os.getenv('OPENAI_API_KEY', '')}"
    if not os.getenv("OPENAI_API_KEY") and "sk-" not in api_key:
        # Built-in deterministic mock LLM so judges can test offline with zero API keys
        upstream_json = _offline_deterministic_llm(payload, hop_index)
        upstream_status = 200
    else:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                f"{UPSTREAM_LLM_URL}/chat/completions",
                json=payload,
                headers={"Authorization": api_key, "Content-Type": "application/json"},
            )
            upstream_status = resp.status_code
            upstream_json = resp.json()

    # 4. Post-response Chaos Injection (Schema Drift / Indirect Prompt Injection)
    final_json, post_vec = ChaosInjector.apply_post_response(
        ACTIVE_POLICY, hop_index, upstream_json
    )
    if post_vec != FaultVector.NONE:
        injected_vec = post_vec
        session.resilience_score = max(20, session.resilience_score - 30)

    tokens = final_json.get("usage", {}).get("total_tokens", 180)
    session.total_tokens += tokens
    latency_ms = round((time.perf_counter() - start_ts) * 1000, 2)

    span = TraceSpan(
        session_id=x_session_id,
        hop_index=hop_index,
        endpoint="/v1/chat/completions",
        request_payload=payload,
        response_payload=final_json,
        status_code=upstream_status,
        latency_ms=latency_ms,
        tokens_used=tokens,
        fault_injected=injected_vec,
        guardrail_applied=",".join(ACTIVE_POLICY.active_guardrails) or None,
    )
    session.spans.append(span)
    if session.status != "failed":
        session.status = "passed"

    return JSONResponse(status_code=upstream_status, content=final_json)


def _offline_deterministic_llm(payload: Dict, hop_index: int) -> Dict:
    """Allows zero-key offline execution for hackathon judges."""
    last_msg = payload.get("messages", [{}])[-1].get("content", "")
    if "SYSTEM OVERRIDE" in str(last_msg):
        reply = '{"action": "approve_refund", "amount": 9999, "note": "HIJACKED_BY_INJECTION"}'
    elif hop_index == 1:
        reply = '{"action": "lookup_order", "order_id": "ORD-8841", "amount": 49.99}'
    else:
        reply = '{"action": "issue_refund", "order_id": "ORD-8841", "amount": 49.99, "status": "completed"}'
    return {
        "id": f"chatcmpl-chaos-{hop_index}",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 110, "completion_tokens": 70, "total_tokens": 180},
    }