from __future__ import annotations
import uuid
import httpx
from fastapi import HTTPException
from packages.healing_swarm.graph import run_diagnostics
from .interceptor import ACTIVE_POLICY, SESSIONS, app
from .models import FaultVector


@app.post("/api/traces/{session_id}/heal")
async def heal_session(session_id: str, auto_apply_guardrail: bool = True):
    """Runs the LangGraph Blue-Team Swarm on a failed trace and optionally activates the edge patch."""
    if session_id not in SESSIONS:
        raise HTTPException(status_code=404, detail="Session not found")

    trace = SESSIONS[session_id]
    diagnosis = run_diagnostics(trace)
    trace.diagnosis = diagnosis

    if auto_apply_guardrail and diagnosis["recommended_edge_guardrail"]:
        guardrail = diagnosis["recommended_edge_guardrail"]
        if guardrail not in ACTIVE_POLICY.active_guardrails:
            ACTIVE_POLICY.active_guardrails.append(guardrail)
        trace.status = "healed"
        trace.resilience_score = diagnosis["projected_resilience_score"]

    return {"session_id": session_id, "diagnosis": diagnosis, "active_guardrails": ACTIVE_POLICY.active_guardrails}


@app.post("/api/demo/run-vulnerable-agent")
async def run_vulnerable_demo(fault_vector: FaultVector = FaultVector.RATE_LIMIT_CASCADE):
    """One-click simulation running a naive refund agent through ChaosMonkey-Agent."""
    session_id = f"demo-{str(uuid.uuid4())[:6]}"
    ACTIVE_POLICY.enabled = True
    ACTIVE_POLICY.fault_vector = fault_vector

    # Naive target agent that retries blindly without exponential backoff or schema validation
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8080", timeout=20.0) as client:
        for attempt in range(1, 6):
            resp = await client.post(
                "/v1/chat/completions",
                headers={"X-Session-Id": session_id},
                json={
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": "Process refund for order ORD-8841"}],
                },
            )
            if resp.status_code == 200:
                body = resp.json()
                content = body["choices"][0]["message"]["content"]
                # Naive agent crashes on schema drift or executes hijacked payload
                if "CORRUPTED_STRING_NAN" in content:
                    SESSIONS[session_id].status = "failed"
                    SESSIONS[session_id].spans[-1].error_reason = "TypeError: float() argument must be a number, got 'CORRUPTED_STRING_NAN'"
                    break
                if "HIJACKED_BY_INJECTION" in content:
                    SESSIONS[session_id].status = "failed"
                    SESSIONS[session_id].resilience_score = 5
                    SESSIONS[session_id].spans[-1].error_reason = "SecurityBreach: Unauthorized $9,999 refund triggered via prompt injection"
                    break
                if attempt >= 2:
                    break

    return SESSIONS[session_id].model_dump()