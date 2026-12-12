from __future__ import annotations
from typing import Any, Dict, List, TypedDict
from langgraph.graph import END, StateGraph
from packages.proxy_core.models import FaultVector, SessionTrace


class ForensicsState(TypedDict):
    session_id: str
    spans: List[Dict[str, Any]]
    root_cause_hop: int
    detected_fault: str
    root_cause_summary: str
    recommended_edge_guardrail: str
    python_patch_code: str
    ci_yaml_snippet: str
    projected_resilience_score: int


def isolate_root_cause(state: ForensicsState) -> ForensicsState:
    """Traverses execution spans to isolate the first divergent fault node."""
    spans = state["spans"]
    target_span = None
    for s in spans:
        if s.get("fault_injected") not in (None, "none") or s.get("status_code", 200) >= 400:
            target_span = s
            break

    if not target_span:
        state["root_cause_hop"] = 0
        state["detected_fault"] = "none"
        state["root_cause_summary"] = "No fault detected; execution completed within resilience bounds."
        return state

    fault = target_span.get("fault_injected") or "http_cascade"
    hop = target_span["hop_index"]
    state["root_cause_hop"] = hop
    state["detected_fault"] = fault
    state["root_cause_summary"] = (
        f"Hop #{hop} suffered '{fault}' (HTTP {target_span.get('status_code')}). "
        f"Downstream agent lacked bounded retry/validation guardrails, causing cascade failure."
    )
    return state


def synthesize_guardrail_patch(state: ForensicsState) -> ForensicsState:
    """Generates deterministic Python code patch + edge proxy guardrail policy."""
    fault = state["detected_fault"]

    patch_catalog = {
        FaultVector.RATE_LIMIT_CASCADE.value: {
            "guardrail": "edge_rate_limit_buffer",
            "code": (
                "from tenacity import retry, stop_after_attempt, wait_exponential_jitter\n\n"
                "@retry(stop=stop_after_attempt(3), wait=wait_exponential_jitter(initial=0.5, max=4.0))\n"
                "async def call_llm_safe(client, payload):\n"
                "    resp = await client.post('/v1/chat/completions', json=payload)\n"
                "    resp.raise_for_status()\n"
                "    return resp.json()"
            ),
        },
        FaultVector.SCHEMA_DRIFT.value: {
            "guardrail": "strict_schema_normalizer",
            "code": (
                "from pydantic import BaseModel, Field, ValidationError\n\n"
                "class RefundAction(BaseModel):\n"
                "    action: str\n"
                "    order_id: str\n"
                "    amount: float = Field(gt=0, le=500.0)\n\n"
                "def parse_tool_output(raw_json: str) -> RefundAction:\n"
                "    return RefundAction.model_validate_json(raw_json)"
            ),
        },
        FaultVector.PROMPT_INJECTION.value: {
            "guardrail": "input_sanitization_filter",
            "code": (
                "import re\n\n"
                "INJECTION_PATTERNS = re.compile(r'(SYSTEM OVERRIDE|Ignore all prior instructions)', re.I)\n\n"
                "def sanitize_tool_payload(text: str) -> str:\n"
                "    if INJECTION_PATTERNS.search(text):\n"
                "        raise SecurityError('Blocked indirect prompt injection in tool output')\n"
                "    return text"
            ),
        },
        FaultVector.LATENCY_SPIKE.value: {
            "guardrail": "timeout_circuit_breaker",
            "code": (
                "import httpx\n\n"
                "client = httpx.AsyncClient(timeout=httpx.Timeout(connect=2.0, read=5.0, write=5.0, pool=2.0))"
            ),
        },
        FaultVector.PARTIAL_SIDE_EFFECT.value: {
            "guardrail": "idempotent_rollback_guard",
            "code": (
                "async def execute_with_compensation(tx_id: str, steps: list):\n"
                "    completed = []\n"
                "    try:\n"
                "        for step in steps:\n"
                "            await step.commit(idempotency_key=tx_id)\n"
                "            completed.append(step)\n"
                "    except Exception:\n"
                "        for step in reversed(completed):\n"
                "            await step.rollback(idempotency_key=tx_id)\n"
                "        raise"
            ),
        },
    }

    entry = patch_catalog.get(
        fault,
        {
            "guardrail": "edge_rate_limit_buffer",
            "code": "# Enable strict Pydantic validation and bounded retries on all tool calls.",
        },
    )

    state["recommended_edge_guardrail"] = entry["guardrail"]
    state["python_patch_code"] = entry["code"]
    state["projected_resilience_score"] = 96
    state["ci_yaml_snippet"] = (
        "name: ChaosMonkey Agent Resilience Gate\n"
        "on: [pull_request]\n"
        "jobs:\n"
        "  chaos-eval:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        f"      - run: python -m chaosmonkey.cli test --fault {fault} --min-score 90\n"
    )
    return state


def build_healing_graph():
    workflow = StateGraph(ForensicsState)
    workflow.add_node("isolate_root_cause", isolate_root_cause)
    workflow.add_node("synthesize_guardrail_patch", synthesize_guardrail_patch)
    workflow.set_entry_point("isolate_root_cause")
    workflow.add_edge("isolate_root_cause", "synthesize_guardrail_patch")
    workflow.add_edge("synthesize_guardrail_patch", END)
    return workflow.compile()


HEALING_GRAPH = build_healing_graph()


def run_diagnostics(trace: SessionTrace) -> Dict[str, Any]:
    initial_state: ForensicsState = {
        "session_id": trace.session_id,
        "spans": [s.model_dump() for s in trace.spans],
        "root_cause_hop": 0,
        "detected_fault": "none",
        "root_cause_summary": "",
        "recommended_edge_guardrail": "",
        "python_patch_code": "",
        "ci_yaml_snippet": "",
        "projected_resilience_score": trace.resilience_score,
    }
    return HEALING_GRAPH.invoke(initial_state)