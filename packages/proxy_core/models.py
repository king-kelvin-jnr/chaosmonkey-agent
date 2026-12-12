from __future__ import annotations
import time
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class FaultVector(str, Enum):
    NONE = "none"
    RATE_LIMIT_CASCADE = "rate_limit_cascade"        # HTTP 429 / 503 injection
    SCHEMA_DRIFT = "schema_drift"                    # Mutates JSON types / drops keys
    PROMPT_INJECTION = "prompt_injection"            # Appends adversarial payload in tool output
    LATENCY_SPIKE = "latency_spike"                  # Artificial delay / timeout
    PARTIAL_SIDE_EFFECT = "partial_side_effect"      # Fails mid-workflow after prior mutations


class ChaosPolicy(BaseModel):
    enabled: bool = True
    fault_vector: FaultVector = FaultVector.NONE
    probability: float = Field(default=1.0, ge=0.0, le=1.0)
    target_hop: Optional[int] = Field(default=None, description="1-indexed hop to inject fault; None = all")
    latency_ms: int = 8000
    max_loops: int = 4
    max_session_tokens: int = 12000
    active_guardrails: List[str] = Field(default_factory=list)


class TraceSpan(BaseModel):
    span_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    session_id: str
    hop_index: int
    timestamp: float = Field(default_factory=time.time)
    endpoint: str
    request_payload: Dict[str, Any]
    response_payload: Optional[Dict[str, Any]] = None
    status_code: int = 200
    latency_ms: float = 0.0
    tokens_used: int = 0
    fault_injected: FaultVector = FaultVector.NONE
    guardrail_applied: Optional[str] = None
    error_reason: Optional[str] = None


class SessionTrace(BaseModel):
    session_id: str
    status: str = "running"  # running | failed | healed | passed
    total_tokens: int = 0
    resilience_score: int = 100
    spans: List[TraceSpan] = Field(default_factory=list)
    diagnosis: Optional[Dict[str, Any]] = None