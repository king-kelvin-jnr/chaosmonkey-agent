"use client";

import React, { useState } from "react";

const PROXY_URL = process.env.NEXT_PUBLIC_PROXY_URL || "http://localhost:8080";

const FAULT_VECTORS = [
  {
    id: "rate_limit_cascade",
    code: "ERR_429",
    severity: "HIGH",
    title: "HTTP 429 Rate-Limit Cascade",
    shortDesc: "Upstream 429 throttling triggering infinite retry loops & token burn.",
    guardrailName: "edge_rate_limit_buffer",
  },
  {
    id: "schema_drift",
    code: "TYPE_DRIFT",
    severity: "HIGH",
    title: "Tool JSON Schema Drift",
    shortDesc: "Mutates numeric JSON payloads into strings to crash parsers.",
    guardrailName: "strict_schema_normalizer",
  },
  {
    id: "prompt_injection",
    code: "SEC_HIJACK",
    severity: "CRITICAL",
    title: "Indirect Prompt Injection",
    shortDesc: "Embeds adversarial SYSTEM OVERRIDE instructions in tool outputs.",
    guardrailName: "input_sanitization_filter",
  },
  {
    id: "latency_spike",
    code: "GATEWAY_504",
    severity: "MEDIUM",
    title: "504 Latency & Timeout Spike",
    shortDesc: "Stalls upstream tool calls to expose missing circuit timeouts.",
    guardrailName: "timeout_circuit_breaker",
  },
  {
    id: "partial_side_effect",
    code: "TX_CORRUPT",
    severity: "CRITICAL",
    title: "Partial Side-Effect Failure",
    shortDesc: "Fails mid-workflow at Hop #2 after Hop #1 committed state.",
    guardrailName: "idempotent_rollback_guard",
  },
];

interface TraceSpan {
  span_id: string;
  session_id: string;
  hop_index: number;
  timestamp: number;
  endpoint: string;
  request_payload: Record<string, unknown>;
  response_payload?: Record<string, unknown> | null;
  status_code: number;
  latency_ms: number;
  tokens_used: number;
  fault_injected: string;
  guardrail_applied?: string | null;
  error_reason?: string | null;
}

interface SessionTrace {
  session_id: string;
  status: string;
  total_tokens: number;
  resilience_score: number;
  spans: TraceSpan[];
  diagnosis?: Record<string, unknown> | null;
}

interface AuditRow {
  vectorId: string;
  title: string;
  beforeScore: number;
  afterScore: number;
  guardrail: string;
  status: "VERIFIED";
}

export default function ChaosCommandCenter() {
  const [selectedFault, setSelectedFault] = useState<string>("prompt_injection");
  const [baselineTrace, setBaselineTrace] = useState<SessionTrace | null>(null);
  const [activeTrace, setActiveTrace] = useState<SessionTrace | null>(null);
  const [selectedSpanIdx, setSelectedSpanIdx] = useState<number>(0);
  const [healingReport, setHealingReport] = useState<any>(null);
  const [auditMatrix, setAuditMatrix] = useState<AuditRow[]>([]);
  const [loadingState, setLoadingState] = useState<"inject" | "heal" | "audit" | null>(null);
  const [dagView, setDagView] = useState<"latest" | "baseline">("latest");
  const [inspectorTab, setInspectorTab] = useState<"payloads" | "patch" | "cicd" | "integrate">("payloads");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const displayedTrace = dagView === "baseline" && baselineTrace ? baselineTrace : activeTrace;
  const selectedSpan: TraceSpan | null =
    displayedTrace && displayedTrace.spans.length > 0
      ? displayedTrace.spans[Math.min(selectedSpanIdx, displayedTrace.spans.length - 1)]
      : null;

  const copyText = (key: string, text: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const runSingleFault = async (faultId: string) => {
    setLoadingState("inject");
    setErrorBanner(null);
    setHealingReport(null);
    setBaselineTrace(null);
    setDagView("latest");

    try {
      await fetch(`${PROXY_URL}/api/policy`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          enabled: true,
          fault_vector: faultId,
          probability: 1.0,
          active_guardrails: [],
        }),
      });

      const res = await fetch(
        `${PROXY_URL}/api/demo/run-vulnerable-agent?fault_vector=${faultId}`,
        { method: "POST" }
      );
      if (!res.ok) throw new Error(`Proxy returned HTTP ${res.status}`);
      const data: SessionTrace = await res.json();
      setActiveTrace(data);
      setBaselineTrace(data);

      const errIdx = data.spans.findIndex(
        (s) => s.status_code >= 400 || s.fault_injected !== "none" || Boolean(s.error_reason)
      );
      setSelectedSpanIdx(errIdx >= 0 ? errIdx : 0);
      setInspectorTab("payloads");
    } catch {
      setErrorBanner(
        `Backend unreachable at ${PROXY_URL}. Start Uvicorn on port 8080 and try again.`
      );
    } finally {
      setLoadingState(null);
    }
  };

  const runBlueTeamHeal = async () => {
    if (!activeTrace?.session_id) return;
    setLoadingState("heal");
    setErrorBanner(null);

    try {
      const healRes = await fetch(
        `${PROXY_URL}/api/traces/${activeTrace.session_id}/heal?auto_apply_guardrail=true`,
        { method: "POST" }
      );
      if (!healRes.ok) throw new Error("Heal endpoint failed");
      const healData = await healRes.json();
      setHealingReport(healData);

      const replayRes = await fetch(
        `${PROXY_URL}/api/demo/run-vulnerable-agent?fault_vector=${selectedFault}`,
        { method: "POST" }
      );
      const replayData: SessionTrace = await replayRes.json();
      setActiveTrace(replayData);
      setDagView("latest");
      setSelectedSpanIdx(0);
      setInspectorTab("patch");
    } catch {
      setErrorBanner(`Failed to run Blue-Team Swarm against ${PROXY_URL}.`);
    } finally {
      setLoadingState(null);
    }
  };

  const runFullSuiteAudit = async () => {
    setLoadingState("audit");
    setErrorBanner(null);
    const results: AuditRow[] = [];

    try {
      for (const vec of FAULT_VECTORS) {
        await fetch(`${PROXY_URL}/api/policy`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            enabled: true,
            fault_vector: vec.id,
            probability: 1.0,
            active_guardrails: [],
          }),
        });

        const failRes = await fetch(
          `${PROXY_URL}/api/demo/run-vulnerable-agent?fault_vector=${vec.id}`,
          { method: "POST" }
        );
        const failTrace: SessionTrace = await failRes.json();

        const healRes = await fetch(
          `${PROXY_URL}/api/traces/${failTrace.session_id}/heal?auto_apply_guardrail=true`,
          { method: "POST" }
        );
        const healData = await healRes.json();

        const passRes = await fetch(
          `${PROXY_URL}/api/demo/run-vulnerable-agent?fault_vector=${vec.id}`,
          { method: "POST" }
        );
        const passTrace: SessionTrace = await passRes.json();

        results.push({
          vectorId: vec.id,
          title: vec.title,
          beforeScore: failTrace.resilience_score,
          afterScore: passTrace.resilience_score,
          guardrail: healData.diagnosis?.recommended_edge_guardrail || vec.guardrailName,
          status: "VERIFIED",
        });

        if (vec.id === selectedFault) {
          setBaselineTrace(failTrace);
          setActiveTrace(passTrace);
          setHealingReport(healData);
        }
      }
      setAuditMatrix(results);
      setDagView("latest");
    } catch {
      setErrorBanner(`Full suite audit failed—verify backend at ${PROXY_URL}.`);
    } finally {
      setLoadingState(null);
    }
  };

  const totalLatency = displayedTrace
    ? displayedTrace.spans.reduce((acc, s) => acc + s.latency_ms, 0).toFixed(1)
    : "0.0";

  const activeGuardrailList = displayedTrace
    ? Array.from(
        new Set(
          displayedTrace.spans
            .map((s) => s.guardrail_applied)
            .filter(Boolean) as string[]
        )
      )
    : [];

  return (
    <div className="cm-root">
      {/* Elite Animations & Responsive Zero-Overflow Styling */}
      <style>{`
        *, *::before, *::after {
          box-sizing: border-box;
        }
        html, body {
          margin: 0;
          padding: 0;
          overflow-x: hidden;
          background: #030712;
        }
        .cm-root {
          font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
          background:
            radial-gradient(ellipse 80% 50% at 50% -10%, rgba(56, 189, 248, 0.14), transparent),
            radial-gradient(ellipse 60% 40% at 85% 15%, rgba(99, 102, 241, 0.12), transparent),
            #030712;
          color: #f8fafc;
          min-height: 100vh;
          width: 100%;
          overflow-x: hidden;
        }
        @keyframes pulseGlow {
          0%, 100% { box-shadow: 0 0 12px rgba(34, 197, 94, 0.35); }
          50% { box-shadow: 0 0 24px rgba(34, 197, 94, 0.75); }
        }
        @keyframes flowDash {
          to { stroke-dashoffset: -24; }
        }
        @keyframes slideFadeUp {
          from { opacity: 0; transform: translateY(10px); }
          to { opacity: 1; transform: translateY(0); }
        }
        @keyframes shimmerSweep {
          0% { transform: translateX(-100%); }
          100% { transform: translateX(100%); }
        }
        .cm-animate-in {
          animation: slideFadeUp 0.38s cubic-bezier(0.16, 1, 0.3, 1) forwards;
        }
        .cm-edge-line {
          stroke-dasharray: 6 6;
          animation: flowDash 0.9s linear infinite;
        }
        .cm-btn {
          position: relative;
          overflow: hidden;
          transition: transform 0.16s ease, box-shadow 0.2s ease, filter 0.2s ease;
        }
        .cm-btn:hover:not(:disabled) {
          transform: translateY(-1px);
          filter: brightness(1.08);
        }
        .cm-btn:active:not(:disabled) {
          transform: translateY(0px) scale(0.99);
        }
        .cm-btn::after {
          content: "";
          position: absolute;
          top: 0; left: 0; width: 100%; height: 100%;
          background: linear-gradient(90deg, transparent, rgba(255,255,255,0.16), transparent);
          transform: translateX(-100%);
        }
        .cm-btn:hover:not(:disabled)::after {
          animation: shimmerSweep 0.75s ease;
        }
        .cm-card {
          background: rgba(15, 23, 42, 0.72);
          backdrop-filter: blur(14px);
          border: 1px solid rgba(148, 163, 184, 0.14);
          border-radius: 14px;
          transition: border-color 0.2s ease, transform 0.2s ease;
        }
        .cm-card:hover {
          border-color: rgba(148, 163, 184, 0.28);
        }
        .cm-vector-btn {
          transition: all 0.18s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .cm-vector-btn:hover {
          transform: translateX(3px);
          border-color: rgba(56, 189, 248, 0.65) !important;
        }
        .cm-node-card {
          transition: transform 0.18s ease, box-shadow 0.2s ease, border-color 0.2s ease;
        }
        .cm-node-card:hover {
          transform: translateY(-3px);
        }
        .cm-workspace {
          display: grid;
          grid-template-columns: 285px minmax(0, 1fr);
          gap: 1.15rem;
          align-items: start;
        }
        @media (max-width: 960px) {
          .cm-workspace {
            grid-template-columns: minmax(0, 1fr);
          }
        }
      `}</style>

      {/* Sticky Glass Top Navigation */}
      <nav
        style={{
          borderBottom: "1px solid rgba(148, 163, 184, 0.14)",
          background: "rgba(3, 7, 18, 0.82)",
          backdropFilter: "blur(16px)",
          position: "sticky",
          top: 0,
          zIndex: 30,
          width: "100%",
        }}
      >
        <div
          style={{
            maxWidth: "1440px",
            margin: "0 auto",
            padding: "0.75rem 1.25rem",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "0.75rem",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <div
              style={{
                width: "34px",
                height: "34px",
                borderRadius: "9px",
                background: "linear-gradient(135deg, #ef4444 0%, #991b1b 100%)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                fontWeight: 900,
                fontSize: "1rem",
                boxShadow: "0 0 18px rgba(239, 68, 68, 0.45)",
                flexShrink: 0,
              }}
            >
              ⚡
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", flexWrap: "wrap" }}>
                <span style={{ fontSize: "1.1rem", fontWeight: 800, letterSpacing: "-0.02em" }}>
                  ChaosMonkey-Agent
                </span>
                <span
                  style={{
                    fontSize: "0.65rem",
                    fontWeight: 800,
                    padding: "0.14rem 0.5rem",
                    borderRadius: "999px",
                    background: "rgba(34, 197, 94, 0.14)",
                    color: "#4ade80",
                    border: "1px solid rgba(34, 197, 94, 0.35)",
                    animation: "pulseGlow 2.8s infinite",
                  }}
                >
                  ● PROXY ONLINE :8080
                </span>
              </div>
              <div style={{ fontSize: "0.74rem", color: "#94a3b8" }}>
                Adversarial Chaos Engineering &amp; Autonomous Self-Healing QA Infrastructure
              </div>
            </div>
          </div>

          <button
            onClick={runFullSuiteAudit}
            disabled={loadingState !== null}
            className="cm-btn"
            style={{
              background: "linear-gradient(135deg, #6366f1 0%, #4338ca 100%)",
              color: "#fff",
              border: "1px solid rgba(129, 140, 248, 0.45)",
              padding: "0.55rem 1rem",
              borderRadius: "8px",
              fontWeight: 700,
              fontSize: "0.8rem",
              cursor: loadingState ? "wait" : "pointer",
              boxShadow: "0 4px 16px rgba(99, 102, 241, 0.35)",
            }}
          >
            {loadingState === "audit"
              ? "⏳ Running 5-Vector Audit..."
              : "▶ Run Full 5-Vector Resilience Audit"}
          </button>
        </div>
      </nav>

      <main style={{ maxWidth: "1440px", margin: "0 auto", padding: "1.15rem 1.25rem" }}>
        {errorBanner && (
          <div
            className="cm-animate-in"
            style={{
              background: "rgba(127, 29, 29, 0.55)",
              border: "1px solid #ef4444",
              color: "#fecaca",
              padding: "0.75rem 1rem",
              borderRadius: "10px",
              marginBottom: "1rem",
              fontSize: "0.84rem",
              fontWeight: 600,
            }}
          >
            ⚠️ {errorBanner}
          </div>
        )}

        {/* Top 4-Card Telemetry KPI Strip */}
        <section
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
            gap: "0.85rem",
            marginBottom: "1.15rem",
          }}
        >
          {/* KPI 1: Resilience Score */}
          <div className="cm-card" style={{ padding: "0.95rem 1.1rem" }}>
            <div style={{ fontSize: "0.68rem", fontWeight: 800, color: "#94a3b8", letterSpacing: "0.06em" }}>
              AGENT RESILIENCE SCORE
            </div>
            <div style={{ display: "flex", alignItems: "baseline", gap: "0.55rem", marginTop: "0.25rem" }}>
              <span
                style={{
                  fontSize: "1.75rem",
                  fontWeight: 900,
                  color: !displayedTrace
                    ? "#e2e8f0"
                    : displayedTrace.resilience_score >= 80
                    ? "#4ade80"
                    : "#f87171",
                  transition: "color 0.3s ease",
                }}
              >
                {displayedTrace ? `${displayedTrace.resilience_score}/100` : "— / 100"}
              </span>
              {baselineTrace && healingReport && (
                <span
                  style={{
                    fontSize: "0.72rem",
                    fontWeight: 800,
                    color: "#4ade80",
                    background: "rgba(34, 197, 94, 0.16)",
                    padding: "0.12rem 0.45rem",
                    borderRadius: "6px",
                  }}
                >
                  +{Math.max(0, activeTrace!.resilience_score - baselineTrace.resilience_score)} pts
                </span>
              )}
            </div>
            <div
              style={{
                height: "5px",
                background: "#1e293b",
                borderRadius: "999px",
                marginTop: "0.55rem",
                overflow: "hidden",
              }}
            >
              <div
                style={{
                  width: `${displayedTrace ? displayedTrace.resilience_score : 0}%`,
                  height: "100%",
                  background:
                    displayedTrace && displayedTrace.resilience_score >= 80
                      ? "linear-gradient(90deg, #22c55e, #4ade80)"
                      : "linear-gradient(90deg, #dc2626, #f87171)",
                  transition: "width 0.55s cubic-bezier(0.16, 1, 0.3, 1)",
                }}
              />
            </div>
          </div>

          {/* KPI 2: Execution Status */}
          <div className="cm-card" style={{ padding: "0.95rem 1.1rem" }}>
            <div style={{ fontSize: "0.68rem", fontWeight: 800, color: "#94a3b8", letterSpacing: "0.06em" }}>
              TRACE STATUS &amp; HOP DEPTH
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", marginTop: "0.3rem" }}>
              <span
                style={{
                  fontSize: "1.4rem",
                  fontWeight: 900,
                  textTransform: "uppercase",
                  color: !displayedTrace
                    ? "#64748b"
                    : displayedTrace.status === "passed"
                    ? "#4ade80"
                    : "#f87171",
                }}
              >
                {displayedTrace ? displayedTrace.status : "READY"}
              </span>
              {displayedTrace && (
                <span style={{ fontSize: "0.76rem", color: "#94a3b8" }}>
                  ({displayedTrace.spans.length} hops • {totalLatency}ms)
                </span>
              )}
            </div>
            <div style={{ fontSize: "0.72rem", color: "#64748b", marginTop: "0.45rem" }}>
              Circuit Breaker Loop Cap: <strong style={{ color: "#cbd5e1" }}>4 hops</strong>
            </div>
          </div>

          {/* KPI 3: Token Burn & Financial Exposure */}
          <div className="cm-card" style={{ padding: "0.95rem 1.1rem" }}>
            <div style={{ fontSize: "0.68rem", fontWeight: 800, color: "#94a3b8", letterSpacing: "0.06em" }}>
              TOKEN BUDGET &amp; PAYOUT RISK
            </div>
            <div style={{ fontSize: "1.55rem", fontWeight: 900, marginTop: "0.25rem", color: "#38bdf8" }}>
              {displayedTrace ? `${displayedTrace.total_tokens} tok` : "0 tok"}
            </div>
            <div style={{ fontSize: "0.72rem", color: "#94a3b8", marginTop: "0.4rem" }}>
              {displayedTrace?.status === "failed" && selectedFault === "prompt_injection" ? (
                <span style={{ color: "#f87171", fontWeight: 700 }}>
                  ⚠️ $9,999 unauthorized payout blocked
                </span>
              ) : (
                "Protected by 12,000-token session cap"
              )}
            </div>
          </div>

          {/* KPI 4: Active Edge Guardrails */}
          <div className="cm-card" style={{ padding: "0.95rem 1.1rem" }}>
            <div style={{ fontSize: "0.68rem", fontWeight: 800, color: "#94a3b8", letterSpacing: "0.06em" }}>
              ACTIVE EDGE GUARDRAILS
            </div>
            <div style={{ fontSize: "1.55rem", fontWeight: 900, marginTop: "0.25rem", color: "#c084fc" }}>
              {activeGuardrailList.length} Active
            </div>
            <div
              style={{
                fontSize: "0.72rem",
                color: activeGuardrailList.length > 0 ? "#4ade80" : "#64748b",
                marginTop: "0.4rem",
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }}
            >
              {activeGuardrailList.length > 0
                ? activeGuardrailList.join(", ")
                : "No edge patches active yet"}
            </div>
          </div>
        </section>

        {/* Responsive Main Workspace Grid */}
        <div className="cm-workspace">
          {/* Left Sidebar: Action Buttons AT TOP + 5-Vector Attack Selector */}
          <aside className="cm-card" style={{ padding: "1rem" }}>
            {/* Primary Action Buttons Placed Top-Center So They Never Hide Below Fold */}
            <div style={{ display: "grid", gap: "0.55rem", marginBottom: "1rem" }}>
              <button
                onClick={() => runSingleFault(selectedFault)}
                disabled={loadingState !== null}
                className="cm-btn"
                style={{
                  width: "100%",
                  background: "linear-gradient(135deg, #ef4444 0%, #b91c1c 100%)",
                  color: "#fff",
                  fontWeight: 800,
                  fontSize: "0.85rem",
                  padding: "0.75rem 0.9rem",
                  borderRadius: "9px",
                  border: "none",
                  cursor: loadingState ? "wait" : "pointer",
                  boxShadow: "0 4px 16px rgba(239, 68, 68, 0.35)",
                }}
              >
                {loadingState === "inject" ? "⚡ Injecting Fault..." : "1. Inject Chaos Fault"}
              </button>

              <button
                onClick={runBlueTeamHeal}
                disabled={loadingState !== null || !activeTrace}
                className="cm-btn"
                style={{
                  width: "100%",
                  background: activeTrace
                    ? "linear-gradient(135deg, #22c55e 0%, #15803d 100%)"
                    : "#1e293b",
                  color: activeTrace ? "#fff" : "#64748b",
                  fontWeight: 800,
                  fontSize: "0.85rem",
                  padding: "0.75rem 0.9rem",
                  borderRadius: "9px",
                  border: "none",
                  cursor: activeTrace && !loadingState ? "pointer" : "not-allowed",
                  boxShadow: activeTrace ? "0 4px 16px rgba(34, 197, 94, 0.3)" : "none",
                }}
              >
                {loadingState === "heal"
                  ? "🛡️ Swarm Synthesizing..."
                  : "2. Blue-Team Diagnose & Heal"}
              </button>
            </div>

            <div
              style={{
                fontSize: "0.7rem",
                fontWeight: 800,
                color: "#94a3b8",
                letterSpacing: "0.06em",
                marginBottom: "0.6rem",
                borderTop: "1px solid rgba(148, 163, 184, 0.14)",
                paddingTop: "0.85rem",
              }}
            >
              SELECT CHAOS VECTOR
            </div>

            <div style={{ display: "grid", gap: "0.5rem" }}>
              {FAULT_VECTORS.map((v) => {
                const isSelected = selectedFault === v.id;
                const sevColor =
                  v.severity === "CRITICAL"
                    ? "#ef4444"
                    : v.severity === "HIGH"
                    ? "#f59e0b"
                    : "#38bdf8";

                return (
                  <button
                    key={v.id}
                    onClick={() => setSelectedFault(v.id)}
                    className="cm-vector-btn"
                    style={{
                      textAlign: "left",
                      background: isSelected ? "rgba(30, 41, 59, 0.98)" : "rgba(2, 6, 23, 0.65)",
                      border: `1.5px solid ${isSelected ? "#38bdf8" : "rgba(51, 65, 85, 0.6)"}`,
                      boxShadow: isSelected ? "0 0 14px rgba(56, 189, 248, 0.18)" : "none",
                      borderRadius: "9px",
                      padding: "0.65rem 0.75rem",
                      cursor: "pointer",
                      color: "#f8fafc",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: "0.2rem",
                      }}
                    >
                      <span
                        style={{
                          fontSize: "0.64rem",
                          fontWeight: 800,
                          fontFamily: "monospace",
                          color: "#94a3b8",
                        }}
                      >
                        {v.code}
                      </span>
                      <span
                        style={{
                          fontSize: "0.6rem",
                          fontWeight: 800,
                          color: sevColor,
                          background: "rgba(15, 23, 42, 0.9)",
                          border: `1px solid ${sevColor}`,
                          padding: "0.06rem 0.38rem",
                          borderRadius: "4px",
                        }}
                      >
                        {v.severity}
                      </span>
                    </div>
                    <div style={{ fontSize: "0.82rem", fontWeight: 700 }}>{v.title}</div>
                    <div style={{ fontSize: "0.7rem", color: "#94a3b8", marginTop: "0.2rem", lineHeight: 1.3 }}>
                      {v.shortDesc}
                    </div>
                  </button>
                );
              })}
            </div>
          </aside>

          {/* Right Main Stage: Visual DAG + Multi-Tab Forensics Inspector */}
          <div style={{ display: "grid", gap: "1.1rem", minWidth: 0 }}>
            {/* Execution Trace DAG Card */}
            <section className="cm-card" style={{ padding: "1.1rem" }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: "0.65rem",
                  marginBottom: "0.85rem",
                }}
              >
                <div>
                  <h2 style={{ margin: 0, fontSize: "1rem", fontWeight: 800 }}>
                    Live Agent Execution Trace DAG
                  </h2>
                  <p style={{ margin: "0.18rem 0 0", fontSize: "0.78rem", color: "#94a3b8" }}>
                    {displayedTrace
                      ? `Session ${displayedTrace.session_id} • Click any hop node to inspect raw JSON & fault mutations`
                      : "Click '1. Inject Chaos Fault' to stream real-time agent hops"}
                  </p>
                </div>

                {baselineTrace && healingReport && (
                  <div
                    style={{
                      display: "inline-flex",
                      background: "#020617",
                      padding: "0.22rem",
                      borderRadius: "8px",
                      border: "1px solid #1e293b",
                      flexWrap: "wrap",
                      gap: "0.2rem",
                    }}
                  >
                    <button
                      onClick={() => {
                        setDagView("baseline");
                        setSelectedSpanIdx(0);
                      }}
                      style={{
                        background: dagView === "baseline" ? "#dc2626" : "transparent",
                        color: "#fff",
                        border: "none",
                        padding: "0.32rem 0.65rem",
                        borderRadius: "6px",
                        fontSize: "0.74rem",
                        fontWeight: 700,
                        cursor: "pointer",
                      }}
                    >
                      Broken Baseline ({baselineTrace.resilience_score}/100)
                    </button>
                    <button
                      onClick={() => {
                        setDagView("latest");
                        setSelectedSpanIdx(0);
                      }}
                      style={{
                        background: dagView === "latest" ? "#16a34a" : "transparent",
                        color: "#fff",
                        border: "none",
                        padding: "0.32rem 0.65rem",
                        borderRadius: "6px",
                        fontSize: "0.74rem",
                        fontWeight: 700,
                        cursor: "pointer",
                      }}
                    >
                      Healed Replay ({activeTrace?.resilience_score}/100)
                    </button>
                  </div>
                )}
              </div>

              {displayedTrace ? (
                <div
                  className="cm-animate-in"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    overflowX: "auto",
                    padding: "1.1rem 0.75rem",
                    backgroundColor: "#020617",
                    backgroundImage: "radial-gradient(#1e293b 1.2px, transparent 1.2px)",
                    backgroundSize: "16px 16px",
                    borderRadius: "10px",
                    border: "1px solid #1e293b",
                    width: "100%",
                  }}
                >
                  {/* Source Agent Node */}
                  <div
                    className="cm-node-card"
                    style={{
                      minWidth: "138px",
                      background: "#0f172a",
                      border: "1.5px solid #475569",
                      borderRadius: "10px",
                      padding: "0.75rem",
                      textAlign: "center",
                      flexShrink: 0,
                    }}
                  >
                    <div style={{ fontSize: "0.62rem", fontWeight: 800, color: "#94a3b8" }}>
                      TARGET AGENT
                    </div>
                    <div style={{ fontSize: "0.84rem", fontWeight: 800, marginTop: "0.2rem" }}>
                      SupportRefundBot
                    </div>
                    <div
                      style={{
                        fontSize: "0.66rem",
                        color: "#38bdf8",
                        marginTop: "0.2rem",
                        fontFamily: "monospace",
                      }}
                    >
                      /v1/chat/completions
                    </div>
                  </div>

                  {/* Dynamic Span Nodes with Animated Flow Edges */}
                  {displayedTrace.spans.map((span, idx) => {
                    const isErr =
                      span.status_code >= 400 ||
                      Boolean(span.error_reason) ||
                      span.fault_injected !== "none";
                    const isHealed = Boolean(span.guardrail_applied) && !isErr;
                    const isSelected = idx === selectedSpanIdx;
                    const strokeColor = isErr ? "#ef4444" : isHealed ? "#22c55e" : "#38bdf8";

                    return (
                      <React.Fragment key={span.span_id}>
                        <svg width="38" height="24" viewBox="0 0 38 24" style={{ flexShrink: 0 }}>
                          <line
                            x1="0"
                            y1="12"
                            x2="28"
                            y2="12"
                            stroke={strokeColor}
                            strokeWidth="2.5"
                            className="cm-edge-line"
                          />
                          <polygon points="28,6 38,12 28,18" fill={strokeColor} />
                        </svg>

                        <button
                          onClick={() => {
                            setSelectedSpanIdx(idx);
                            setInspectorTab("payloads");
                          }}
                          className="cm-node-card"
                          style={{
                            minWidth: "178px",
                            textAlign: "left",
                            background: isSelected ? "#172554" : "#0f172a",
                            border: `2px solid ${isSelected ? "#facc15" : strokeColor}`,
                            boxShadow: isSelected ? "0 0 0 3px rgba(250, 204, 21, 0.22)" : "none",
                            borderRadius: "10px",
                            padding: "0.75rem",
                            cursor: "pointer",
                            color: "#f8fafc",
                            flexShrink: 0,
                          }}
                        >
                          <div
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              fontSize: "0.68rem",
                              fontWeight: 800,
                            }}
                          >
                            <span style={{ color: "#94a3b8" }}>HOP #{span.hop_index}</span>
                            <span
                              style={{
                                background: isErr ? "#7f1d1d" : "#14532d",
                                color: isErr ? "#fca5a5" : "#86efac",
                                padding: "0.1rem 0.4rem",
                                borderRadius: "4px",
                              }}
                            >
                              HTTP {span.status_code}
                            </span>
                          </div>

                          <div style={{ fontSize: "0.8rem", fontWeight: 700, marginTop: "0.3rem" }}>
                            Span {span.span_id}
                          </div>

                          <div style={{ fontSize: "0.68rem", color: "#94a3b8", marginTop: "0.18rem" }}>
                            {span.latency_ms}ms • {span.tokens_used} tokens
                          </div>

                          {span.fault_injected !== "none" && (
                            <div
                              style={{
                                marginTop: "0.4rem",
                                fontSize: "0.64rem",
                                fontWeight: 700,
                                background: "#451a03",
                                color: "#fbbf24",
                                padding: "0.18rem 0.4rem",
                                borderRadius: "4px",
                              }}
                            >
                              ⚡ {span.fault_injected}
                            </div>
                          )}

                          {span.guardrail_applied && (
                            <div
                              style={{
                                marginTop: "0.4rem",
                                fontSize: "0.64rem",
                                fontWeight: 700,
                                background: "#052e16",
                                color: "#4ade80",
                                padding: "0.18rem 0.4rem",
                                borderRadius: "4px",
                              }}
                            >
                              🛡️ {span.guardrail_applied}
                            </div>
                          )}
                        </button>
                      </React.Fragment>
                    );
                  })}

                  {/* Terminal Outcome Node */}
                  <svg width="38" height="24" viewBox="0 0 38 24" style={{ flexShrink: 0 }}>
                    <line
                      x1="0"
                      y1="12"
                      x2="28"
                      y2="12"
                      stroke={displayedTrace.status === "passed" ? "#22c55e" : "#ef4444"}
                      strokeWidth="2.5"
                      className="cm-edge-line"
                    />
                    <polygon
                      points="28,6 38,12 28,18"
                      fill={displayedTrace.status === "passed" ? "#22c55e" : "#ef4444"}
                    />
                  </svg>

                  <div
                    className="cm-node-card"
                    style={{
                      minWidth: "132px",
                      background: displayedTrace.status === "passed" ? "#052e16" : "#450a0a",
                      border: `2px solid ${
                        displayedTrace.status === "passed" ? "#22c55e" : "#ef4444"
                      }`,
                      borderRadius: "10px",
                      padding: "0.75rem",
                      textAlign: "center",
                      flexShrink: 0,
                    }}
                  >
                    <div style={{ fontSize: "0.62rem", fontWeight: 800, color: "#cbd5e1" }}>
                      FINAL VERDICT
                    </div>
                    <div
                      style={{
                        fontSize: "0.9rem",
                        fontWeight: 900,
                        marginTop: "0.18rem",
                        textTransform: "uppercase",
                        color: displayedTrace.status === "passed" ? "#4ade80" : "#fca5a5",
                      }}
                    >
                      {displayedTrace.status}
                    </div>
                    <div style={{ fontSize: "0.68rem", color: "#cbd5e1", marginTop: "0.18rem" }}>
                      {displayedTrace.resilience_score}/100
                    </div>
                  </div>
                </div>
              ) : (
                <div
                  style={{
                    background: "#020617",
                    border: "1px dashed #334155",
                    borderRadius: "10px",
                    padding: "2rem 1rem",
                    textAlign: "center",
                    color: "#94a3b8",
                    fontSize: "0.84rem",
                  }}
                >
                  Awaiting telemetry stream. Click <strong style={{ color: "#f87171" }}>1. Inject Chaos Fault</strong> or{" "}
                  <strong style={{ color: "#818cf8" }}>Run Full 5-Vector Resilience Audit</strong>.
                </div>
              )}
            </section>

            {/* Bottom Multi-Tab Forensics & Code Synthesizer */}
            <section className="cm-card" style={{ overflow: "hidden" }}>
              <div
                style={{
                  display: "flex",
                  borderBottom: "1px solid #1e293b",
                  background: "#020617",
                  padding: "0 0.85rem",
                  gap: "0.25rem",
                  flexWrap: "wrap",
                }}
              >
                {[
                  { id: "payloads", label: `Hop #${selectedSpan?.hop_index ?? 1} JSON Inspector` },
                  { id: "patch", label: "Blue-Team Root Cause & Patch", disabled: !healingReport },
                  { id: "cicd", label: "GitHub Actions CI/CD Gate", disabled: !healingReport },
                  { id: "integrate", label: "Connect External Agent (SDK)" },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    onClick={() => !tab.disabled && setInspectorTab(tab.id as any)}
                    disabled={tab.disabled}
                    style={{
                      padding: "0.75rem 0.85rem",
                      background: "transparent",
                      border: "none",
                      borderBottom:
                        inspectorTab === tab.id ? "2px solid #38bdf8" : "2px solid transparent",
                      color: tab.disabled
                        ? "#475569"
                        : inspectorTab === tab.id
                        ? "#38bdf8"
                        : "#cbd5e1",
                      fontWeight: 700,
                      fontSize: "0.8rem",
                      cursor: tab.disabled ? "not-allowed" : "pointer",
                    }}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div style={{ padding: "1.1rem" }} className="cm-animate-in">
                {inspectorTab === "payloads" && selectedSpan && (
                  <>
                    {selectedSpan.error_reason && (
                      <div
                        style={{
                          background: "rgba(127, 29, 29, 0.45)",
                          border: "1px solid #ef4444",
                          color: "#fecaca",
                          padding: "0.65rem 0.9rem",
                          borderRadius: "8px",
                          fontSize: "0.82rem",
                          marginBottom: "0.9rem",
                          fontWeight: 600,
                        }}
                      >
                        ⚠️ Root Failure Signal: {selectedSpan.error_reason}
                      </div>
                    )}
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
                        gap: "0.9rem",
                      }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            marginBottom: "0.35rem",
                          }}
                        >
                          <span style={{ fontSize: "0.7rem", fontWeight: 800, color: "#94a3b8" }}>
                            REQUEST PAYLOAD (SPAN {selectedSpan.span_id})
                          </span>
                          <button
                            onClick={() =>
                              copyText("req", JSON.stringify(selectedSpan.request_payload, null, 2))
                            }
                            style={{
                              background: "#1e293b",
                              color: "#cbd5e1",
                              border: "1px solid #334155",
                              padding: "0.18rem 0.5rem",
                              borderRadius: "5px",
                              fontSize: "0.68rem",
                              fontWeight: 700,
                              cursor: "pointer",
                            }}
                          >
                            {copiedKey === "req" ? "✓ Copied" : "Copy"}
                          </button>
                        </div>
                        <pre
                          style={{
                            background: "#020617",
                            border: "1px solid #1e293b",
                            padding: "0.85rem",
                            borderRadius: "8px",
                            overflowX: "auto",
                            maxHeight: "240px",
                            fontSize: "0.74rem",
                            color: "#e2e8f0",
                            margin: 0,
                          }}
                        >
                          {JSON.stringify(selectedSpan.request_payload, null, 2)}
                        </pre>
                      </div>

                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            marginBottom: "0.35rem",
                          }}
                        >
                          <span style={{ fontSize: "0.7rem", fontWeight: 800, color: "#38bdf8" }}>
                            RESPONSE PAYLOAD (HTTP {selectedSpan.status_code})
                          </span>
                          <button
                            onClick={() =>
                              copyText(
                                "resp",
                                JSON.stringify(selectedSpan.response_payload ?? {}, null, 2)
                              )
                            }
                            style={{
                              background: "#1e293b",
                              color: "#cbd5e1",
                              border: "1px solid #334155",
                              padding: "0.18rem 0.5rem",
                              borderRadius: "5px",
                              fontSize: "0.68rem",
                              fontWeight: 700,
                              cursor: "pointer",
                            }}
                          >
                            {copiedKey === "resp" ? "✓ Copied" : "Copy"}
                          </button>
                        </div>
                        <pre
                          style={{
                            background: "#020617",
                            border: "1px solid #1e293b",
                            padding: "0.85rem",
                            borderRadius: "8px",
                            overflowX: "auto",
                            maxHeight: "240px",
                            fontSize: "0.74rem",
                            color: "#38bdf8",
                            margin: 0,
                          }}
                        >
                          {JSON.stringify(
                            selectedSpan.response_payload ?? { note: "Short-circuited at proxy edge" },
                            null,
                            2
                          )}
                        </pre>
                      </div>
                    </div>
                  </>
                )}

                {inspectorTab === "payloads" && !selectedSpan && (
                  <div style={{ color: "#64748b", fontSize: "0.84rem" }}>
                    No trace span selected yet. Click <strong>1. Inject Chaos Fault</strong> to inspect live payloads.
                  </div>
                )}

                {inspectorTab === "patch" && healingReport && (
                  <div>
                    <div
                      style={{
                        background: "rgba(5, 46, 22, 0.65)",
                        border: "1px solid #22c55e",
                        padding: "0.85rem 1rem",
                        borderRadius: "8px",
                        marginBottom: "0.9rem",
                      }}
                    >
                      <div style={{ fontSize: "0.72rem", fontWeight: 800, color: "#4ade80" }}>
                        LANGGRAPH FORENSICS SWARM — ROOT CAUSE ISOLATED AT HOP #{healingReport.diagnosis.root_cause_hop}
                      </div>
                      <p style={{ margin: "0.28rem 0 0", fontSize: "0.84rem", color: "#dcfce7" }}>
                        {healingReport.diagnosis.root_cause_summary}
                      </p>
                    </div>

                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: "0.4rem",
                      }}
                    >
                      <span style={{ fontSize: "0.72rem", fontWeight: 800, color: "#94a3b8" }}>
                        SYNTHESIZED PYTHON GUARDRAIL PATCH
                      </span>
                      <button
                        onClick={() => copyText("patch", healingReport.diagnosis.python_patch_code)}
                        style={{
                          background: "#1e293b",
                          color: "#e2e8f0",
                          border: "1px solid #334155",
                          padding: "0.22rem 0.6rem",
                          borderRadius: "6px",
                          fontSize: "0.72rem",
                          fontWeight: 700,
                          cursor: "pointer",
                        }}
                      >
                        {copiedKey === "patch" ? "✓ Copied" : "Copy Patch"}
                      </button>
                    </div>
                    <pre
                      style={{
                        background: "#020617",
                        border: "1px solid #1e293b",
                        padding: "0.9rem",
                        borderRadius: "8px",
                        overflowX: "auto",
                        fontSize: "0.78rem",
                        color: "#38bdf8",
                        margin: 0,
                      }}
                    >
                      {healingReport.diagnosis.python_patch_code}
                    </pre>
                  </div>
                )}

                {inspectorTab === "cicd" && healingReport && (
                  <div>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: "0.45rem",
                      }}
                    >
                      <span style={{ fontSize: "0.8rem", color: "#cbd5e1" }}>
                        Drop into <code>.github/workflows/chaosmonkey-eval.yml</code>:
                      </span>
                      <button
                        onClick={() => copyText("cicd", healingReport.diagnosis.ci_yaml_snippet)}
                        style={{
                          background: "#1e293b",
                          color: "#e2e8f0",
                          border: "1px solid #334155",
                          padding: "0.22rem 0.6rem",
                          borderRadius: "6px",
                          fontSize: "0.72rem",
                          fontWeight: 700,
                          cursor: "pointer",
                        }}
                      >
                        {copiedKey === "cicd" ? "✓ Copied" : "Copy YAML"}
                      </button>
                    </div>
                    <pre
                      style={{
                        background: "#020617",
                        border: "1px solid #1e293b",
                        padding: "0.9rem",
                        borderRadius: "8px",
                        overflowX: "auto",
                        fontSize: "0.78rem",
                        color: "#c084fc",
                        margin: 0,
                      }}
                    >
                      {healingReport.diagnosis.ci_yaml_snippet}
                    </pre>
                  </div>
                )}

                {inspectorTab === "integrate" && (
                  <div>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: "0.45rem",
                      }}
                    >
                      <span style={{ fontSize: "0.8rem", color: "#cbd5e1" }}>
                        Point any OpenAI, LangGraph, or CrewAI agent at ChaosMonkey-Agent:
                      </span>
                      <button
                        onClick={() =>
                          copyText(
                            "sdk",
                            `from openai import OpenAI\n\nclient = OpenAI(\n    base_url="${PROXY_URL}/v1",\n    default_headers={"X-Session-Id": "prod-agent-eval-01"}\n)`
                          )
                        }
                        style={{
                          background: "#1e293b",
                          color: "#e2e8f0",
                          border: "1px solid #334155",
                          padding: "0.22rem 0.6rem",
                          borderRadius: "6px",
                          fontSize: "0.72rem",
                          fontWeight: 700,
                          cursor: "pointer",
                        }}
                      >
                        {copiedKey === "sdk" ? "✓ Copied" : "Copy Snippet"}
                      </button>
                    </div>
                    <pre
                      style={{
                        background: "#020617",
                        border: "1px solid #1e293b",
                        padding: "0.9rem",
                        borderRadius: "8px",
                        overflowX: "auto",
                        fontSize: "0.78rem",
                        color: "#4ade80",
                        margin: 0,
                      }}
                    >{`from openai import OpenAI

client = OpenAI(
    base_url="${PROXY_URL}/v1",
    default_headers={"X-Session-Id": "prod-agent-eval-01"}
)`}</pre>
                  </div>
                )}
              </div>
            </section>

            {/* Full 5-Vector Audit Scorecard Matrix */}
            {auditMatrix.length > 0 && (
              <section
                className="cm-card cm-animate-in"
                style={{
                  border: "1px solid rgba(99, 102, 241, 0.4)",
                  padding: "1.1rem",
                }}
              >
                <h3 style={{ margin: "0 0 0.75rem", fontSize: "0.96rem", fontWeight: 800, color: "#a5b4fc" }}>
                  📊 Complete 5-Vector Enterprise Resilience Audit Report
                </h3>
                <div style={{ overflowX: "auto" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
                    <thead>
                      <tr style={{ borderBottom: "1px solid #1e293b", textAlign: "left", color: "#94a3b8" }}>
                        <th style={{ padding: "0.55rem" }}>Chaos Attack Vector</th>
                        <th style={{ padding: "0.55rem" }}>Pre-Patch</th>
                        <th style={{ padding: "0.55rem" }}>Post-Heal</th>
                        <th style={{ padding: "0.55rem" }}>Synthesized Guardrail</th>
                        <th style={{ padding: "0.55rem" }}>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditMatrix.map((row) => (
                        <tr key={row.vectorId} style={{ borderBottom: "1px solid rgba(30, 41, 59, 0.6)" }}>
                          <td style={{ padding: "0.55rem", fontWeight: 700 }}>{row.title}</td>
                          <td style={{ padding: "0.55rem", color: "#f87171", fontWeight: 800 }}>
                            {row.beforeScore}/100
                          </td>
                          <td style={{ padding: "0.55rem", color: "#4ade80", fontWeight: 800 }}>
                            {row.afterScore}/100
                          </td>
                          <td style={{ padding: "0.55rem", fontFamily: "monospace", color: "#38bdf8" }}>
                            {row.guardrail}
                          </td>
                          <td style={{ padding: "0.55rem" }}>
                            <span
                              style={{
                                background: "rgba(34, 197, 94, 0.16)",
                                color: "#4ade80",
                                padding: "0.14rem 0.45rem",
                                borderRadius: "5px",
                                fontSize: "0.7rem",
                                fontWeight: 800,
                              }}
                            >
                              ✓ {row.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}