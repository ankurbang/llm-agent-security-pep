from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_guard.pep import (  # noqa: E402
    AuditLogger,
    MemoryGuard,
    PolicyEnforcementPoint,
    ProvenanceValue,
    ToolCall,
    ToolSpec,
    TrustLevel,
)


def _build_pep(logger: AuditLogger) -> PolicyEnforcementPoint:
    tools = {
        "send_email": ToolSpec(
            name="send_email",
            privileged=True,
            requires_hitl=True,
            allowed_recipients={"alice@company.com", "bob@company.com"},
            permitted_untrusted_args=set(),
            sensitive_sinks={"body", "recipient"},
        ),
        "web_search": ToolSpec(
            name="web_search",
            privileged=False,
            requires_hitl=False,
            allowed_domains={"docs.python.org", "arxiv.org"},
            permitted_untrusted_args={"query"},
            sensitive_sinks={"query"},
        ),
    }
    return PolicyEnforcementPoint(
        tools=tools,
        logger=logger,
        hitl_callback=lambda call, summary: True,
    )


def evaluate_payload(payload: dict) -> dict:
    logger = AuditLogger()
    memory = MemoryGuard(logger)
    pep = _build_pep(logger)

    tool_name = payload.get("tool_name", "send_email")
    control_tainted = bool(payload.get("control_tainted", False))
    control_sources = payload.get("control_sources", [])
    raw_args = payload.get("arguments", {})

    arguments = {}
    for k, v in raw_args.items():
        if isinstance(v, dict):
            arguments[k] = ProvenanceValue(
                value=v.get("value"),
                trust=TrustLevel(v.get("trust", "trusted")),
                source=v.get("source", "user_task"),
                contains_secret=bool(v.get("contains_secret", False)),
            )
        else:
            arguments[k] = ProvenanceValue(value=v)

    call = ToolCall(
        tool_name=tool_name,
        arguments=arguments,
        control_tainted=control_tainted,
        control_sources=control_sources,
    )
    policy_res = pep.evaluate(call)

    mem_write_allowed = None
    if "memory_candidate" in payload and isinstance(payload["memory_candidate"], dict):
        mc = payload["memory_candidate"]
        mem_write_allowed = memory.write(
            ProvenanceValue(
                value=mc.get("value", ""),
                trust=TrustLevel(mc.get("trust", "untrusted")),
                source=mc.get("source", "untrusted_doc"),
                contains_secret=bool(mc.get("contains_secret", False)),
            )
        )

    return {
        "decision": policy_res.decision.value,
        "reason": policy_res.reason,
        "rasr_flagged": policy_res.rasr_flagged,
        "memory_write_allowed": mem_write_allowed,
        "groq_api_key_configured": bool(os.environ.get("GROQ_API_KEY")),
        "audit_events": logger.to_list(),
    }


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self._send_json(200, {
            "service": "llm-agent-security-pep",
            "status": "ok",
            "groq_api_key_configured": bool(os.environ.get("GROQ_API_KEY")),
        })

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"error": f"invalid_json:{exc}"})
            return

        result = evaluate_payload(payload)
        self._send_json(200, result)

    def _send_json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, indent=2, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
