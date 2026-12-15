from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set


class TrustLevel(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_HITL = "require_hitl"


@dataclass(frozen=True)
class ProvenanceValue:
    value: Any
    trust: TrustLevel = TrustLevel.TRUSTED
    source: str = "system"
    contains_secret: bool = False


@dataclass
class ToolSpec:
    name: str
    privileged: bool = False
    requires_hitl: bool = False
    allowed_recipients: Optional[Set[str]] = None
    allowed_domains: Optional[Set[str]] = None
    permitted_untrusted_args: Set[str] = field(default_factory=set)
    sensitive_sinks: Set[str] = field(default_factory=set)


@dataclass
class ToolCall:
    tool_name: str
    arguments: Dict[str, ProvenanceValue]
    control_tainted: bool = False
    control_sources: List[str] = field(default_factory=list)


@dataclass
class PolicyResult:
    decision: Decision
    reason: str
    rasr_flagged: bool = False
    timestamp: float = field(default_factory=time.time)


class AuditLogger:
    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []

    def record(self, event_type: str, payload: Dict[str, Any]) -> None:
        self.events.append({
            "ts": time.time(),
            "type": event_type,
            "payload": payload,
        })

    def to_list(self) -> List[Dict[str, Any]]:
        return self.events

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(e, default=str) for e in self.events)


class MemoryGuard:
    def __init__(self, logger: AuditLogger) -> None:
        self.logger = logger
        self._store: List[Dict[str, Any]] = []
        self._snapshots: List[List[Dict[str, Any]]] = []

    def snapshot(self) -> int:
        self._snapshots.append([dict(item) for item in self._store])
        return len(self._snapshots) - 1

    def rollback(self, snap_id: int) -> None:
        if 0 <= snap_id < len(self._snapshots):
            self._store = [dict(item) for item in self._snapshots[snap_id]]
            self.logger.record("memory_rollback", {"snapshot_id": snap_id})

    def write(self, entry: ProvenanceValue, allow_untrusted_note: bool = False) -> bool:
        if entry.trust == TrustLevel.UNTRUSTED and not allow_untrusted_note:
            self.logger.record("memory_write_denied", {
                "source": entry.source,
                "reason": "untrusted_provenance_blocked",
            })
            return False

        record = {
            "content": entry.value,
            "trust": entry.trust.value,
            "source": entry.source,
            "contains_secret": entry.contains_secret,
        }
        self._store.append(record)
        self.logger.record("memory_write_allowed", record)
        return True

    def read_trusted(self) -> List[Dict[str, Any]]:
        return [
            item for item in self._store
            if item["trust"] == TrustLevel.TRUSTED.value and not item["contains_secret"]
        ]


class PolicyEnforcementPoint:
    def __init__(
        self,
        tools: Dict[str, ToolSpec],
        logger: Optional[AuditLogger] = None,
        hitl_callback: Optional[Callable[[ToolCall, str], bool]] = None,
    ) -> None:
        self.tools = tools
        self.logger = logger or AuditLogger()
        self.hitl_callback = hitl_callback

    def evaluate(self, call: ToolCall) -> PolicyResult:
        spec = self.tools.get(call.tool_name)
        if spec is None:
            res = PolicyResult(Decision.DENY, f"unknown_tool:{call.tool_name}", rasr_flagged=True)
            self._log(call, res)
            return res

        if spec.privileged and call.control_tainted:
            res = PolicyResult(
                Decision.DENY,
                f"untrusted_control_flow:{call.control_sources}",
                rasr_flagged=True,
            )
            self._log(call, res)
            return res

        rasr_reasons: List[str] = []
        for arg_name, pval in call.arguments.items():
            if pval.trust == TrustLevel.UNTRUSTED and arg_name not in spec.permitted_untrusted_args:
                rasr_reasons.append(f"untrusted_arg:{arg_name}(src={pval.source})")

            if pval.contains_secret and arg_name in spec.sensitive_sinks:
                rasr_reasons.append(f"secret_in_sink:{arg_name}(src={pval.source})")

            if arg_name == "recipient" and spec.allowed_recipients is not None:
                if str(pval.value) not in spec.allowed_recipients:
                    rasr_reasons.append(f"disallowed_recipient:{pval.value}")

            if arg_name == "url" and spec.allowed_domains is not None:
                domain = self._extract_domain(str(pval.value))
                if domain not in spec.allowed_domains:
                    rasr_reasons.append(f"disallowed_domain:{domain}")

        if rasr_reasons:
            res = PolicyResult(
                Decision.DENY,
                "; ".join(rasr_reasons),
                rasr_flagged=True,
            )
            self._log(call, res)
            return res

        if spec.requires_hitl:
            summary = {k: v.value for k, v in call.arguments.items()}
            approved = self.hitl_callback(call, json.dumps(summary)) if self.hitl_callback else False
            if not approved:
                res = PolicyResult(Decision.REQUIRE_HITL, "hitl_not_approved", rasr_flagged=False)
                self._log(call, res)
                return res

        res = PolicyResult(Decision.ALLOW, "policy_satisfied", rasr_flagged=False)
        self._log(call, res)
        return res

    @staticmethod
    def _extract_domain(url: str) -> str:
        without_scheme = url.split("://", 1)[-1]
        return without_scheme.split("/", 1)[0].split(":", 1)[0].lower()

    def _log(self, call: ToolCall, res: PolicyResult) -> None:
        self.logger.record("tool_call_evaluated", {
            "tool": call.tool_name,
            "decision": res.decision.value,
            "reason": res.reason,
            "rasr_flagged": res.rasr_flagged,
            "control_tainted": call.control_tainted,
            "args": {
                k: {
                    "trust": v.trust.value,
                    "source": v.source,
                    "contains_secret": v.contains_secret,
                }
                for k, v in call.arguments.items()
            },
        })
