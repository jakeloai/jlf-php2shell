from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Any

from ..audit import AuditLogger
from ..http_client import HttpClient
from ..netpolicy import PolicyError


class ChainBudgetExceeded(Exception):
    pass


@dataclass
class ChainContext:
    client: HttpClient
    timeout: float = 10.0
    deadline_s: float = 90.0
    start_monotonic: float = field(default_factory=time.monotonic)
    max_requests: int = 200
    audit: AuditLogger | None = None
    run_id: str = ""

    def remaining(self) -> float:
        if self.deadline_s and self.deadline_s > 0:
            left = self.deadline_s - (time.monotonic() - self.start_monotonic)
            if left <= 0:
                raise ChainBudgetExceeded(f"chain deadline of {self.deadline_s:.1f}s reached")
            return left
        return self.timeout

    def op_timeout(self) -> float:
        return max(0.2, min(self.timeout, self.remaining()))

    def request(self, method: str, url: str, *, headers: dict[str, str] | None = None,
                body: bytes | None = None) -> Any:
        return self.client.request(method, url, headers=headers, body=body,
                                   timeout=self.op_timeout())


@dataclass
class ChainResult:
    chain: str
    target: str
    status: str  # CONFIRMED | UNVERIFIED | PREREQ_NOT_MET | FAILED
    rce_confirmed: bool
    command: str | None
    proof: str
    details: str
    matched_lfi_template: str | None = None
    session_dir: str | None = None
    upload_endpoint: str | None = None
    attempts: int = 0
    duration_s: float = 0.0
    requests_made: int = 0
    diagnostics: dict[str, Any] = field(default_factory=dict)
    cleanup: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BaseChain:
    """Chain plugin base class. Execution is direct after startup consent - no per-run gates."""

    name = "base"
    required_action = "exploit"
    description = ""
    prerequisites: list[str] = []
    lab_verified = False
    notes = ""

    def execute(self, *, url: str, context: ChainContext, **kwargs: Any) -> ChainResult:
        t0 = time.monotonic()
        req_before = context.client.requests_sent
        try:
            res = self._execute_impl(url=url, context=context, **kwargs)
        except ChainBudgetExceeded as exc:
            res = ChainResult(chain=self.name, target=url, status="FAILED",
                              rce_confirmed=False, command=kwargs.get("command"),
                              proof="", details=f"budget/deadline stop: {exc}")
        except PolicyError as exc:
            res = ChainResult(chain=self.name, target=url, status="FAILED",
                              rce_confirmed=False, command=kwargs.get("command"),
                              proof="", details=f"scope/network policy stop: {exc}")
        res.duration_s = round(time.monotonic() - t0, 3)
        res.requests_made = context.client.requests_sent - req_before
        if context.audit is not None:
            context.audit.log("chain_execution_finished", chain=self.name, target=url,
                              status=res.status, rce_confirmed=res.rce_confirmed,
                              attempts=res.attempts, requests_made=res.requests_made,
                              cleanup_verified=res.cleanup.get("verified_removed"))
        return res

    def _execute_impl(self, *, url: str, context: ChainContext, **kwargs: Any) -> ChainResult:
        raise NotImplementedError
