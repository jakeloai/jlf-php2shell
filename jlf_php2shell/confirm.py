from __future__ import annotations

import time
import uuid
from typing import Any

from .audit import AuditLogger
from .chains.base import ChainContext
from .chains.session_lfi import SessionLFIChain
from .http_client import HttpClient
from .netpolicy import Scope
from .targets import select_working_url
from .store import Store


def confirm_rce(url: str, *,
                lfi_urls: list[str] | None = None, lfi_param: str | None = None,
                session_dirs: list[str] | None = None, max_templates: int = 50,
                upload_urls: list[str] | None = None, auto_discover: bool = True,
                timeout: float = 10.0, deadline_s: float = 90.0,
                max_requests: int = 250, allow_private: bool = False,
                scope: Scope | None = None, insecure: bool = False,
                proxy: str | None = None, follow_redirects: bool = False,
                headers: dict[str, str] | None = None, user_agent: str = "",
                audit: AuditLogger | None = None, db_path: str | None = None,
                run_id: str | None = None) -> dict[str, Any]:
    """Harmless code-execution confirmation using ONLY PHP echo of random nonces.

    No prompts, tokens, or runtime locks - startup consent handles the warning once.
    Uses PHP echo markers only (no OS shell command, no OOM, no webshell file).
    """
    input_target = url
    run_id = run_id or uuid.uuid4().hex
    budget = {"count": 0}
    client = HttpClient(
        timeout=timeout, insecure=insecure, proxy=proxy, scope=scope,
        allow_private=allow_private,
        redirect_mode="same-host" if follow_redirects else "off",
        max_redirects=3, extra_headers=headers or {}, user_agent=user_agent,
        budget=budget, max_requests=max_requests)
    try:
        ctx = ChainContext(client=client, timeout=timeout, deadline_s=deadline_s,
                           start_monotonic=time.monotonic(), max_requests=max_requests,
                           audit=audit, run_id=run_id)
        chain = SessionLFIChain(proof_only=True)
        work_url, scheme_fb = select_working_url(client, url)
        res = chain.execute(url=work_url, context=ctx,
                            lfi_urls=lfi_urls, lfi_param=lfi_param,
                            session_dirs=session_dirs, max_templates=max_templates,
                            auto_cleanup=True, upload_urls=upload_urls,
                            auto_discover=auto_discover)
        out = res.to_dict()
        out.update({
            "input_target": url,
            "scheme_fallback_used": scheme_fb,
            "run_id": run_id,
            "mode": "confirm_proof_only",
            "verdict": "RCE_CONFIRMED" if res.rce_confirmed else "NOT_CONFIRMED",
            "os_shell_command_executed": False,
            "oom_sent": False,
            "webshell_written": False,
            "proof_method": "Exact random nonce pair emitted only when PHP code executes; raw session source cannot match.",
        })
    finally:
        client.close()

    if audit is not None:
        audit.log("confirm_result", run_id=run_id, target=url, verdict=out["verdict"],
                  rce_confirmed=out["rce_confirmed"],
                  cleanup_verified=out["cleanup"].get("verified_removed"))
    if db_path:
        store = Store(db_path)
        store.save_run(run_id, "confirm", "", out)
        store.record_artifact(run_id, url, "session_file",
                              out["cleanup"].get("session_file", ""),
                              not bool(out["cleanup"].get("residual_session_id")),
                              out["cleanup"].get("note", ""))
    return out
