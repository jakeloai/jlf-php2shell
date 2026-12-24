from __future__ import annotations

from .base import BaseChain, ChainContext, ChainResult
from .session_lfi import SessionLFIChain
from .mismatch import HandlerMismatchChain
from .modphp_oom import ModPhpOomChain

BUILTIN_CHAINS = {
    "modphp-oom": lambda: ModPhpOomChain(),
    "session-lfi": lambda: SessionLFIChain(proof_only=False),
    "handler-mismatch": lambda: HandlerMismatchChain(),
}


def create_chain(name: str) -> BaseChain:
    if name not in BUILTIN_CHAINS:
        raise ValueError(f"Unknown chain {name!r}; available: {', '.join(sorted(BUILTIN_CHAINS))}")
    return BUILTIN_CHAINS[name]()


def list_chains() -> list[dict]:
    out = []
    for name, factory in sorted(BUILTIN_CHAINS.items()):
        c = factory()
        out.append({
            "name": name,
            "required_capability": c.required_action,
            "description": c.description,
            "prerequisites": c.prerequisites,
            "lab_verified_in_repo": c.lab_verified,
            "notes": c.notes,
        })
    return out
