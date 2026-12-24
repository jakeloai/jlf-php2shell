# Plugin development (`BaseChain`)

All chain plugins inherit `jlf_php2shell.chains.base.BaseChain`.

## Contract

1. Implement `_execute_impl(self, *, url, context, **kwargs) -> ChainResult`.
   Execution is direct - startup consent happens once in the CLI, so plugins never show prompts, ask for tokens, or block on permission state.
2. Set `self.required_action` for reporting metadata (`"confirm"` for harmless fixed echo proof, `"exploit"` for operator commands/payloads).
3. Never set `rce_confirmed=True` from HTTP 200, absence of errors, or blind payload completion.
   Only set `rce_confirmed=True` when a unique per-run nonce / command output marker is retrieved and verified. Otherwise return `status="UNVERIFIED"` or `status="PREREQ_NOT_MET"` with actionable diagnostics.
4. Track artifacts you create in `ChainResult.cleanup` (`attempted`, `verified_removed`, `residual_session_id`, `session_file`, `note`), and never leave persistent files without reporting them.
5. Use `context.request(...)` (or `context.client`) so proxy settings, optional scope policy, request budget, and per-target deadline are applied on every request.
6. Make your result include a clear remediation hint for the operator/client where applicable.

Register your plugin in `jlf_php2shell/chains/__init__.py` (`BUILTIN_CHAINS`) and add unit tests.
