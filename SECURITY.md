# Security Policy

## Supported Scope (OSS Lite)

- `cmd/agent-audit` (CLI, local daemon, Claude Code hook, MCP stdio proxy)
- `internal/v2/policy/behavior` (Shell AST behavior-risk engine)
- `internal/v2/policy/expr` (CEL expression engine)
- `internal/v2/policy/list` (Allowlist/denylist engine)
- `internal/v2/store/sqlite` (Embedded SQLite store)

## Deployment Hardening

1. **Loopback by default**: Keep `--listen 127.0.0.1:8767` for personal use. Never expose `--no-auth` on a non-loopback interface (enforced by startup check).
2. **Local database permissions**: `~/.agent-audit/audit.db` may contain command arguments and tool output previews. It is created with `0600` permissions under a `0700` directory.
3. **Remote DLP endpoints**: Use `https://` when connecting to a remote sensitive-content API and store `AGENT_AUDIT_SENSITIVE_API_KEY` in environment variables or a `0600` secret file rather than shell history.

## Reporting a Vulnerability

Please report security issues privately to the repository maintainers before public disclosure.
