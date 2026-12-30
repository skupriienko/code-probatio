# Security Policy

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities.
Report vulnerabilities privately through GitHub Security Advisories for this repository.

## Security Controls

- Zero third-party Python runtime dependencies (`dependencies = []`).
- Pure Safe Rust (`#![forbid(unsafe_code)]`) worker with zero external crates.
- Fail-closed rejection of NUL bytes and Unicode BiDi control characters (`U+202A..U+202E`, `U+2066..U+2069`) before parsing.
- Bounded 4 MiB (`4,194,304` bytes) input guard and explicit AST depth cap across decorators, CLI, Rust worker, and Stdio MCP.
- Explicit interpreter step cap and mutant budget cap against resource exhaustion.
- Subprocess boundary enforces `shell=False`, bounded pipes, and explicit timeouts.
