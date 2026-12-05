# Security Policy

## Memory Safety & `unsafe` Audit Policy

Zurvan enforces `unsafe_code = "deny"` at the workspace level and `#![forbid(unsafe_code)]` across all pure-safe crates (`zurvan-common`, `zurvan-config`, `zurvan-crypto`, `zurvan-tls`, `zurvan-dns`, `zurvan-transport`, `zurvan-proto`, `zurvan-tun`, `zurvan-core`, `zurvan-api`, `zurvan-cli`).

Narrowly scoped `#[allow(unsafe_code)]` blocks are restricted exclusively to:
1. `zurvan-net`: OS socket option syscalls (`setsockopt`/`getsockopt`), Linux `splice(2)` / `AsyncFd::register`, and `recvmsg` ancillary `IP_ORIGDSTADDR` parsing.
2. `zurvan-route`: `memmap2::Mmap::map` and post-`bytecheck` `rkyv::access_unchecked` on validated `.zrs` archives.
3. `zurvan-ffi`: `extern "C"` pointer boundaries with explicit `// SAFETY:` preconditions.

Runtime panics (`unwrap`, `expect`, `panic`, `todo`, `unimplemented`) are denied workspace-wide via Clippy lints.

## Cryptographic & Hardening Guarantees

- Sensitive credentials (`SecretString`, `SecretKey<N>`) are automatically redacted in `Debug`/`Display` and zeroized on drop (`zeroize`).
- Constant-time comparisons (`subtle::ConstantTimeEq`) are used for authentication tokens, REALITY handshake checks, and API bearer verification.
- Sharded replay filters protect REALITY, VLESS `mlkem768x25519plus`, and Shadowsocks 2022 against replay attacks.
- Hardened `systemd` unit files (`packaging/zurvan.service`) drop root privileges via `DynamicUser=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes`, and `SystemCallFilter=@system-service`.

## Reporting a Vulnerability

Please report security vulnerabilities privately by emailing the maintainers rather than opening a public issue. Include a minimal reproduction or PoC and affected version (`zurvan version`).
