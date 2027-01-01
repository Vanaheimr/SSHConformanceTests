# SSH Conformance & Interoperability Test Suite

[![CI](https://github.com/Vanaheimr/SSHConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/SSHConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/SSHConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/SSHConformanceTests/actions/workflows/nightly.yml)

A modern, fully asynchronous **SSH2 client and server** implementation for **C# / .NET 11**,
including **SFTP**, **post-quantum hybrid key exchange**, **public-key authentication** and
**OpenSSH certificates**. Part of the [Vanaheimr Hermod](https://www.github.com/Vanaheimr/Hermod)
ecosystem.

Both roles come from one code base and cover the protocol end to end — transport, authentication,
connection layer, SFTP v3 and forwarding. Every commit is checked against **fourteen independent SSH
implementations**, and a nightly adds three repeat runs and OpenSSH from 8.9 to its newest release. The few things still open are listed in one place,
[PLAN.md §0](PLAN.md#0-status--open-work); the full design and the interoperability test program live
in the rest of [PLAN.md](PLAN.md), repository conventions, for people and coding agents alike, in [AGENTS.md](AGENTS.md).

## Interoperability

Every feature has to work against implementations that share no code with ours. Fourteen independent
SSH implementations do, and five more programs that touch SSH from one side: OpenSSL's key files,
`ncclient`'s NETCONF, Python's `websockets`, and the forward proxies Squid and tinyproxy. Together
**446 checks pass, none fail**; the generated per-test detail is in
[docs/INTEROP-MATRIX.md](docs/INTEROP-MATRIX.md). What is *not* covered is listed just as plainly,
because a matrix that only shows green teaches nothing.

Both directions matter: every client below drives our server, and **our client drives seven servers** —
OpenSSH, Dropbear, TinySSH, libssh, Apache MINA SSHD, Russh and wolfSSH, with SFTP against all of them
but Dropbear and TinySSH — and AsyncSSH's for authentication, certificates and messages.

| Peer | Version | Direction | Covered | Not covered |
|---|---|---|---|---|
| **OpenSSH** | 10.0p2; nightly 8.9p1 to the newest release | **both** | transport, authentication, certificates, key formats, SFTP incl. **server-side `cp` (`copy-data`)** and what `sftp` and `scp` leave in the audit, the host key our client records, our client closing on an `sshd` that hangs, SSHFP records, host-key rotation, rekeying under load, `ssh -L` / `-R` / `-J` / `-W`, subsystems, the admin console, ssh-agent. *With [SSHTOTPTool](https://github.com/Vanaheimr/SSHTOTPTool):* Hermod's one-time password answered by their `ssh` through `SSH_ASKPASS` and checked by their `sshd` through `pam_exec` | finite-field DH in the client role: OpenSSH 10 dropped it from the server defaults |
| **Dropbear** | 2025.89 | **both** | 6 key exchanges incl. ML-KEM, exec + exit status, host-key refusal, key format via `dropbearconvert`, our client under a forced command | SFTP file transfers: Dropbear ships no SFTP client or server |
| **PuTTY** (`plink`, `psftp`) | 0.83 | their client → our server | 6 key exchanges incl. ML-KEM, exec, SFTP with a resumed upload, host-key pinning, key format via `puttygen`, 256 KB through their flow control | the `winadj` quirk is watched for, but plink 0.83 does not send one — the contract itself is pinned in the library's own suite |
| **AsyncSSH** | 2.26.0 | **both** | post-quantum `mlkem768x25519-sha256`, exec, SFTP, **certificates both ways**, password and keyboard-interactive against their server, Hermod's message protocol written from its README alone | our SFTP client against their server |
| **Paramiko** | 5.1.0 | their client → our server | classical key exchange, exec, SFTP, host-key refusal, **clean failure when no algorithm is shared** | no post-quantum support exists in Paramiko to test |
| **SSH.NET** | 2026.0.0 | their client → our server (**in-process**) | ML-KEM negotiation, exec, SFTP, host-key refusal, several sessions on one connection | certificates |
| **TinySSH** | 20250501 | **our client** → their server | `sntrup761x25519-sha512@openssh.com` and `curve25519-sha256` on the most minimal server there is, host-key verification | authentication: TinySSH only reads the real `~/.ssh/authorized_keys`, and no test may write a usable key into a developer's account |
| **Go `x/crypto/ssh`** | v0.62.0 | their client → our server | post-quantum `mlkem768x25519-sha256`, exec + exit status, **certificates**, host-key refusal, SFTP through `pkg/sftp` with 64 requests in flight | — |
| **curl / libssh2** | 8.14.1 / 1.11.1 | their client → our server | SFTP upload + download byte-for-byte, host-key pinning via `--hostpubsha256` | no exec — curl speaks SFTP, not sessions |
| **libssh** | 0.11.5 | **both** | 7 key exchanges, every key type as host key and as user key, exec, SFTP, host-key refusal | no post-quantum key exchange in Debian's build |
| **Apache MINA SSHD** | 2.13.2 | **both** | 8 key exchanges incl. sntrup761, ciphers and MACs, every key type, exec, SFTP, host-key refusal | certificates |
| **Russh** | 0.66.2 | **both** | 8 key exchanges incl. ML-KEM, ciphers and MACs, every key type, exec, SFTP, host-key refusal | certificates |
| **JSch** | 0.2.19 | their client → our server | 8 key exchanges incl. sntrup761, ciphers and MACs, every key type, exec, SFTP, host-key refusal | JSch is a client only |
| **wolfSSH** | 1.6.0 | **both** | 7 key exchanges, AES-GCM, every key type, exec, SFTP, host-key refusal | AES-CTR and post-quantum: not shared with, or not in, wolfSSH on Debian's wolfSSL |

*Every key type* is Ed25519, ECDSA on P-256, P-384 and P-521, and RSA with SHA-2.

**Where it runs.** The Debian CI leg provisions every peer and runs the whole suite — 455 checks, the
demo CLI's included — on every commit, with nothing skipped. The Windows leg runs the peers that need no
Linux, Windows' own OpenSSH among them. The nightly repeats both three times, runs the OpenSSH checks
against 8.9p1, 9.6p1, 9.9p1 and the newest upstream release (10.6p2 at the time of writing), and runs
the whole suite once against the current masters of the submodules.

**Not covered yet.** WinSCP and FileZilla, native OpenBSD, and OpenSSH older than 8.9
([PLAN.md §0.3](PLAN.md#03-conformance--interoperability)). Peers that are absent on a machine are
**skipped with a precise reason**, never counted as passing — the matrix distinguishes "disagreed" from
"no evidence either way".

## Features

- ✅ **Transport** — version exchange, KEXINIT negotiation, strict-KEX (Terrapin), rekeying;
  ciphers `chacha20-poly1305@openssh.com` / AES-GCM / AES-CTR+EtM-HMAC; ext-info / server-sig-algs
- ✅ **Post-quantum hybrid KEX** — `mlkem768x25519-sha256` (BCL ML-KEM) + `sntrup761x25519-sha512` (BC),
  plus curve25519, NIST ECDH and classic DH; OpenSSH-validated
- ✅ **Authentication** — public-key (query-then-sign), password, keyboard-interactive, **TOTP 2FA**
  (RFC 6238) and Hermod's own one-time password — also with an unmodified OpenSSH through
  [SSHTOTPTool](https://github.com/Vanaheimr/SSHTOTPTool) — method chaining, pre-auth banner,
  **ssh-agent** client
- ✅ **Keys & trust** — openssh-key-v1 (incl. bcrypt_pbkdf) / PKCS#8 / RFC 4716, `SshKeyGenerator`,
  authorized_keys & known_hosts with validity windows, host-key pinning; **SSHFP DNS** (RFC 4255)
- ✅ **OpenSSH certificates** — full validator (§6 check order), a built-in mini-CA, user **and** host certs
- ✅ **Connection** — remote exec (capture stdout/stderr/exit), streaming `SshCommand` (stdin/pty),
  keepalive + idle timeouts, session recording (asciicast v2 + SFTP transcript)
- ✅ **SFTP v3** — client + server, pipelined transfers, seekable `SftpFileStream`, root-jailed local FS,
  least-privilege **access profiles** (upload-only / download-only), **quotas & bandwidth** limits,
  OpenSSH extensions (posix-rename / statvfs / fstatvfs / fsync / limits@…); validated against the real `sftp` CLI
- ✅ **Port forwarding** — `direct-tcpip` tunnels and remote `-R` (`tcpip-forward`) with a **NetworkAcl**
  engine + `ForwardingPolicy` presets (loopback / private / subnet, DNS-rebinding safe),
  **ProxyJump** (SSH-over-SSH)
- ✅ **Hardening & observability** — typed audit event stream (SIEM-ready), keystroke-timing obfuscation,
  `TimeProvider`-driven timeouts, constant-time comparisons
- ✅ **High-level façade** — `SshClient`/`SshServer` over a connection multiplexer: exec, SFTP,
  `direct-tcpip` and remote `-R` all concurrent on one connection; host-key rotation (`hostkeys-00@openssh.com`)
- ✅ **IPv6 first-class**, and interoperability against fourteen independent implementations (see above)

**Out of scope by design:** SCP (OpenSSH itself runs it over SFTP now), X11 and agent forwarding,
GSSAPI, compression, FIDO2 security keys, and every SHA-1 or legacy algorithm. The complete list, and
what is still open rather than excluded, is in [PLAN.md §0](PLAN.md#0-status--open-work).

## Projects

The SSH implementation itself lives in the **Hermod submodule** — it is a folder of the `Hermod`
project, like `DNS/`, `HTTP/` and `TCP/`, and ships inside the `org.GraphDefined.Vanaheimr.Hermod`
assembly. This repository is the harness around it: demo CLI, benchmarks and the conformance report.

| Location                         | Description                                                     |
|----------------------------------|-----------------------------------------------------------------|
| [`libs/Hermod/Hermod/SSH/`](libs/Hermod/Hermod/SSH/README.md) | The implementation — wire format, crypto, keys, transport, SFTP, plus `Client/` and `Server/` |
| `libs/Hermod/HermodTests/SSH/` | Hermetic tests: unit + loopback, needing nothing but the code   |
| `Tests/interop/`               | Conformance tests against real peers, plus the drivers that run them |
| `Demo/`                        | The `hermod-ssh` CLI to set up a server and connect clients     |
| `Benchmarks/`                  | BenchmarkDotNet suite (see [docs/BENCHMARKS.md](docs/BENCHMARKS.md)) |
| `InteropReport/`               | Turns an interop test run into [docs/INTEROP-MATRIX.md](docs/INTEROP-MATRIX.md) |
| `libs/Hermod`                  | Vanaheimr Hermod submodule (SSH, DNS, TCP, PKI, logging; BouncyCastle) |
| `libs/Styx`                    | Vanaheimr Styx submodule (base utilities; BouncyCastle)         |
| `libs/MetrologicalCBOR.NET`    | MetrologicalCBOR.NET submodule: CBOR for measured values, which Styx references as its sibling |
| `libs/TOTP.NET`                | TOTP.NET submodule: the core of Hermod's one-time password, which Hermod references as its sibling |
| [`libs/SSHTOTPTool`](https://github.com/Vanaheimr/SSHTOTPTool) | `hermod-ssh-totp` submodule: Hermod's one-time password for an unmodified OpenSSH (`pam_exec` / `SSH_ASKPASS`), built against `libs/Hermod` |

## Build & test

```bash
git clone --recurse-submodules <repo-url>
dotnet build SSHConformanceTests.slnx
dotnet test  SSHConformanceTests.slnx
```

Cloning **must** use `--recurse-submodules`: the implementation and its tests live in `libs/Hermod`,
which also provides BouncyCastle and Hermod's DNS/TCP/PKI/logging. In a checkout that is already there,
fetch a submodule added since with `git submodule update --init --recursive`.

There are two suites. The hermetic one lives with the library and runs anywhere:

```bash
dotnet test libs/Hermod/HermodTests/HermodTests.csproj --filter FullyQualifiedName~Hermod.SSH.Tests
```

The conformance suite drives real third-party implementations and needs them present — see
[interop/README.md](Tests/interop/README.md). Whatever is missing is **skipped with a precise
reason**, never failed:

```bash
dotnet test Tests/Tests.csproj
```

## Demo CLI

The `hermod-ssh` tool (project `Demo`) drives the library from a terminal:

```bash
# Generate a key, inspect it, issue a certificate
hermod-ssh keygen -t ed25519 -f ./id_ed25519 -C me@laptop
hermod-ssh scan   -f ./id_ed25519.pub -n host.example.        # fingerprints + SSHFP records
hermod-ssh keygen -t ecdsa-sha2-nistp256 -f ./ca
hermod-ssh ca --ca ./ca -s ./id_ed25519.pub -I me@2026 -n me,admin   # → id_ed25519-cert.pub

# Run a demo server, then log in and run a command through it
printf '%s\n' "$(cat ./id_ed25519.pub)" > ./authorized_keys
hermod-ssh serve -a ./authorized_keys -p 2222 &
hermod-ssh exec  -i ./id_ed25519 -p 2222 demo@127.0.0.1 "uname -a"
```

`connect`, `sftp`, `forward` and `play` work too: an interactive session, SFTP put/ls/get, a local
`-L` or remote `-R` tunnel, and replaying a recorded session with its original timing.

```bash
hermod-ssh connect -i ./id_ed25519 -p 2222 demo@127.0.0.1
hermod-ssh sftp    -i ./id_ed25519 -p 2222 demo@127.0.0.1 put ./firmware.bin /firmware.bin
hermod-ssh forward -i ./id_ed25519 -p 2222 -L 8080:example.com:80 demo@127.0.0.1
hermod-ssh forward -i ./id_ed25519 -p 2222 -R 8080:127.0.0.1:3000 demo@127.0.0.1
hermod-ssh play    ./session.cast --speed 2
```

## License

Apache License 2.0 — the full text is in [LICENSE](LICENSE), and every source file carries the matching
header. © 2010-2026 GraphDefined GmbH.
