# HermodSSH — Implementation Plan

A modern SSH2 **client and server** implementation in C# / .NET 11 including **SFTP**,
fully **async**, with **post-quantum hybrid key exchange**, **public-key authentication**
and **OpenSSH certificates** as first-class features. Unit tests with **NUnit**.
Interoperability with OpenSSH and a broad set of third-party implementations is a
hard acceptance criterion (see §11).

**Status legend:** ✅ done · 🔶 partial · ⬜ open — markers are kept current as implementation proceeds.
**Current state (2026-11-26):** **M0–M9 ✅ · M10 🔶.** Protocol, façade, demo CLI and the
conformance harness are complete and gated on every commit. **Everything still open is listed in §0** —
the rest of this document records how each part was designed and verified, and its ✅ markers do not
need to be searched for loose ends. The narrative of how M1–M4 landed, as it was written at the time,
is kept in [Appendix A](#appendix-a--build-journal-m1m4).

---

## 0. Status & open work

| Area | State |
|---|---|
| Transport incl. post-quantum KEX, authentication, keys & certificates, connection layer, SFTP v3, forwarding, ProxyJump, audit stream, high-level façade | ✅ M0–M8 |
| Hardening (M9) | ✅ — the version spread runs from OpenSSH 8.9 to the newest upstream release (§0.3) |
| Demo CLI, benchmarks (M10) | 🔶 — done except NuGet packaging (deferred by decision, §13) |

**Measured 2027-01-01** with Hermod `5b25b00f` and Styx `677bee7a`, on the CI's Debian leg (pull request
#145): the conformance suite **458 of 458, none skipped** - **449 interop checks against 19 peers**
([matrix](docs/INTEROP-MATRIX.md), from that run) and the demo-CLI tests. The `windows-latest` leg ran
**285 of 458** and skipped 173.

**Measured 2026-11-27** at `3ba88fd` (Hermod `daa99904`): Hermod's whole suite **8095 of 8096** green (the
one skip is outside SSH: `TOTPVectorTests.RejectsInvalidInput(length-fractional)`, a vector the typed C#
API cannot express, so it is rejected by construction); the conformance suite **391 of 391, none
skipped,** on the Debian CI leg — **382 interop checks against 16 peers**, all passing
(a matrix regenerated from that leg's TRX), plus the demo-CLI tests. The
`windows-latest` leg runs **80 of 391** and skips 311: the Linux peers, which a hosted runner without WSL
cannot provision, and the ssh-agent check (§11.6) — **116 of 391** since the same day's native Windows
peers, **248 of 395** since their second round (§0.3). The nightly of 2026-11-26 ran the OpenSSH fixtures
against the newest upstream release, **10.6p2**, **93 of 93**; in the version spread 9.9p1 passed 93 of
93, Ubuntu's 9.6p1 90 and both 8.9p1 lanes 89, skipping only what arrived after them (ML-KEM, the
`sntrup761x25519-sha512` name of 9.9, and on 8.9 SFTP server-side copy).

### 0.1 Security — found by the code audit of 2026-10-29, fixed the same day

Both were the same class as review finding (4) in §12: a restriction someone wrote down that the server
silently did not apply. Fixed in Hermod PR #168 (`5b5b2395`), each with a regression test verified to
fail without the fix and a control proving the permitted case still works.

1. ✅ **Remote forwarding ignored per-key restrictions.** `SshServer` gave
   `SshRemoteForwarding.ServeRemoteForwards` only its own `ForwardingPolicy`, so `no-port-forwarding` /
   `restrict` stopped `direct-tcpip` but not `tcpip-forward` (`-R`). The session's restrictions now narrow
   the remote half too (`AuthorizedKeyOptionTests.NoPortForwarding_AlsoRefusesRemoteForwards`).
2. ✅ **Certificate `permit-*` extensions were never consulted.** A user certificate issued *without*
   `permit-pty` or `permit-port-forwarding` still got a pty and forwarding. `FromCertificate` now reads both
   extensions, which *grant*, as with OpenSSH (`CertificateRestrictionTests.PermitExtensions_*`,
   `CertificateWithoutPermitPty_GetsNoTerminal`, `CertificateWithoutPermitPortForwarding_CannotForward`).

### 0.2 Implementation gaps

- ✅ **Server limits** (Hermod PR #172, `7cf10354`): `SshServerLimits.MaxPacketSize` and `IdleTimeout` could
  be set while `SshServer` enforced neither. `MaxPacketSize` now bounds `packet_length` from the first
  packet of the key exchange on (35 000–256 KiB, refused outside that range); `IdleTimeout` closes a
  connection without channel traffic — keepalives do not count — with a DISCONNECT and an audit event.
- ✅ **Automatic rekeying** (Hermod PR #181): `SshRekeyLimits` — default 1 GiB per direction / 1 h, plus the
  2^31-packet ceiling of RFC 4344 — on `SshServerOptions`, `SshClientOptions` and the multiplexer. Both the
  send and the receive path check the limits (OpenSSH's reader does too: a receiving connection sends
  too little to rely on its own sends), a timer covers quiet connections, and the reader completes an
  exchange that a sender started; what the peer sends before it sees our KEXINIT is held back until the
  exchange is over, since answering it at once could block the reader on the very exchange it must
  finish. Each rekey is a `RekeyedEvent`. Checked against real `ssh` and `sshd`, each side starting the
  rekeys in turn (`OpenSshRekeyInteropTests`, `OurClient_Rekeys_AgainstRealOpenSshServer`) — and that
  check found a **defect older than the feature**: we negotiated strict KEX afresh on every rekey, but
  its marker belongs to the first KEXINIT only and OpenSSH sends it nowhere else, so on a rekey with
  OpenSSH we stopped resetting the sequence numbers while OpenSSH went on, and the first packet under
  the new keys was "Connection corrupted". Any rekey with OpenSSH failed this way, whoever started it;
  our own two ends never noticed, since we repeated the marker. Strict KEX now holds for the connection
  and the marker goes in the first KEXINIT only (`RekeyTests.StrictKex_HoldsForTheConnection_AcrossRekeys`,
  verified to fail without the fix). The review found a deadlock in the first design, which held the send
  lock from our KEXINIT to our NEWKEYS: the reader, which has to finish the exchange, also answers what
  it reads (a channel confirmation, a keepalive reply) and waited there for that lock for good. What is
  sent during an exchange is now queued and written after NEWKEYS, as OpenSSH does; only channel data,
  which the application sends and never the reader, waits for the exchange instead
  (`AutomaticRekeyTests.ThePacketThatUsesUpTheKeys_IsAnsweredAfterTheExchange`, which hangs on the old
  transport).
- ✅ **Rekey strictness on receive** (Hermod PR #199): OpenSSH ≥ 10.4 disconnects a peer that sends
  non-KEX traffic during a post-auth rekey. We never *send* it (gate (c), §11.1), and since 2026-11-01 we
  refuse it too: from the peer's KEXINIT to its NEWKEYS, `ReceivePacketAsync` refuses everything RFC 4253
  §7.1 does not allow there — connection traffic, a service request, a second KEXINIT — naming the packet.
  Such a packet used to fail the exchange only by accident, as "Expected SSH_MSG_KEX_ECDH_REPLY", naming
  the packet it wanted; and a wrong *guessed* packet that was no key exchange packet was dropped unseen. Pinned by `RekeyStrictnessTests` (10, each failing without the change); the interop suite,
  with the OpenSSH rekey-under-load tests, stays green (111 of 112, ssh-agent skipped locally).
- ✅ **RSA host certificates with SHA-2** (Hermod PR #203): an RSA certificate was offered only as
  `ssh-rsa-cert-v01@openssh.com` — SHA-1 as an algorithm, refused by OpenSSH since 8.8 — and signed with
  SHA-512 whatever was negotiated. Measured before the fix: a real `ssh` trusting our CA failed with "no
  matching host key type found". Now `CertifiedKey` offers `rsa-sha2-512/256-cert-v01@openssh.com` and signs
  with the hash the algorithm names; our client asks for those two; the client binds the host's signature
  to the negotiated algorithm (key type and hash), as OpenSSH does; and `hostkeys-00` announces keys, never
  certificates, each once, as sshd does. Pinned by `RsaHostCertificateTests` and, against OpenSSH, by
  `RealOpenSshClient_TrustingOurCa_AcceptsOurRsaHostCertificate` (our server) and
  `OurClient_VerifiesAnRsaHostCertificate_FromRealOpenSshServer` (sshd with `HostCertificate`).
- ✅ **Several host keys** (Hermod PR #193): only the first of `SshServerOptions.HostKeys` ever signed,
  so a client that knew the host by another of its keys was refused — real `ssh` with only our RSA key in
  `known_hosts` failed "host key verification". The server now offers every key's algorithms (in key order)
  and the client's choice picks the key, the first that can sign it; that key then stays the host key for
  the connection, rekeys offer nothing else, and our client refuses a host key that changes in a rekey, as
  OpenSSH's does. A certificate beside its plain key is chosen by algorithm the same way. Hermetic in
  `SeveralHostKeysTests`; against real OpenSSH in `OpenSshSeveralHostKeysInteropTests` (`ssh` knowing only
  the RSA key — verified to fail without the change — and `ssh-keyscan -t ed25519,ecdsa,rsa`). The scan found
  a **defect older than the feature**: `ssh-keyscan` introduces itself as `SSH-2.0-OpenSSH-keyscan`, and we
  refused the minus sign RFC 4253 §4.2 forbids in the software version — so no `ssh-keyscan` could read our
  server at all. The rule now binds what we send, not what we accept. Both checks passed in the nightly of
  2026-11-01 against Debian's OpenSSH 10.0p2 (three runs) and upstream 10.6p1.
- ✅ **`tcpip-forward` the way OpenSSH sends it** (Hermod PR #170, `9eecf543`): a plain `ssh -R 8080:host:80`
  asks for `"localhost"`, which the server used to refuse because it took IP literals only — so the
  commonest `-R` failed against a real client. `localhost` now binds the loopback addresses, `""`/`*` the
  wildcard (if the policy permits it), port 0 is allocated and reported (RFC 4254 §7.1), and
  `cancel-tcpip-forward` exists. Found by, and pinned in, `OpenSshForwardingInteropTests` — the first
  forwarding checks against a real peer.
- ✅ **`-R` on the client side** (Hermod PR #204): `RequestRemoteForwardAsync` returns an
  `SshRemoteForward` that says which port the server chose for port 0 (`BoundPort`); `CancelAsync` sends
  `cancel-tcpip-forward` and waits for the answer, disposing sends it without waiting. Before, the port was
  dropped and the server listened on until the connection ended. Each `forwarded-tcpip` channel must now
  name a forward this connection asked for — address as asked, bound port — as OpenSSH's client demands:
  before, every forward took channels from one shared queue, so with two forwards a connection could come
  out at the other one's target, and the server could reach a local target under any name. The channels
  reach their forward through the multiplexer's new `ChannelResponder` slot, which hands a channel to its
  feature instead of queueing it (the channel-open counterpart of `GlobalRequestResponder`). Pinned in
  `OurClient_RemoteForwards_OnAnAllocatedPort_ThroughRealOpenSshServer` (`localhost`, `127.0.0.1`): sshd
  chooses the port, a connection made on its side reaches our target, and after the cancel nothing listens.
- ✅ **SFTP SETSTAT/FSETSTAT** (Hermod PR #178, `35dcc7c2`): the server answered both with OK and applied
  nothing, so `sftp put -p` and `chmod` "succeeded" without effect — and an upload-only session that
  preserves times was refused, since SETSTAT demanded every permission. Now size, times and the rwx bits
  are applied (no setuid/setgid/sticky; on Windows owner-write is the read-only attribute), ownership is
  refused with OP_UNSUPPORTED, a request applies in full or not at all, SETSTAT needs `Write`, and STAT
  reports the real mode. `SftpClient.SetAttributesAsync` sends it. Pinned against the real `sftp` by
  `OpenSshSftpInteropTests.RealSftpClient_PreservesTimesAndSetsPermissions_OnOurServer`.
- ✅ **SFTP symbolic links and truncation** (Hermod PR #214): SYMLINK, READLINK and LSTAT on both
  sides (`ISftpFileSystem.LStatAsync`/`ReadLinkAsync`/`CreateSymbolicLinkAsync`, defaulting to STAT and to
  "unsupported" for a store without links), `SftpClient.RealPathAsync`, and `SftpFileStream.SetLength`
  through FSETSTAT. SYMLINK takes its arguments in OpenSSH's order, target first, against the draft's. A
  listing shows links as links; REMOVE and RENAME act on the link, RMDIR refuses one; a link counts against
  the file-count quota and needs the Create permission.
  - **Security fix in the root jail:** `LocalSftpFileSystem` checked paths only as written and let the
    operating system follow links, so a link inside the root leading out of it - put there by anyone -
    opened the jail for reading, writing and listing. Links are now followed by the jail itself, every
    hop checked against the root, with a loop limit of 40; one that leads out is refused, READLINK does
    not show where, and the link itself can still be looked at and removed. A client can only make links
    into the root, stored relative to the link. Not covered: another process swapping a directory on the
    path for a link between the check and the open.
  - Hermetic in `SftpSymlinkTests` (each guarantee checked to fail without its code: the jail, the target
    check, REMOVE on the link); against real peers in `RealSftpClient_MakesAndFollowsSymlinks_OnOurServer`
    (`ln -s`, `get` through the link, `rm`) and `OurSftpClient_MakesSymlinksAndTruncates_WithRealSftpServer`
    (`readlink` and `stat` on sshd's side) - which alone catch a swapped argument order, since our own
    client and server would agree on it.
- ✅ **SFTP session by session** (Hermod PR #220): `SshServerOptions.SftpSessions`, an `SftpSessionFactory`
  asked with the signed-in `SshSessionInfo` when a session requests `sftp`, answers that session's own
  `SftpSessionOptions` - file system, access profile, limits and an `Ends` token - or null, which refuses
  it and is audited as not served. Where it is set, the server-wide `SftpFileSystem`/`SftpProfile`/
  `SftpLimits` are not used. `Ends` firing closes the channel, so an account switched off mid-session
  ends its SFTP at once; the session's file system is disposed however the session ended. For servers whose
  accounts each see something else (WWCP_Node's role model).
  - Underneath, `SshSessionChannel.ServeAsync` takes an `SshSubsystemResolver`, asked for a subsystem
    its table does not name; one that answers null or throws refuses it.
  - `SftpClient` fix on the way: a request made after the channel had ended waited until its own token
    gave up, since the receive loop failed only the requests already pending; it now fails at once
    with `SshChannelClosedException`.
  - Hermetic in `SftpSessionsTests`; the conformance suite runs unchanged on it.
- ✅ **Private keys in every format the tools write** (Hermod PR #216): encrypted openssh-key-v1 is
  read in every cipher `ssh-keygen -Z` offers but `3des-cbc` - AES-CTR and AES-CBC with 128/192/256 bits,
  `aes128-gcm`/`aes256-gcm@openssh.com` and `chacha20-poly1305@openssh.com`, whose tag follows the
  encrypted area - and `3des-cbc` is refused with the command that re-encrypts the key. An Ed25519 key in
  PKCS#8 PEM (`openssl genpkey`) is imported, plain or encrypted, through BouncyCastle; an encrypted PEM key
  without a passphrase is an `SshAuthenticationException` rather than the BCL's `ArgumentException`.
  Hermetic in `PrivateKeyImportTests` (fixtures as ssh-keygen 10.2 and OpenSSL 3.5 wrote them); against
  the tools themselves in `WeLoad_SshKeygenKeys_InEveryCipher` and `WeLoad_OpenSslEd25519Pkcs8Keys`.
- ✅ **Façade logs in with a password and keyboard-interactive** (Hermod PR #183): `SshClientOptions.Password`
  and `.KeyboardInteractive` beside the keys. `ClientAuthenticateAsync` opens with a `none` request, as
  OpenSSH's client does, and from then on tries keys, keyboard-interactive and the password only while the
  server lists the method — so a password never goes to a server that takes none, a password-only server
  is not first offered every key (each would cost an attempt), and a partial success moves on to the
  method the server asks for next: `publickey,password` and `publickey,publickey` chains complete, where
  the password used to be skipped after a partial success. Hermetic in `FacadeLoginTests`; against real
  servers in `AsyncSshServerInteropTests` (password, keyboard-interactive with two prompts — AsyncSSH asks
  a callback, where sshd and Dropbear would need a Linux account with a known password) and
  `OurClient_AuthenticatesWithTwoKeys_AgainstRealOpenSshServer` (`AuthenticationMethods publickey,publickey`).
- ✅ **Façade: connect timeout and keepalive** (Hermod PR #198): `SshClientOptions.ConnectTimeout` bounds
  the TCP connection, the version exchange and the key exchange (OpenSSH's `ConnectTimeout`) with a
  `TimeoutException` — not authentication, which may be waiting for a person — and a failed handshake now
  lets the socket go. `KeepAliveInterval`/`KeepAliveCountMax` (`ServerAliveInterval`/`ServerAliveCountMax`)
  send `keepalive@openssh.com`; any reply counts, sshd's refusal included, and after the last unanswered probe
  the connection is cut and everything waiting on it fails with a `TimeoutException` instead of waiting for TCP.
  Hermetic in `FacadeLivenessTests` (a silent server at connect time and after login, the caller's own
  cancellation, a slow keyboard-interactive answer); against real sshd in
  `OurClient_KeepAlive_IsAnsweredByRealOpenSshServer`.
- ✅ **Façade: remote forwarding** (Hermod PR #205): `SshClient.RequestRemoteForwardAsync` beside
  `OpenTcpStreamAsync`, so `-R` no longer needs the static `SshRemoteForwarding` helper and the client's
  multiplexer. Hermetic in `Facade_RemoteForward_ThroughTheServerListener` (port 0 next to an exec,
  cancel); `OurClient_RemoteForwards_OnAnAllocatedPort_ThroughRealOpenSshServer` now goes through it.
- ✅ **Façade: local forwarding** (Hermod PR #206): `SshClient.StartLocalForward` listens on an
  `IPSocket` (port 0 allowed, `LocalEndPoint` reports it) and tunnels each connection in a `direct-tcpip`
  channel of its own, naming the real originator. Unlike the demo CLI's loop it replaces, it carries
  half-closes both ways instead of tearing down on the first EOF, and it ends with its client. Hermetic in
  `Facade_LocalForward_ThroughTheServer` (two connections at once, dispose) and
  `Facade_LocalForward_EndsWithTheClient`; against sshd in
  `OurClient_LocalForwards_ThroughRealOpenSshServer_HalfCloseIncluded`, whose target answers only after
  our end of input, so it fails without the half-close. The demo's `forward` takes `-L` and now `-R`, each
  with an optional bind address (`DemoCliTests.Forward_LocalAndRemote_ThroughTheDemoServer`).
- ✅ **Façade: ProxyJump** (Hermod PR #212): `SshClientOptions.ProxyJump` takes the `SshJumpHost`
  chain (`SshJumpHost.ParseChain` reads `-J`), and `JumpHostOptions` gives every jump host its own
  host-key decision and credentials. Each hop is a client of its own over a `direct-tcpip` tunnel of the
  one before, which it owns, so disposing closes the chain from the server back; a failure names the hop
  (`SshJumpHostException`, hop *n* of *m*) and closes the hops already reached. Without `JumpHostOptions` a
  jump host borrows the server's options and the user its `user@` names, but not the password or the
  keyboard-interactive answers it would read in the clear, nor `HostKeysReceived`. Hermetic in
  `FacadeProxyJumpTests` (two hops with their own keys, a wrong key at hop 2, borrowing, the password not
  lent; each guarantee checked to fail without its code); against sshd as every hop and the server in
  `OurClient_JumpsThroughRealOpenSshServer` (one and two hops). The demo CLI's client verbs take `-J`.
  The single-channel `SshProxyJump.ConnectThroughAsync` stays for transport-level callers.
- ✅ **Forwarding carries half-closes everywhere** (Hermod PR #207): our server's `direct-tcpip`
  dial and the `-R` relay on both sides ended both directions on the first EOF, so a half-close cut off
  the answer still on its way (an HTTP/1.0 server, `nc -N`, anything that answers whole requests). All of
  them now share `SshTcpRelay`, the relay `SshLocalForward` brought: an end passes on as a channel EOF or
  a socket shutdown, a break ends both, and the peer's channel close stops reading the socket. Hermetic
  in `HalfCloseForwardingTests` (`-L` and `-R`, each with either side ending first; each relay checked to
  fail on its own without the fix); against real peers in `RealOpenSshClient_HalfCloses_ThroughOurServer`
  (`ssh -L`/`-R` through our server) and `OurClient_RemoteForward_HalfCloses_ThroughRealOpenSshServer`.
  Left as it was then, and removed since (Hermod PR #562): the single-channel
  `SshForwarding.ServeDirectTcpIpAsync`, which predated the multiplexer and was used only by tests.
- ✅ **Server details** (Hermod PR #216): `env` is taken only as `SshServerOptions.AcceptEnv` names
  it, as sshd's `AcceptEnv` does (`*` and `?`, case-sensitive) - and, decided 2026-11-03, not at all by
  default, as sshd; each refusal is audited with the variable's name. A channel type the server never
  serves - `agent-connect`, `auth-agent@openssh.com`, `x11` or anything else - is now audited when it is
  refused, as `direct-tcpip` with forwarding off already was. Hermetic in
  `ServerEnvironmentAndChannelTests`.
- ✅ **Subsystems besides SFTP, both sides** (Hermod `c39bc053`): `SshServerOptions.Subsystems`, a factory
  asked with the signed-in session and the name, answers a handler or null; it is never asked for `sftp`,
  which stays the SFTP options'. The handler gets an `SshSubsystemContext` (session, name, channel,
  `Closed`, `Stopping`), and the server closes the channel once it returns - with an exit-status first
  (Hermod PR #234): 0 where the handler returned, 1 where it failed, unless it sent its own with
  `SshMuxChannel.SendExitStatusAsync`; without one `ssh -s` exited 255 after every subsystem.
  `SshSessionRestrictions.PermittedSubsystems` confines a credential to some subsystems - no shell, no
  exec, no forced command. On the client `SshClient.OpenSubsystem(name)`, plus `Closed`/`EndReason`
  for learning that the connection ended. Hermetic in `SubsystemFactoryTests`; against the real `ssh -s`
  in `OpenSshSubsystemInteropTests` - plain bytes and echo, the three ways an exit-status comes about, a
  name not served and a key confined to another subsystem refused (red without the exit-status, as 255).
- ✅ **A subsystem with a terminal, and the certificate in the session** (Hermod `84ccaa10`, 2026-11-28):
  `ssh -t -s` sends `pty-req` before `subsystem`, and a subsystem handler got neither the terminal nor
  a `window-change`; while a subsystem ran, the channel's requests were not read at all, so one with
  want-reply waited until it ended. `SshTerminal` is what a shell had to itself - `Pty`, `Size`,
  `WindowChanged`, `Signalled`, `BreakRequested` - and `SshSubsystemContext.Terminal` gives it to a
  subsystem; one loop reads the requests beside a shell and a subsystem alike, and refuses everything
  else at once (an `exec`, a second `pty-req`). `SshSessionInfo.Certificate` is the OpenSSH certificate
  that signed in, so a factory grants by key id, principal or extension without parsing the blob.
  `SSHClient.OpenSubsystem(name, pty)` asks for the terminal first. Hermetic in `SubsystemTerminalTests`;
  end to end in `OpenSshAdminConsoleInteropTests`: `ssh-keygen` as the CA, `ssh -tt -s` reaching a
  console granted by a certificate extension with its terminal, a `no-pty` certificate refused the
  terminal (and `ssh -t`, told to have one, gives up - OpenSSH's choice), one without the extension
  refused the console.
- ✅ **Messages over a subsystem** (Hermod `c15cadfe`, protocol in `Hermod/SSH/Messaging/README.md`):
  `SshMessageServer`/`SshMessageClient` carry whole text or binary messages - OCPP, WWCP - over a
  subsystem channel, and `IMessageConnection` is the connection type a WebSocket and an SSH message
  channel share. Frames are a `uint32` length, a kind byte and the payload: HELLO (the subprotocols the
  client speaks, in order), WELCOME, REFUSED, TEXT, BINARY, PING, PONG, CLOSE with RFC 6455's codes. A
  frame's length is checked before anything is allocated: TEXT/BINARY against the receiver's limit
  (64 MiB by default since Hermod `20800d8c`, as for its WebSockets; 16 MiB at first), every other kind
  against 64 KiB. Hermetic in `SshMessageFramingTests` and `SshMessageProtocolTests`; against AsyncSSH
  in `AsyncSshMessagingInteropTests` (§0.6).
- ✅ **A second connection of an identity is probed, not simply let win** (Hermod `8e80c066`,
  2026-11-28; EVQI Transport R7, its chapter 12): before a newcomer's HELLO is answered,
  `SshMessageServer` decides by `DuplicatePolicy`. `Probe`, the default, sends the existing connection a
  PING of 16 random bytes: a frame from it within `ProbeTimeout` (3 s) keeps it and refuses the newcomer
  as `connection-exists` with `retryAfter` (30 s plus up to 30 s), silence closes it with CLOSE `4001`
  (unresponsive) and serves the newcomer. `Replace` closes with `4000` (superseded), `KeepExisting`
  refuses, `Parallel` serves up to `MaxPerIdentity`. One probe per identity at a time. The identity is
  the SSH login unless the HELLO verdict names another (`SshHelloVerdict.Accept(Identity:,
  DuplicatePolicy:)`); every decision raises `OnDuplicateConnection`. Hermetic in
  `SshMessageDuplicateConnectionTests`; against AsyncSSH's client in `AsyncSshMessagingInteropTests`
  (§0.6), which answers the probe as any PING. Not in it: continuity tokens (R4), the takeover budget
  (R5); the client's side (R3) is the next entry. *In WWCP_Core* (`c334f837`, WWCP_Core #7 and #8):
  `WWCPSshServer` names as the identity the pair of who signed in and the networking node it connects
  as, e.g. `["lc-1","cs001"]` - neither alone. The login alone would refuse a local controller's second
  station under its one login, the networking node alone a station's direct connection beside a local
  controller connected for it (R6's acceptance, met without `Parallel`). What the probe guards against
  is the same credentials in the same role. The probe counts what was read, so a handler that holds the
  reading makes a live connection look dead - the open handler question of §0.6.
- ✅ **The client acts on what the server says of a second connection** (Hermod `97fca938`, Hermod
  #381, 2026-12-05; EVQI Transport R3, its section 12.6). With a reconnect policy, `SshMessageClient`
  stays away for the policy's `SupersededBackOff` (5 min, jitter on top) after CLOSE `4000`, where it
  came back within a second and two clients of one identity under `Replace` took each other's place
  for as long as both ran. After REFUSED `connection-exists` it waits for the `retryAfter` through
  `DelayForAttempt(Attempt, RetryAfter)`, as the WebSocket client does: capped at `MaxRetryAfter`
  (5 min), jitter on top. After `4001` it reconnects as after any loss. Each is raised as
  `OnDuplicateSignal`, with `DuplicateRefusalsInARow`, and logged as a warning. Hermetic in
  `SshMessageClientDuplicateSignalTests`. The two fuzz tests that measure `GC.GetTotalAllocatedBytes`
  run `[NonParallelizable]` since: the new fixture's reconnects beside them counted as their
  allocations. *In WWCP_Core* (`02b4090e`, WWCP_Core #10): `WWCPSshClient.OnDuplicateSignal`, also for
  the refusals of its own attempts before a first connection. *In WWCP_OCPP* (`9b862246`, WWCP_OCPP
  #25): the OCPP 2.1 charging station sends the security events `ConnectionSuperseded` and
  `DuplicateIdentity` (third refusal in a row) over SSH as over WebSockets, and
  `AttachOCPPSshSubsystem(SshMessageServerOptions)` gives a CSMS's SSH subsystem its own duplicate
  policy.
- ✅ **Anything but HELLO first is `hello-expected`, a TEXT as well** (Hermod `3beb71e6`, 2026-11-28): the
  README says so, and the server did it for a PING only. Its first read takes no payload of a message,
  so a TEXT or BINARY first failed that read on its length and was refused as `invalid-hello`. Found by
  AsyncSSH's client in `AsyncSshMessagingInteropTests`, written from the README alone; both ends of the
  hermetic test were ours and sent a PING. `SshMessageProtocolException.FrameType` now tells the server
  which kind the too-long first frame was (`Hello_NotFirst_IsRefused` for PING, TEXT, BINARY, CLOSE).
- ✅ **A forced command holds for subsystems too - security fix** (Hermod `d2ab407a`, `c85c8e9b`): shell
  and exec honoured `force-command`/`command=`, but a subsystem request was served regardless, so a
  certificate or key confined to one backup command opened SFTP on the whole file system. Now as sshd: a
  subsystem request runs the forced command; plain `internal-sftp` is served SFTP and only SFTP,
  `internal-sftp` with options is refused rather than served without its limits, and exec or shell of
  an `internal-sftp` credential is told "This service allows sftp connections only." with exit status 1.
  Hermetic in `ForceCommandSubsystemTests`.
- ✅ **SFTP packets capped at 256 KiB - security fix** (Hermod `6abdb089`): `ReadPacketAsync` allocated by
  the peer's length before a byte arrived, so four bytes made either side allocate up to 2 GiB.
  `SftpServer.MaxPacketLength` is 256 KiB, as OpenSSH's; a longer packet or one of length 0 is an
  `SshWireException`, and the server closes the channel on it. Hermetic in `SftpPacketLengthTests`.
- ✅ **Session authorization** (Hermod `bfeb64f9`): `SshServerOptions.AuthorizeSession` is asked once a
  client has signed in, with the whole `SshSessionInfo`, and may refuse it - say an account let in on one
  network and not another. `SshSessionInfo.Local` is now the address the connection came in on, not the
  listener's `0.0.0.0`. Hermetic in `SessionAuthorizationTests`.
- ✅ **SFTP listings say what the attributes say** (Hermod PR #226): every READDIR longname read
  `-rw-r--r-- … Jan  1 00:00`, so `ls -l` in OpenSSH's `sftp` showed a read-only file as writable; the
  longname is now the entry's `ls -l` line, laid out as OpenSSH's server writes it.
- ✅ **Landed in Hermod 2026-11-08 to 2026-11-19, pinned with the move to .NET 11** (Hermod `36fc0134` →
  `4b8be28a`), each with its hermetic tests there; the conformance suite runs unchanged on it:
  - *Transport:* a client or server can require strict KEX and refuses a peer without it (`e17acbb1`); a
    connection exports keys bound to its key exchange for a protocol inside one of its channels, with a
    nonce per run (`f6bf0318`, `82f7ef8c`); host names are resolved with the DNS client given, never the
    operating system's resolver (`5db815f1`); a CLOSE arriving just before the end is still read
    (`87ee0218`).
  - *Server:* a connection can be turned away by its address as soon as it is accepted (`9633b2e2`); a
    session let in by a password or one-time password is asked what it is confined to as well
    (`299eab61`); the authentication method `totp@open.charging.cloud`, a one-time password bound to the
    session identifier (`30cd0347`).
  - *Client:* a connection can be shared - made by whoever asks first (`c40159f9`); a refused subsystem
    and a refused host key have exception types of their own (`eb95cfb2`, `aa42d703`); SFTP copies whole
    files between streams (`aa42d703`); a remote forward whose port another has taken is asked again,
    and a cancelled one has let go of its port when the server answers (`1e3fb77b`, `4b8be28a`).
  - *Messages over SSH:* one handler in front of several servers by the client's subprotocol
    (`b9602558`); a silent peer is taken for dead, a refusal can say when to come back, messages up to
    64 MiB (`20800d8c`); the message client hands out its connection for a further channel (`dfdbff90`).
- ✅ **Client API renamed in Hermod** (`86b8b083`, 2026-11-22; pinned 2026-11-23): `SshClient`,
  `SshClientOptions`, `SshJumpHost`, `SshLocalForward` and `SftpClient` are `SSHClient`,
  `SSHClientOptions`, `SSHJumpHost`, `SSHLocalForward` and `SFTPClient`; the client's methods dropped
  `Async` - `SSHClient.Connect`, `Execute`, `OpenShell`, `OpenTCPStream`, `RequestRemoteForward`,
  `OpenSubsystem`, `OpenSFTPClient`. User names are `User_Id`, ports handed over `IPPort`, and the
  interface `IIPAddress` gave way to the struct `IPAddress`. The entries above keep the names they landed
  under. Demo, benchmarks and the conformance suite follow, changed in names and types only.
- ✅ **Rotation of session recordings** (Hermod PR #348, 2026-11-27), both halves of §7's "size/time caps with rotation":
  - *Parts:* `SessionRecorder.BeginAsync` and `SftpTranscriptRecorder.BeginAsync` take a sink and a
    `RecordingRotation` (`MaxBytes`, `MaxDuration`) and begin the next part themselves instead of
    growing one file without end. Each part is a recording of its own - an asciicast with a header of its
    own, the terminal size it has now and times from its own start, so it plays alone - and its sidecar
    names it: `part`, `seriesId`, `previousRecordingId`, `disconnectReason` `rotated`. Ids run `<id>`,
    `<id>-2`, `<id>-3`. A part closes only once it holds an event, and an event larger than a part goes
    whole into one, so no part is empty and no event split. The exit status goes to the last part; the
    session's byte cap (`MaxBytes`) bounds all parts together, as before.
  - *Retention:* `DirectoryRecordingSink` takes a `RecordingRetention` (`MaxAge`, `MaxTotalBytes`,
    `MaxRecordings`) and removes the recordings written to longest ago, sidecar and body together,
    whenever it begins one and on `PruneAsync`. It never removes a recording it still has open, nor a
    file that is not a body (`.cast`, `.jsonl`) or the sidecar beside one.
  - Hermetic in `RecordingRotationTests` (12 checks); with rotation and pruning switched off, 9 of them
    fail. The recorders are still wired in by the caller (`ServeCommandAsync` takes one), not by
    `SshServerOptions`.
- ✅ **Hermod's one-time password for an unmodified OpenSSH** (2026-11-27, Hermod PR #355): Hermod's
  `HermodTotpKeyboardInteractive` asks for the unbound `TOTPGenerator` token over keyboard-interactive
  (hermetic in `HermodTotpKeyboardInteractiveTests`), and the new repository **[SSHTOTPTool](https://github.com/Vanaheimr/SSHTOTPTool)**
  (`hermod-ssh-totp`, NativeAOT) teaches it to OpenSSH: `sshd` through `pam_exec`, `ssh` through
  `SSH_ASKPASS`. The tool has 92 tests of its own (the canonical vectors among them), plus an
  OpenSSH-against-OpenSSH end-to-end script in a container. Here `OpenSshTotpInteropTests` covers the
  three directions that involve OpenSSH; see "Two-factor authentication (TOTP)" and §11.3 #6.
- ✅ **Failures that were swallowed** (Hermod PR #547, 2026-12-28), found by reading every empty `catch`:
  an `exec` handler that throws ends with exit status 255 instead of leaving the client waiting, its
  reason in the audit log alone (`ExecFailedEvent`); an `exec` or `subsystem` request that cannot be read
  is refused and audited; a session that fails in any other way closes its channel. `SftpFileStream`
  throws when the close after writing fails, which is where a server may report a full disk. A refused
  `direct-tcpip` is audited with target and reason, `BoundedAuditSink` counts what its sink did not take
  (`FailedCount`, `LastFailure`), and a sink that fails asynchronously no longer ends the connection.
  Hermetic in `FailedSessionTests`, `RefusedTunnelAuditTests`, `AuditCatalogTests` and
  `SftpStreamingTests`. What it left open was decided the day after, see the next entry and §0.4.
- ✅ **Nothing is granted that could not be recorded** (Hermod PR #562, 2026-12-29). Where the audit sink
  throws, a sign-in, a command, a shell, a subsystem, a tunnel and a remote forward are refused, and the
  client is told so; before, a sign-in and a command broke off without an answer, and a tunnel was opened
  unrecorded. What is merely reported - a refusal, a failed attempt, an end - is lost, and nothing else.
  A sink that fails for good, on a full disk say, therefore **locks everybody out**; a `BoundedAuditSink`
  in front of it keeps the server going and counts the losses. `ssh -R` is audited: what is listened on and
  until when (`RemoteForwardOpenedEvent`, `RemoteForwardClosedEvent`), and what was refused and why; a
  tunnel's `ChannelOpenedEvent` names its target. Found on the way: a connection that was lost, rather than
  closed, left its `-R` ports open for as long as the process lived. Hermetic in `NothingUnrecordedTests`,
  `RemoteForwardAuditTests` and `FailedSessionTests`.
- ✅ **A tunnel is confirmed once its target is connected to** (Hermod PR #572, 2026-12-30). Before, the
  channel opened and ended at once where the target could not be reached, unaudited. Now our server refuses
  it with "connect failed" (RFC 4254 §5.1, reason 2), as sshd does, and our client refuses the channels of
  `-R` the same way; why it failed is in the audit alone (`TunnelRequestedEvent` before anything is
  connected to, then `ChannelOpenedEvent` or `TunnelFailedEvent`). A name that does not resolve stays
  "administratively prohibited", so nobody can probe internal DNS with it. The answer is given beside the
  multiplexer's receive loop, 256 at most: a slow name used to hold up the whole connection for five
  seconds. A name is resolved once, and what the policy allowed is what is connected to. Hermetic in
  `ConnectFirstTests`; against OpenSSH in both roles in `OpenSshForwardingInteropTests` and
  `OpenSshServerInteropTests`. Not tested: the 15 second connect timeout, and a server stopping or a
  connection lost during the connect itself.
- ✅ **SFTP in the audit** (Hermod PR #583, 2026-12-31). The audit said that a session asked for SFTP, not
  what it read, wrote or deleted. Now each operation is recorded before it is carried out
  (`SftpRequestedEvent`) and refused where the sink throws, and recorded again with how it ended
  (`SftpOperationEvent`), a file's `close` with the bytes read and written. What a profile or a quota
  refuses is a `PolicyDeniedEvent`; a path of more than 4096 characters is refused. `stat` and its like are
  recorded only where the file system denies them. Hermetic in `SftpAuditTests`; what OpenSSH's own `sftp`
  and `scp` leave in the audit in `OpenSshSftpAuditInteropTests`. Not measured: what it costs in throughput.
- ✅ **A refused upload deleted the file already there** (Hermod PR #583, 2026-12-31): with `MaxFileCount`
  reached, an upload or a symlink over an existing path was refused, and the path removed with it.
  Hermetic in `SftpQuotaLoopbackTests`.
- ✅ **An SFTP session ends with an exit-status** (Hermod `f2a4b4a0`, 2026-12-30). Without one, OpenSSH's `scp`
  ended with 1 however well the copy went. Hermetic in `SftpSessionsTests`, with the real `scp` in
  `OpenSshSftpAuditInteropTests`.
- ✅ **No audit event is left that is never raised** (Hermod PR #589, 2026-12-31). `HostKeyAcceptedEvent` and
  `HostKeyRejectedEvent` are raised by a client given an `SSHClientOptions.AuditSink`: which key the server
  showed, what the trust in it rests on, or why it was rejected, for jump hosts too. An accepted key that
  cannot be recorded is not signed in to. `AuthAttemptEvent` and `AuthorizedEvent` are removed: what they
  were for is in `AuthMethodSucceededEvent` and `AuthMethodFailedEvent`. Hermetic in `HostKeyAuditTests`; with
  a real `sshd`, `ssh-keyscan`'s `known_hosts` and `ssh-keygen`'s fingerprints in `OpenSshServerInteropTests`.
  Nothing else a client does is recorded, and `SshTransport` and `SshProxyJump` take no sink.
- ✅ **Closing ends, though the peer takes nothing more** (Hermod PR #591, 2027-01-01). Three waits had no
  limit: the CLOSE of a message connection behind a message in flight (now `CloseTimeout`, 30 s without any
  progress), the close of its channel, and the end of the SSH connection's own writer, which wrote what a
  cancelled send had left (two seconds each, then the connection is cut). Hermetic in
  `TransportSendAndCloseTests`, `SshMessageProtocolTests` and `SshChannelBindingTests`; in
  `OpenSshServerInteropTests` with a real `sshd` that is stopped (`SIGSTOP`) in the middle of an upload.
  Found through two macOS runs of Hermod's CI that stood still; what made the link stand there is not known.
  A channel session closes its channels one after the other, so several that are stuck add up.
- ✅ **43 findings in authentication, SFTP, host keys and channels** (Hermod PR #596, 2027-01-01), each with a
  hermetic test (`AuthenticationRulesTests`, `SftpRulesTests`, `KeyRulesTests`, `ChannelRulesTests`,
  `ExecRulesTests`, `PeerRulesTests`). Those that matter most:
  - **SFTP:** a handle of another session was as good as one's own; a read of 2 GiB had 2 GiB set aside for
    it; an exceeded quota deleted the file that had been there before; `SSH_FXF_APPEND` wrote over the
    beginning of the file; a download that ended early was filled up with zeros.
  - **Authentication:** `WithAuthorizedKeys` read `command=`, `from=` and `restrict`, and did not apply them;
    differing source addresses of a certificate and of its `authorized_keys` entry let everybody in;
    `@revoked` in `known_hosts` did not hold for host certificates.
  - **Channels:** while a command ran, nobody read the channel's requests, and 256 of them ended the
    connection; EOF and answers were sent on closed channels.
  - **Host key rotation:** `hostkeys-prove` was signed with our first choice of RSA algorithm, not with that
    of the key exchange, and OpenSSH refuses any other. `OpenSshHostKeyRotationInteropTests` has the real
    `ssh` insist on `rsa-sha2-256`; with Hermod before #596 it says "server gave bad signature for RSA key 1".

### 0.3 Conformance & interoperability

- ✅ **Backward version spread** (2026-11-25, nightly job `openssh-spread`, §11.6): OpenSSH **8.9p1**
  twice - as Ubuntu 22.04 ships it, and as released, built from source in the same image against the
  same OpenSSL 3.0 - **9.6p1** as Ubuntu 24.04 ships it, and **9.9p1** built from source in `debian:13`
  (it shipped only in non-LTS releases whose archives have closed). Each lane runs the 93 OpenSSH checks
  after proving that `ssh` and `sshd` on `PATH` are the release it is named after. Measured locally in
  the same images before the job existed:
  - 9.9p1 **93 of 93**; 9.6p1 **90**, 3 skipped; both 8.9p1 lanes **89**, 4 skipped. Every skip names
    what the release lacks - ML-KEM in both roles, sntrup761x25519-sha512 under its standard name, and
    (8.9) sftp's `cp` with the copy-data extension behind it. The job holds each lane to its count, so a
    fixture that gates itself out wholesale cannot read as green; it is fatal, the versions being pinned.
  - **Ubuntu's 8.9p1 negotiates strict KEX** - the Terrapin fix is backported - so the distribution's
    8.9 is no peer without it, which is what 8.9 is on the list for. Hence the second lane: the released
    8.9p1 is the only peer in the whole suite that cannot do strict KEX. Our client and our server's
    full stack (authentication, exec, SFTP, forwarding) pass against it, with strict KEX off on both sides.
  - **No defect in Hermod.** Five in the harness, each invisible against 10.x:
    1. Our client's key-exchange matrix against `sshd` took ML-KEM and strict KEX for granted; it now
       reads the server's own KEXINIT (`ReadServerKexInitAsync`) and skips or expects accordingly - a
       version number would have been wrong for Ubuntu's 8.9.
    2. The server-role matrix took strict KEX for granted too; it now reads the client's own `-vv`
       account of the KEXINIT it sent.
    3. That matrix read the first encrypted packet at sequence number 0, which holds only under strict
       KEX: against the released 8.9p1 every cipher that feeds the sequence number into its MAC or nonce
       failed, and only AES-GCM, which does not, came through.
    4. `sshd` 8.9 would not start beside Ubuntu's `sshd_config`, rejecting its `Subsystem sftp` as a
       duplicate of the fixture's. The fixture now gives sshd a configuration file of its own and
       `internal-sftp`, so it depends on nothing in `/etc/ssh`, and the SFTP server under test is always
       the one belonging to the sshd under test - with a source build on `PATH`, the distribution's
       `sftp-server` had been another release.
    5. The copy-data check's skip for an sftp older than 9.0 was caught by its own catch-all and
       reported as a failure.
  - `Tests/interop/build-openssh.sh` is now the one source-build recipe, shared by this job and the
    upstream step. Tier 2 peers at other than Debian's versions remain open with the Tier 3 entry below.
- ✅ **libssh, both ways** (2026-11-26) - the first Tier 3 peer, and a third C lineage that arrives
  embedded in other products (KDE, GNOME's gvfs, Ansible's network modules, devices) rather than as a
  tool. libssh ships no CLI, so `Tests/interop/libssh/libssh_peer.c` is both: a client speaking the JSON
  peer contract and a server for our client, compiled in WSL against the distribution's libssh (Debian
  13: 0.11.5) - `LibSshInteropTests`, 43 checks:
  - libssh's client against our server: exec and exit status, seven key exchanges, five cipher/MAC
    pairs, six host-key algorithms (RSA with SHA-2 only), five user-key types read by libssh's own
    `openssh-key-v1` parser, SFTP (upload with the close checked, rename, stat, symlink, readlink,
    lstat, download through the link, listing, remove), a wrong host key refused.
  - Our client against libssh's server: exec and exit status, the same seven key exchanges, five key
    types both as libssh's host key and as our user key, SFTP against libssh's own SFTP server, a wrong
    host key refused.
  - **One defect in Hermod, fixed** (Vanaheimr/Hermod#328): libssh sends
    SSH_FXP_SYMLINK in the draft's order to every server that does not call itself OpenSSH, and ours
    read every client in OpenSSH's order - a libssh client got a link at its target's path. The SFTP
    server now takes the client's identification string and reads `libssh_` clients in the draft's order.
  - **libssh's limits, not ours:** its built-in SFTP server (0.11) implements neither SSH_FXP_RENAME nor
    `posix-rename@openssh.com` - our client is checked to get SSH_FX_OP_UNSUPPORTED and carry on - and
    Debian's 0.11.5 has no post-quantum key exchange at all (neither sntrup761 name, no ML-KEM), so the
    matrix stays classical; on the Debian leg, where nothing may skip, those cases could only fail.
- ✅ **Apache MINA SSHD, both ways** (2026-11-26) - the Java lineage, embedded in Jenkins, Gerrit, Eclipse's
  JGit and many Java servers, and sharing no code with any C implementation. `Tests/interop/mina/MinaPeer.java`
  is, like the libssh peer, both a client speaking the JSON peer contract and a server for our client,
  compiled in WSL against the distribution's jars (Debian 13: `libmina-sshd-java` 2.13.2, OpenJDK 21) -
  `MinaSshdInteropTests`, 51 checks:
  - MINA's client against our server: exec and exit status, eight key exchanges (sntrup761 included),
    five cipher/MAC pairs, six host-key algorithms (RSA with SHA-2 only), five user-key types read by
    MINA's own `openssh-key-v1` parser, SFTP (upload with the close checked, rename, stat, symlink,
    readlink, lstat, download through the link, listing, remove), a wrong host key refused.
  - Our client against MINA's server: exec and exit status, the same eight key exchanges, six
    cipher/MAC pairs (`aes192-ctr` included, which no server of ours offers by default), five key types
    both as MINA's host key and as our user key, SFTP against MINA's own SFTP server (rename and a
    symlink whose target is checked on disk), a wrong host key refused.
  - **No defect found.** Both symlink argument orders agree with ours: MINA follows OpenSSH's.
  - MINA signs its own login from the list it offers for the host key, so the peer restores MINA's
    defaults after the key exchange; otherwise restricting the host-key algorithm would also take
    away the user key's signature. MINA also offers the encrypt-and-MAC `hmac-sha2-*`, which we do not
    implement (§0.5), so those pairs are not in the matrix.
- ✅ **Russh, both ways** (2026-11-26) - the Rust lineage, embedded in Warpgate and a growing
  number of Rust services, sharing no code with any C, Go or Java implementation.
  `Tests/interop/russh/` is one Rust program, like the libssh and MINA peers both a client speaking the
  JSON peer contract and a server for our client (exec, and SFTP through russh-sftp over the plain file
  system) - `RusshInteropTests`, 51 checks:
  - Russh's client against our server: exec and exit status, eight key exchanges (ML-KEM included),
    five cipher/MAC pairs, six host-key algorithms (RSA with SHA-2 only), five user-key types read by
    the RustCrypto `ssh-key` parser, SFTP through russh-sftp's client (upload with the close checked,
    rename, stat, symlink, readlink, lstat, download through the link, listing, remove), a wrong host
    key refused.
  - Our client against Russh's server: exec and exit status, the same eight key exchanges, six
    cipher/MAC pairs (`aes192-ctr` included), five key types both as Russh's host key and as our user
    key, SFTP against russh-sftp's server (rename and a symlink whose target is checked on disk), a
    wrong host key refused.
  - **No defect found.** russh-sftp names the two SSH_FXP_SYMLINK strings in the draft's order
    (`linkpath` first), but its client is called with the existing file first, as its own example
    does - which on the wire is OpenSSH's order, and agrees with ours. Its server leaves the meaning
    of the two strings to the application; the peer reads them in OpenSSH's order.
  - Russh 0.64 and later need Rust 1.89, and Debian 13 ships 1.85; even 0.63.1, the last release that
    declares 1.85, no longer resolves (crypto-bigint and ctutils need 1.87). So this is the first peer
    whose compiler does not come from the distribution: `rust-toolchain.toml` pins Rust 1.98.1, which
    `setup-wsl.sh` installs through a rustup that is already there or Debian's `rustup` package, and
    `Cargo.lock` pins Russh (0.66.2 since 2026-12-29), russh-sftp 4.0.0 and every other crate, fetched
    from crates.io like the Go module. The build takes about a minute the first time; its target directory
    outlives the run.
- ✅ **JSch, against our server** (2026-11-26) - the other Java lineage, and the more widely embedded
  one: Ant's `sshexec`/`scp` tasks, Maven wagons, Eclipse, Jenkins plugins, Spring Integration. JCraft
  stopped at 0.1.55 in 2018, before the ETM MACs and AEAD ciphers our server insists on; the
  maintained line is Matthias Wiede's fork, which Debian 13 ships as `libjsch-java` 0.2.19 under the old
  name. It shares no code with MINA. JSch is a client only, so `Tests/interop/jsch/JschPeer.java` is
  too, compiled in WSL against the distribution's jars like the MINA peer - `JschInteropTests`,
  28 checks: exec and exit status, eight key exchanges (sntrup761 included, on BouncyCastle; JSch 0.2.19
  has no ML-KEM), five cipher/MAC pairs, six host-key algorithms (RSA with SHA-2 only), five user-key
  types read by JSch's own `openssh-key-v1` parser (RSA signing with SHA-2 from our `server-sig-algs`),
  SFTP through `ChannelSftp` (upload with the close checked, rename, stat, symlink, readlink, lstat,
  download through the link, listing, remove), a wrong host key refused.
  - **No defect found**, all 28 green at the first run. JSch's symlink puts the two strings on the wire
    in OpenSSH's order, which agrees with ours.
  - JSch reports what it negotiated only in its log, so the peer reads the algorithms from there; and
    its `Check*` settings would quietly drop an algorithm it cannot run here, so a restriction to one
    algorithm turns them off and fails loudly instead.
- ✅ **wolfSSH, both ways** (2026-11-26) - the embedded C lineage beside Dropbear: wolfSSL's SSH
  library for devices and RTOSes, mostly met as an embedded server, built on wolfCrypt and sharing no
  code with OpenSSH, libssh or Dropbear. Debian packages wolfSSL but not wolfSSH, so
  `Tests/interop/wolfssh/build-wolfssh.sh` fetches the pinned release (1.6.0) from GitHub, checks its
  SHA-256 and builds the library against `libwolfssl-dev` 5.7.2 into `~/.cache/hermod-interop/wolfssh`
  (about fifteen seconds, once per version); `wolfssh_peer.c` is, like the libssh peer, both a client
  speaking the JSON peer contract and a server for our client - `WolfSshInteropTests`, 42 checks:
  - wolfSSH's client against our server: exec and exit status, seven key exchanges, the two AES-GCM
    ciphers, six host-key algorithms (RSA with SHA-2 only), five user-key types read by wolfSSH's own
    `openssh-key-v1` reader, SFTP (upload with the close checked, rename, stat, download, listing,
    remove), a wrong host key refused.
  - Our client against wolfSSH's server: exec and exit status, the same seven key exchanges, the two
    AES-GCM ciphers, five key types both as wolfSSH's host key and as our user key, SFTP against
    wolfSSH's own SFTP server, a wrong host key refused.
  - **No defect found.** What the two of us share is the narrowest of any peer, and the gaps are
    wolfSSH's: on Debian's wolfSSL it has no post-quantum key exchange and no ChaCha20, and its only
    MACs are the encrypt-and-MAC `hmac-sha2-*` we do not implement (§0.5), so AES-GCM is the one cipher
    family in common and AES-CTR cannot be negotiated at all. With GCM the two disjoint MAC lists stop
    neither side, as OpenSSH's `aes*-gcm@openssh.com` defines it (the MAC is implicit in the cipher). Its SFTP has no SSH_FXP_SYMLINK or
    SSH_FXP_READLINK in either role, so these transfers work without a link.
  - wolfSSH names what it negotiated only in prose ("ECDH"), so where it is the client the algorithm
    names come from our own server's audit record (`RecordingAuditSink.LastKeyExchange`). And its
    server takes an `openssh-key-v1` host key only for ML-DSA composites, so the peer reads our file
    with wolfSSH's reader, takes the private section apart and has wolfCrypt write it out as DER.
  - wolfSSH has no generated options header: its feature switches reach the compiler on the command
    line, and the public structs are laid out by them. `build-wolfssh.sh` records the flags it built
    with, and the peer is compiled with exactly those.
- ✅ **Dropbear under a forced command** (2026-11-27) - three checks of our client in
  `DropbearInteropTests` pin what section 10.5 of the SSH Keying Material Exporter white paper says
  of Dropbear: it refuses a subsystem of our own name even with `command=` in `authorized_keys`,
  because it checks the name before it applies the command. The forced command does run for `exec`
  with the name in `SSH_ORIGINAL_COMMAND` and the exit status returned, and for the subsystem
  `sftp`, which then learns only the path of Dropbear's SFTP server. A protocol of its own therefore
  runs behind Dropbear only if its clients send `exec` instead of `subsystem`.
- 🔶 **Tier 3 peers** (§11.1) — libssh ✅, Apache MINA SSHD ✅, Russh ✅, JSch ✅, wolfSSH ✅ (above).
  Open: WinSCP, FileZilla, native OpenBSD, legacy OpenSSH. Which of them matter is open decision 6 in
  §13.
- ✅ **Certificates against AsyncSSH and Go** (Hermod PR #215), both ways - each peer reads and
  checks ours, and we check theirs:
  - AsyncSSH and Go log in to our server with a user certificate our mini-CA issued, and with one they
    issued themselves (`generate_user_certificate`, `Certificate.SignCert`) from a CA key our generator
    wrote; one naming another user is turned away. Our server knows no plain key in these tests.
  - Both verify our server's host certificate through the CA alone (`@cert-authority`,
    `CertChecker.IsHostAuthority`), and refuse one issued for another name.
  - Our client verifies a host certificate AsyncSSH issued, and logs in to an AsyncSSH server with our
    user certificate, which AsyncSSH checks through a `cert-authority` line.
  - **Found on the way:** our client put the plain host-key algorithms before the certificate ones, so a
    server offering both - sshd, AsyncSSH, nearly every server with a host certificate - was always
    asked for the plain key, and `HostKeyPolicy.HostCertificate` through the façade could never succeed.
    The defaults now put certificates first, as OpenSSH's do; a certificate the policy does not take is
    tried again as the key it certifies, as OpenSSH retries "with plain key", so a pin on the plain key
    still holds; and the host-key rotation looks for the session's key as that certified key. Hermetic in
    `FacadeHostCertificateTests`, `Negotiate_PrefersAHostCertificate_OverThePlainKey` and
    `HostKeys_AreAdvertisedAndProven_WhenTheSessionRanOnAHostCertificate`.
- ✅ **PuTTY's `psftp` and Go's SFTP module against our SFTP subsystem:**
  - `Psftp_TransfersAndManagesFiles_OnOurServer` runs one batch: `mkdir`, a multi-chunk `put`, `ls`, `mv`,
    `get`, `rm`, `chmod` and `reput`, which resumes an upload from the size it finds.
  - `GoCrypto_TransfersFiles_WithPkgSftp_OnOurServer` drives `github.com/pkg/sftp` with 64 requests in
    flight per file, reading and writing - concurrency no other peer here puts on the server - through
    upload, rename, symlink (OpenSSH's argument order), readlink, lstat, a download through the link,
    listing and removal.
  - Both check what landed on our disk. Neither found a fault. TinySSH authentication stays out of reach by
    design (§11.1).
- ✅ **The post-auth-rekey gate against a real OpenSSH** (≥ 10.4 disconnects a peer that sends non-KEX
  traffic during a rekey): our client and server rekey while data streams, against `ssh` and `sshd`, each
  side starting the rekeys in turn. The nightly of 2026-10-30 passed all four against upstream
  OpenSSH 10.6p1, together with the other 51 OpenSSH checks.
- ✅ **Windows figures re-measured** (2026-11-03, at `1808f19`): the M9 notes' figures came from an LF
  working tree, so they were taken again where the line-ending defect would show.
  - A fresh clone from GitHub with `core.autocrlf=true` (`WslInterop.cs` CRLF on disk), interop venv
    copied in, run twice: **161 of 162** (only the ssh-agent check skips), after a first run of 160 in
    which the first WSL fixture met a cold WSL.
  - The `windows-latest` CI leg: **74 of 162 run, 88 skip, none fail**. 87 of the skips are the WSL
    fixtures (a hosted runner has no WSL), plink included, and one is ssh-agent (§12, §11.6).
- ✅ **Native Windows peers** (2026-11-27): AsyncSSH, Paramiko, ncclient and the Go harness need no
  Linux, yet skipped on Windows wherever WSL was missing - the `windows-latest` leg - or could not reach
  the test listener through the firewall, as on the developer machine.
  - `PeerPlatform` (`Tests/interop/PeerPlatform.cs`) runs them as ordinary Windows processes on the
    test's own loopback: no path translation, no address to probe. The JSON contract of the drivers,
    the readiness wait of a server and the peer log are shared with `WslInterop`, which stays the
    Linux side.
  - `setup-windows.ps1` puts the Python peers into `Tests/interop/.venv-interop-win`, under Windows
    PowerShell 5.1 as well as 7; `GoCryptoSshInteropTests` builds its harness with any `go.exe` on the
    PATH. Where both a native and a WSL environment exist, the native one is used - the Linux build of
    the same peers is what the Debian leg runs on every commit.
  - The `windows-latest` leg provisions both (`setup-python`, `setup-go`, the script under
    `shell: powershell`), and a step after the tests reads the TRX and fails the leg if any check of
    the five fixtures did not pass - the Windows counterpart of the Debian leg's no-skip gate, narrowed
    to what this leg provisions.
  - Measured on the developer machine: **26 of 26** Python checks pass natively (Python 3.14.5,
    AsyncSSH 2.24.1, Paramiko 5.1.0, ncclient 0.7.1), where all of them had skipped; the ten Go checks
    skip there for want of a `go.exe`.
  - On the `windows-latest` leg (PR #86, merged as `5f10c31`): **116 of 391** pass, up from 80, and the
    gate counts all five fixtures complete — AsyncSSH 10 and its server 7, Go 10, ncclient 2, Paramiko 7.
    Go 1.26.0 built the harness natively, and `pkg/sftp`'s check passed with its symlink created by our
    server on Windows; the Python peers ran under 3.14.10 with AsyncSSH 2.24.1, provisioned by
    `setup-windows.ps1` under Windows PowerShell 5.1.
- ✅ **Native Windows peers, second round** (2026-11-27): Apache MINA SSHD, JSch and Russh the same way,
  the ones among the WSL peers that need no Linux either.
  - The Java peers are built with any JDK on the PATH (`JavaPeers`, `Tests/interop/JavaPeers.cs`)
    against the releases Debian 13 ships - MINA SSHD 2.13.2, JSch 0.2.19 - which `setup-windows.ps1`
    fetches from Maven Central, checks against pinned SHA-256s and stores under Debian's file names, so
    a fixture names its jars once and the class path follows from the platform.
  - Russh is built with any cargo on the PATH, the toolchain `rust-toolchain.toml` pins installed by
    the script. Two things it took: aws-lc-sys, under Russh's crypto, assembles parts of AWS-LC with
    NASM and fails without it, so the fixture sets `AWS_LC_SYS_PREBUILT_NASM=1` to use the objects the
    crate ships for Windows; and the peer's SFTP server called Unix-only APIs - `pread`/`pwrite`,
    `chmod`, `symlink` - which now have Windows twins (`seek_read`/`seek_write` in a loop, the
    read-only bit, `symlink_file`) behind `cfg`.
  - **Found on the way:** MINA's SFTP server on Windows refuses every upload that carries a mode.
    It hands the permissions of `SSH_FXP_OPEN` on to `Files.newByteChannel` as a
    `PosixFilePermissions` attribute, NTFS has no POSIX view, Java throws
    `UnsupportedOperationException`, and MINA answers `SSH_FX_OP_UNSUPPORTED` - for our client as for
    OpenSSH's `sftp`, which sends a mode too. `mkdir` with the same mode succeeds. The peer's
    `SftpFileSystemAccessor` drops the attributes where the file system has no POSIX view; on Linux
    nothing changes. A MINA limitation, not ours: worth a report upstream if anyone serves SFTP from
    MINA on Windows.
  - The `windows-latest` leg adds `setup-java` (Temurin 21; the image's default Java 8 lacks `var`),
    and the gate covers all eight native fixtures.
  - Measured on the developer machine: **130 of 130** - MINA SSHD 51, JSch 28, Russh 51 - all of which
    had skipped there.
  - On the `windows-latest` leg (PR #91, merged as `52ca8b9`): **248 of 395** pass, up from 116, and the
    gate counts all eight fixtures complete - the three new ones with the same 130 checks as on the
    developer machine, the five of the first round unchanged. Temurin's javac 21.0.13 built both Java
    peers against the pinned jars, and Rust 1.98.1, installed by `setup-windows.ps1` through the
    runner's rustup, built Russh with aws-lc-sys's prebuilt objects; the two OpenSSH-TOTP checks of
    #88 that need no WSL account for the rest. The price is time: the test step took 270 s instead of
    61 s. About 130 s of that is Russh's first build - a hosted runner keeps no target directory between
    runs - and 55 s MINA SSHD's 51 checks; JSch's take 16 s, Russh's own 14 s. The Debian leg pays the
    same cold build, about 60 s of its test step.
  - ✅ **Russh's target directory cached** (2026-11-28): `ci.yml` keeps it between runs on both legs
    with `actions/cache`, keyed on `Cargo.lock` and `rust-toolchain.toml` and without restore-keys, so
    a bump costs one cold build and starts a clean directory rather than growing the old one. A warm
    build out of a fresh copy - as the fixture makes one - took 27 s on the developer machine, the
    peer's own crate and the link.

### 0.4 Decisions pending

- ⬜ **ChaCha20-first** as the default cipher versus AES-GCM on AES-NI hardware, and whether a vectorised
  ChaCha20 is worth it (M10 row, §12).
- ✅ **What a client sees when a tunnel's target cannot be reached** - decided and done with Hermod PR #572
  (§0.2): "connect failed", the detail in the audit alone. The other three questions of Hermod PR #547 were
  decided with Hermod PR #562: the older relays are removed, `-R` is audited, and nothing is granted
  unrecorded.
- ⬜ **NuGet packaging** — deferred; the SSH code ships inside the Hermod assembly (§13, decision 2).
- ⬜ **Branch protection for admins** (`enforce_admins`): direct pushes to `master` currently bypass the
  required checks and are tested only after the fact (§11.6).

### 0.5 Deliberately not supported

Not gaps but scope (§1 Non-Goals and Parked): SCP, X11 forwarding, GSSAPI/Kerberos, compression,
ControlMaster-style multiplexing, agent forwarding in either role and an agent *server*, FIDO2 `sk-*`
keys, hostbased authentication, Unix-domain-socket forwarding, SOCKS / dynamic forwarding, PKCS#11,
PuTTY `.ppk` import, SFTP versions above 3, and every SHA-1 or legacy construction on the wire (`ssh-rsa`
signatures, DH group-exchange and SHA-1 groups, CBC, 3DES, encrypt-and-MAC HMACs) — with no opt-in; a key
*file* encrypted with AES-CBC is read (§0.2), one with 3DES is not. X11 and agent-forwarding *requests*
are refused and audited.

**Agent forwarding, reconsidered 2026-11-03 and kept out.**
- *ProxyJump does the job:* the usual reason for it - reaching a host behind a bastion with one's own
  keys - is served by ProxyJump (§0.2), which never lets the bastion near a key.
- *The risk:* a forwarded agent can be used by anyone with root on the server for as long as the session
  lasts. OpenSSH itself advises ProxyJump instead.
- *Little to gain here:* our servers run application handlers (OCPP, the admin console, SFTP), not shells
  from which people go on to `ssh`.
- *Done properly it is large:* the destination constraints of `ssh-add -h` (`session-bind@openssh.com`)
  belong to forwarding as OpenSSH now does it.
- *The case that would change this:* a bastion or tool built on Hermod that goes on to the stations on a
  signed-in user's behalf, with that user's keys - the server side, as an agent in the handler's context.
  Short-lived certificates are the alternative to weigh then.
- *What follows for testing:* RFC 9987's IANA names (`agent-req`, `agent-connect`, `agent-forward`) cannot
  be provoked from a real OpenSSH - it uses them only towards a server that advertises `agent-forward` in
  EXT_INFO, which ours, refusing forwarding, must not. They stay covered by hermetic tests; both spellings
  are refused and audited.

### 0.6 Hot topics

Not scheduled yet, but next in line. Reviewed 2026-11-28: the first topic has landed and is described as
built; the admin console it carried became a topic of its own and has landed since as well (§0.2), and
the work since has added four more.

- ✅ **Custom subsystems on both sides — the SSH route to what EVQI Transport is after.** Landed in
  Hermod `c39bc053` and `c15cadfe` (§0.2): the factory, `OpenSubsystem` and the message protocol. Where
  the implementation departs from the plan as it was decided, it says so below. EVQI Transport
  wants several independent streams, OCPP among them, multiplexed in parallel over one or more TCP
  connections. An SSH connection already is that: channels with their own flow control, opened and closed
  independently, next to SFTP, forwards and `exec` on the same authenticated connection. What was missing
  was a way to put an application protocol of one's own on a channel by name (RFC 4254 §6.5).
  - **Server, as built:** not the table of name → handler the plan had, but a factory.
    `SshServerOptions.Subsystems` is an `SshSubsystemFactory`, asked for every request with the
    signed-in `SshSessionInfo` and the name, and answering an `SshSubsystemHandler` or null to refuse.
    That makes the grant a decision per session, not per name: the factory sees the user, the method,
    the key or certificate, the peer and the credential's restrictions. The handler gets an
    `SshSubsystemContext` - session, name, channel, `Closed`, `Stopping` - and the server sends the
    exit-status when it returns. `SubsystemRequestedEvent` audits every request, and
    `SshSessionRestrictions.PermittedSubsystems` confines a credential to some subsystems. Inside,
    `SshServer` turns the factory into the `SshSubsystemResolver` that `SshSessionChannel.ServeAsync`
    asks per session (Hermod PR #220), the hook `SftpSessions` hangs off as well.
  - **Client, as built:** `SshClient.OpenSubsystem(name)` returns the `SshMuxChannel` rather than a
    `Stream`: read from `Input`, send with `SendDataAsync`, one writer at a time. A refusal throws
    `SshSubsystemRefusedException` and closes the channel again. `OpenSftpClientAsync` and
    `SshMessageClient` both sit on it.
  - **OCPP over a subsystem — decided 2026-11-02:**
    - *Framing:* a length prefix plus a type byte — `uint32` length (big-endian, as SSH and SFTP frame
      theirs) of what follows, one type byte, then the payload. WebSocket gives OCPP-J its message
      boundaries; a channel is a byte stream. Types:
      - *text message* and *binary message* — OCPP-J is text; the binary type leaves room for encodings
        such as CBOR;
      - *close* with a `uint16` code and a UTF-8 reason, taking WebSocket's close codes (1000 normal, 1008
        policy violation, …) — an SSH channel's CLOSE carries no reason, and this is the one thing a
        stream of OCPP messages misses most when it ends.

      Weighed against real WebSocket frames (Hermod has the codec, `HTTP1/WebSocket/WebSocketFrame.cs`):
      their client-to-server masking is pointless inside SSH, fragmentation, interleaved control frames
      and 64-bit lengths widen the parser for nothing SSH does not already give, and there is no HTTP
      handshake to negotiate extensions in — so it would have been a WebSocket dialect anyway. The two
      points left open here are answered by `c15cadfe`: the cap is the receiver's message limit for
      TEXT/BINARY (16 MiB by default then, 64 MiB since `20800d8c`) and 64 KiB for every other kind, checked before allocating; and
      there is an application-level PING/PONG, since SSH keepalive proves only the peer's SSH layer.
    - *Names and versions:* versioned names such as `ocpp2.0.1@…`, and a generic `ocpp@…` — names without
      `@` belong to the IANA (RFC 4251 §6). A client asks for versioned names in order and the server
      refuses what it does not speak, in place of `Sec-WebSocket-Protocol`. With the generic name the
      version is not in the name, so it has to be agreed inside the stream - answered by `c15cadfe`: the
      client's HELLO names the subprotocols it speaks in order, and WELCOME picks its first one the server
      speaks.
    - *Identity:* the station logs in with an SSH key or an SSH certificate instead of Basic Auth or a TLS
      client certificate (OCPP security profiles 1–3); its ID is the user name, or the certificate's key
      ID or principal. Certificates bring expiry and revocation without a TLS PKI.
    - *Behaves like the classic WebSocket:* one full-duplex stream of messages per station; either side
      sends a CALL whenever it likes — the CSMS calls the station (`RemoteStartTransaction`, `Reset`) on
      the same stream — and both keep reading and match results to calls by message ID. The channel's
      EOF and CLOSE end it, where WebSocket has its close handshake.
    - *Liveness:* SSH keepalive (`KeepAliveInterval` on the client, `ClientAlive*` on the server) in place
      of WebSocket ping/pong.
    - *More than one TCP connection:* SSH multiplexes over one; a channel cannot move to another
      connection, and one lost segment stalls every channel on it (TCP head-of-line blocking). Spreading
      streams over several connections is the job of EVQI's channel sessions, with SSH as one of
      their bindings (below).
  - **Alongside on the same connection:** SFTP for firmware and logs, `-R` for diagnostic access, `exec`
    for maintenance — the actual gain over one WebSocket per station.
  - **Tests:** ✅ `ssh -s <name>` against our server (`OpenSshSubsystemInteropTests`); ✅ our client
    against `sshd` with `Subsystem` lines of its own (`OpenSshServerInteropTests`, 2026-11-24): a
    megabyte echoed both ways at once with exit status 0 after our EOF, a failing subsystem's stdout and
    its exit status 3, and a name sshd does not serve refused as `SshSubsystemRefusedException` with the
    connection still usable afterwards — verified to go red when the client ignores the refusal. Found on
    the way: sshd forwards a *command's* stderr as extended data but not a *subsystem's* — it is dropped,
    not even logged, and OpenSSH's own `ssh -s` sees the same, so the test pins an empty stderr;
    ✅ NETCONF (RFC 6242) as an existing standard subsystem to check the mechanism against
    (`NcclientInteropTests`, 2026-11-24): **ncclient**, the Python NETCONF client network automation runs
    on, holds a whole session on a `netconf` subsystem of our server - `<hello>`s, `<get-config>` with a
    256 KiB reply, a `<lock>` answered by our `<rpc-error>`, `<close-session>` - in base:1.1's chunked
    framing and in base:1.0's end-of-message framing, as the `<hello>`s settle it. The NETCONF side is a
    few dozen lines of the test, not a library feature: what is under test is our subsystem channel
    carrying a standard to an independent client. Our replies go out in chunks of 1, 17, 4096 and 999
    bytes, sliced into 1500-byte sends wherever chunk headers or the end marker fall; with two bytes of
    every such send swapped inside Hermod's `SendDataAsync`, the chunked case goes red.
  - Known subsystems for reference: `sftp`, `netconf` (RFC 6242), `snmp` (RFC 5592), `publickey`
    (RFC 4819), `powershell` (PowerShell remoting).

- ✅ **An admin console — the same mechanism with another protocol in it** (the parked
  "admin-console subsystem", confirmed 2026-11-02). An application that carries its own SSH server —
  a charging station, a CSMS backend — offers its management under a name of its own, say
  `admin@graphdefined.com`, reached with `ssh -t -s … admin@graphdefined.com`:
  - *No operating-system shell:* the application answers the commands itself, against its own objects
    — `status`, `config get|set …`, `logs tail --level warn`, `connector 2 unlock`, `reboot --soft`.
    On a device, on Windows or in a container there is often no shell worth exposing; the console can
    do exactly what the application offers and nothing else.
  - *A session, not single commands:* `exec` is one free-form command per channel; a subsystem is a
    lasting session with a protocol of its own that can be versioned (`admin-v2@…`).
  - *For people and for tools:* with a PTY an interactive console; without one, a machine-readable
    protocol in the framing above (JSON-RPC, say) — or a name of its own for the tool.
  - *Alongside:* SFTP for logs and firmware and `-R` for diagnostic access on the same connection.
  - *As built* (Hermod `84ccaa10`, §0.2): the factory above decides per session, and reads the
    certificate that signed in off it - `SshSessionInfo.Certificate`, its key id, principals and
    extensions - so "only certificates with the CA's grant" is one condition; `PermittedSubsystems`
    confines a credential to the console alone, and `SubsystemRequestedEvent` audits every request.
    The console gets the terminal `ssh -t -s` asked for (`SshSubsystemContext.Terminal`: `Pty`, `Size`,
    `WindowChanged`, signals, breaks), or none - and knows which.
  - *Tested whole:* our client in `SubsystemTerminalTests`, OpenSSH's `ssh -tt -s` with certificates
    from `ssh-keygen` in `OpenSshAdminConsoleInteropTests` - granted by an extension of the CA's,
    refused without it, refused the terminal where the certificate says `no-pty`.
  - *Left to the application:* the console itself - its commands, its line editing (there is no
    terminal driver in between), and a machine-readable variant under a name of its own.

- 🔶 **SSH over WebSocket for devices behind firewalls** — promoted from the deferred backlog (§1,
  "SSH-over-WebSocket transport") now that it has a user: the EVChargingTestEnvironment (OCTAL) plan of
  2026-11-27. A charging station reaches its CSMS only outward, over the `wss://` connection its OCPP
  already uses - through NAT, firewall and proxy - so nobody can dial in to it.
  - *Roles reversed:* the station opens the WebSocket but is the SSH **server**; the CSMS side is the
    SSH client. SSH's authentication and host keys work unchanged inside the tunnel.
  - *A connection of its own, not a frame type:* the tunnel is a second WebSocket connection, opened on
    demand, that names its subprotocol in `Sec-WebSocket-Protocol` (`ssh.open.charging.cloud`); its
    binary frames carry SSH's byte stream as it is. The OCPP/CBOR
    connection stays untouched - no type byte in front of every frame - since a station may hold
    several WebSocket connections at once.
  - *In Hermod:* `SshTransport` already runs over any `IDuplexPipe`; what is needed is such a pipe over
    a WebSocket connection's binary frames, and a way to hand it to `SshClient` and `SshServer` in place
    of a TCP socket - on both sides, so neither needs to know what carries it.
  - *Subprotocol name, decided* (2026-11-28): `ssh.open.charging.cloud`, not the suggested
    `ssh@open.charging.cloud` - a WebSocket subprotocol is an HTTP token (RFC 6455, Section 4.1), and
    `@` is a separator, not a token character. The SSH names of the same family (`totp@...`,
    `messages@...`) keep their `@`, as SSH's own naming rules want it.
  - *As built* (Hermod `4126aee2`, merged in #358 → `30ed57a5`): `SshWebSocketEndpoint` on an HTTP
    path, all four ways round - `SSHClient.Connect(SshWebSocketClient)` / `SSHClient.ConnectOver(pipe)`,
    `SshServer.ConnectOut(SshWebSocketClient)` / `SshServer.ServeAsync(pipe)`, the last through the
    same authorization, limits and audit as a connection accepted on the port. A client that does not
    offer the subprotocol is answered 400, a text message closes with 1003, nothing is compressed;
    messages carry at most 32 KiB out and may be 1 MiB in. Hermetic loopback tests in
    `SshOverWebSocketTests`; described in Hermod's `SSH/README.md`, "Over a WebSocket".
  - *Against a WebSocket that is not ours* ✅ (2026-11-28): `Tests/interop/python/websocket_bridge.py`,
    Python's `websockets` (17.x, RFC 6455) written from the README alone, with OpenSSH as the SSH on
    its far side wherever ours is not under test (`SshOverWebSocketInteropTests`, 8 cases):
    - the station's case: our `SshServer.ConnectOut` opens the WebSocket to their endpoint, OpenSSH's
      client drives it through, and the station's server ends with the WebSocket;
    - our `SshWebSocketClient` through their endpoint to an `sshd`: a megabyte back, whole;
    - OpenSSH's client with theirs as its `ProxyCommand`, through our endpoint to our server, logged in
      by HTTP Basic from the URL: a megabyte out in messages of at most 32 KiB, and of the
      permessage-deflate their client offers, nothing taken;
    - their client breaking the rules: no subprotocol or another one (400), no credentials (401), a
      text message (1003, after our identification came as a binary one), compression offered (none).

    Nothing disagreed. Websocat was the other candidate; Debian packages none and CI would have to
    download a binary, while `websockets` comes with the venv's pip. The OpenSSH cases need WSL or
    Linux, so the Windows CI leg runs the rule breaks only; the Debian leg runs all eight.
  - *Through forward proxies* 🔶 (2026-11-28) - what a station behind a corporate proxy needs before
    any of this.
    - *In Hermod*: Hermod #361 (merged as `14da4f03`), built by the EVChargingTestEnvironment (OCTAL)
      session. `WebSocketClient.Proxy` and `SshWebSocketClient(Proxy:)` take an `HTTPProxy`. The
      client asks it with `CONNECT` (RFC 9110, Section 9.3.6) for a tunnel, and the TLS to the server
      and the upgrade run inside it. `Proxy-Authorization` is sent preemptively: any HTTP
      authentication, or a one-time password, which over an `https` proxy with a pinned key can be
      bound to the TLS to the proxy. HTTP/3 is not tunnelled. `SshWebSocketClient.ConnectAsync` is
      `OpenAsync` from then on.
    - *Against proxies that are not ours* ✅: `Tests/interop/forward-proxy.sh` starts Squid 6.13 (the
      proxy of most corporate networks) or tinyproxy 1.11.2 (that of routers and embedded Linux).
      Behind either is Python's `websockets` endpoint, with OpenSSH behind it or in front of it
      (`SquidForwardProxyInteropTests` 9 cases, `TinyproxyForwardProxyInteropTests` 7):
      - our client through the proxy with HTTP Basic to an `sshd`: a megabyte back, whole;
      - the station's `SshServer.ConnectOut` through the proxy, OpenSSH driving it;
      - 407 without credentials, its Basic challenge passed on - in `Connect`'s answer, and in the
        `HTTPProxyException` within `SshWebSocketException`;
      - wrong credentials refused;
      - a port the proxy does not open refused with 403, without a WebSocket reaching the endpoint;
      - every refusal of the proxy `FromProxy`, the proxy's status as it sent it, and the
        `HTTPProxyException` within; and the endpoint's own 401 through an open tunnel - the endpoint
        behind HTTP Basic - not `FromProxy`, with the endpoint's credentials the upgrade taken;
      - `wss` to the endpoint inside the tunnel, its key pinned;
      - Squid only: an `https` proxy with a pinned key, so TLS 1.3 in TLS; and one whose key is not the
        pinned one is answered 502 before any `CONNECT` - no credentials go to it.

      Every positive case reads the proxy's own log for exactly one tunnel to the endpoint's
      host and port, and for neither the upgrade's path nor its subprotocol: both went inside.
    - *Found:* tinyproxy answers wrong credentials with 401 and no challenge, where RFC 9110,
      Section 15.5.8 has 407. #361 passes it on as it came, and the test says so. That is intended
      (OCTAL, 2026-11-28): Hermod keeps the proxy's status and does not make it a 407.
    - *Asked of #361:* a refusal by the proxy reaches `SshWebSocketClient` callers as "The server did
      not take the upgrade" - with a 401 or 403, indistinguishable from the server's own.
      - *Answer* ✅ (OCTAL, 2026-11-28): fixed in Hermod #365 (merged as `14437ed7`, with the OCPP
        tunnel work). `OpenAsync` throws `SshWebSocketException` with
        `FromProxy = true`, the `HTTPProxyException` as `InnerException`, the status the proxy sent
        as `HTTPStatusCode`, and the message "The proxy <url> did not open a tunnel to the server:
        <status> ...". tinyproxy's 401 counts as a refusal by the proxy too. A refusal by the
        endpoint keeps `FromProxy = false`.
      - *Here* ✅: `libs/Hermod` is at `14437ed7`, and the refusal cases assert on `FromProxy` and on
        the status: 407 without credentials; 403 for a port the proxy does not open; 407 from Squid and
        401 from tinyproxy for wrong credentials; 502 for an `https` proxy with another key. The
        endpoint's own 401 keeps `FromProxy = false` (`TheEndpointsOwnRefusal_ThroughTheTunnel_IsNotTheProxys`;
        `websocket_bridge.py server ... basic <user> <password>`).
    - *Not covered by these tests:* NTLM/Negotiate (no challenge-response round), `HTTPS_PROXY`/
      `NO_PROXY`, and client certificates towards the proxy - follow-ups, as #361 says.

- ✅ **`ssh -J` to destinations of the application's, with OpenSSH** (2026-11-28). Hermod #365
  (merged as `14437ed7`) added `SshServerOptions.Destinations`: asked first for every `direct-tcpip`,
  with the session, the host and the port; where it answers with a handler, the channel goes wherever
  the handler takes it - a charging station's tunnel - and neither the forwarding policy nor
  `no-port-forwarding` is asked. So a CSMS serves `ssh -J operator@csms operator@CP001`, SSH end to end.
  - *As built*: `OpenSshJumpDestinationsInteropTests`, OpenSSH's own client (the native `ssh`, no WSL)
    through our jump host to a station of ours that is reached through a pipe alone, 6 cases:
    - `-J` to "CP001": the command runs on the station, its host key checked strictly under that name;
    - another key known for "CP001": OpenSSH stops after the jump, which itself went through;
    - `-W CP001:22`: the station's identification string on stdout, from the pipe;
    - a name the application answers null for, with forwarding off: refused, and OpenSSH says so;
    - the same where the policy allows it: forwarded as before, to the station's loopback port;
    - a `restrict` key: "CP001" is reached, the port forwarding to 127.0.0.1 refused although the
      policy would allow it.
  - *Found:* OpenSSH writes the host name in lower case before it makes the jump's `-W` (9.5p2, 10.0p2,
    10.6p1 alike: `-W '[cp001]:22'`), while `-W CP001:22` given by hand keeps the case. A destination
    factory that compares names as typed - `host == "CP001"` - never reaches the station with `ssh -J`;
    it has to compare them as DNS does, without regard to case. Told to the EVChargingTestEnvironment
    (OCTAL) session (2026-11-28): its CSMS finds the station all the same - WWCP_OCPP's
    `NetworkingNode_Id` compares without regard to case -, only the log and the permission scope
    ("destination:cp001") carry the lower case. ✅ Said in Hermod's `SshDestinationFactory` docs and
    SSH README (Hermod#368, `1a40a3cc`): compare names without regard to case; OpenSSH lowercases the
    `-J` host.

- ✅ **The message protocol against an implementation that is not ours.** `SshMessageServer` and
  `SshMessageClient` (§0.2) were tested hermetically only, our code on both ends - the blind spot this
  repository exists for.
  - *As built* (2026-11-28): `Tests/interop/python/asyncssh_messaging.py`, the protocol written from
    `Hermod/SSH/Messaging/README.md` alone on top of AsyncSSH - a client that runs a script of frames
    against our server, and a server for our client. `AsyncSshMessagingInteropTests`, 19 cases: the
    handshake with the client's first choice that the server speaks, an application property in HELLO
    and in WELCOME, TEXT (UTF-8 beyond ASCII) and BINARY echoed, PING and PONG both ways, CLOSE answered
    with the same code; the three refusals (`unsupported-subprotocol`, `hello-expected`, a validator's
    `connection-exists` with `retryAfter`); every rule break after WELCOME with the close code the README
    names (1009, 1002, 1007), the limits judged from the header alone; a frame of an extension skipped;
    a second client of the same login, refused as `connection-exists` while the first answers the
    probe, and served once the first, reading nothing, is closed with `4001`; and our client refusing
    a subprotocol it never offered, closing with 1009 above its own limit, and keeping to the server's
    `maxMessageSize` for what it sends.
  - *Where it runs:* our client against their server everywhere the Python peers are; their client
    against our server where a peer can reach our listener - natively, on the Debian CI leg, or in
    WSL on Linux (19 of 19 natively in WSL; on this Windows desk the firewall skips those 14).
  - *What it found:* the README was enough to implement from, and our side kept to it - but for one
    rule: a TEXT first was refused as `invalid-hello`, not `hello-expected` (fixed, §0.2).
  - ⬜ *Left open, a design question rather than a breach:* the message events run on the connection's
    reading, so a handler that takes longer than `PingEvery × MaxOutstandingPings` leaves the peer's
    PONGs unread, and the peer is taken for dead although it answered. Found when the test's first
    echo handler waited in place; the README's "nothing at all has come from it" is true of the channel,
    not of what was read. Either the events leave the reading (and lose their order), or liveness counts
    what the channel received rather than what was read - or the README says that a handler must not
    hold the reading.

- ⬜ **WinSCP, the first peer only Windows has.** Since the `windows-latest` leg runs peers natively
  (§0.3), a Windows-only client no longer needs a machine of its own. WinSCP is the SFTP client most
  Windows users have, and its .NET assembly ships on NuGet together with `WinSCP.exe` - provisioned the
  way SSH.NET is, on a developer box and on the hosted runner alike, with no WSL. Which tier 3 peers
  matter is still open decision 6 (§13); this one has become cheap.

- ✅ **SSH as a binding of EVQI's channel sessions** (Hermod `7ee4396e`, Hermod #406, #412, #415,
  #419 and #428, 2026-12-06; EVQI Transport work packages B1-B4) - parallel connections, kept alive
  and reconnected, are one of EVQI Transport's core concepts, not an option. The whitepaper
  (`EVQITransport/README.md` in OpenChargingTechnology/Whitepapers) has an `IChannelSession` of named
  `IChannel`s in four classes - Control, Realtime, Bulk, Privileged - over HTTP/1.x (a TCP connection
  per channel), HTTP/2 or HTTP/3 (streams of one connection per certificate domain), and over SSH as a
  fourth binding (its §4.9). Hermod has the session and two of the bindings now:
  - `ChannelSession` (#406, in `Hermod/Channels/`) over any `IChannelBinding`: a control channel the
    session lives and dies with, further channels with the token of the negotiation, and the control
    channel coming back as a `WebSocketClientReconnectPolicy` says.
  - `SshChannelBinding` (#412, the whitepaper's gap H-11): every channel is an `SshMessageClient` on
    the subsystem, on the `SshSharedConnection` of its login or on a connection of its own (`ShapeOf`;
    by default `Realtime` and `Privileged` on their own, `Control` and `Bulk` shared). A further
    channel's HELLO carries `evqiChannel` `{name, class, repr}`, `evqiSession` and, for a privileged
    one, `evqiTicket` (`HelloProperties`). `SshMessageServer` keeps further channels on books of
    their own, under identity and name: a further channel is no second connection of the control
    channel, while a second `logs` is refused as a second control channel is.
  - `WebSocketChannelBinding` (#415) is the HTTP/1.x binding beside it, with the `EVQI-*` headers;
    `ChannelWire` holds what both share.
  - The session's policy (#419): lost channels are reopened per class (`Realtime` after a random
    0-5 s, `Bulk` only with pending work, `Privileged` never), the station limits of the whitepaper's
    §9.2 (`ChannelSessionLimits.Station`), and `IdleTimeout` / `MaxLifetime` per channel.

  Hermetic in `HermodTests/Channels/` and, over SSH, in `SshChannelHelloTests` and
  `SshChannelBindingTests` (loopback against our own server).

  **Measured** (H-11, Hermod #425, `3fde328d`). The multiplexer has no priorities: the channels of a
  connection take turns at its send lock, one packet of at most 32 KiB each. A realtime message on
  the shared connection waits behind the bulk data in the socket buffers, and behind every lost
  segment of it. `SshChannelShapeLatencyTests` measures this over `TcpLinkEmulator`, a link emulated
  in the process: 10 Mbit/s, 25 ms one way, a 50 ms drop-tail queue, Reno congestion windows. At
  1 % loss the realtime messages take 34 ms (median) on a connection of their own and 569 ms on the
  shared one; at 0 % loss 83 ms and 249 ms. That test is B4's acceptance, and the whitepaper's
  §4.9 has the whole table. As it says, `Realtime` goes on a connection of its own by default since
  #428 (`7afd9984`), which decides the whitepaper's question 29.

  Not yet:
  - the channel HELLO against a peer other than our own;
  - the measurement over a real lossy network;
  - WWCP using the session.

---

## 1. Goals & Non-Goals

### Goals (v1)

- Complete SSH2 protocol: transport (RFC 4253), authentication (RFC 4252), connection/channels (RFC 4254)
- Client **and** server from one code base (the transport is symmetric; ~90 % shared code)
- SFTP v3 (client + server subsystem) including the important OpenSSH extensions
- Post-quantum hybrid key exchange: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`
- Public-key authentication (Ed25519, ECDSA, RSA/rsa-sha2) — **essential**
- OpenSSH certificates (`*-cert-v01@openssh.com`) for user **and** host auth, including a built-in mini-CA (issue certificates) — **essential**
- Flexible client-side host key trust: explicit fingerprint pinning via options, known_hosts, host certificates, SSHFP DNS lookups (RFC 4255, DNSSEC-gated, pluggable resolver → Hermod DNS)
- Server-side least-privilege authorization: per-account session permissions with ready-made SFTP profiles — upload-only (device log collection) and download-only (firmware distribution) — **essential**
- Port forwarding as an admin/debugging feature — gated by fine-grained network ACLs (loopback-only, private-networks-only, specific subnets, port sets) on both roles
- **ProxyJump / jump hosts** (client): SSH-over-SSH through one or more bastions, per-hop host-key policy and credentials (`-J` equivalent)
- **SFTP quotas & bandwidth limits** per access profile: max file size, per-session byte/file caps, throughput throttling
- **Typed audit event stream**: structured, strongly-typed events (auth, sessions, transfers, policy/ACL denials, disconnects) for SIEM integration
- **Pre-auth authentication banner** (`SSH_MSG_USERAUTH_BANNER`): server-configurable legal notice; client surfaces peer banners
- **Connection liveness**: keepalive-based dead-peer detection and idle-session timeouts on both roles (`ClientAlive*`/`ServerAlive*` equivalents)
- **Key generation API** (`SshKeyGenerator`): create Ed25519/ECDSA/RSA keys and export all formats; server auto-generates host keys on first run
- **IPv6 as a first-class citizen** throughout: dual-stack listeners, ACLs, known_hosts, address parsing
- **TOTP two-factor authentication** (server side): `publickey` + one-time code over keyboard-interactive, standard authenticator apps **and** a phishing-resistant session-bound variant (reuses Hermod `TOTP`)
- **Session recording** (server side): interactive/exec sessions to replayable asciicast v2, SFTP sessions to structured transcripts — for compliance and demos
- **Keystroke-timing obfuscation** for interactive sessions (chaff packets, OpenSSH `ping@openssh.com`) — defeats keystroke timing analysis
- Interoperability with OpenSSH (≥ 9.x, incl. Windows OpenSSH) and other major implementations as a hard acceptance criterion (full program in §11)
- Hardening: strict KEX (Terrapin mitigation), DoS limits, constant-time comparisons, key zeroization
- Fully `async`/`await`, `CancellationToken`, `IAsyncDisposable`, System.IO.Pipelines, Span/Memory

### Non-Goals (v1, kept open as extension points)

- SCP (OpenSSH itself runs SCP over SFTP these days), X11 forwarding, GSSAPI/Kerberos
- Connection multiplexing à la ControlMaster; compression (`zlib@openssh.com` later, optional)
- SSH1 and any legacy cryptography (CBC, 3DES, hmac-md5/sha1, DH group1, ssh-rsa/SHA-1 — at most as an explicit opt-in)
- Full interactive shell **hosting** in the server (protocol support yes: `pty-req`, `shell`, `exec`; actual PTY hosting via ConPTY only as a demo/extension)

### Parked "fun/optional" features (kept as a backlog, not scheduled in v1)
Reviewed and deliberately deferred: SSH-over-WebSocket transport (Hermod has the WS stack; a hot topic since 2026-11-28, §0.6), `~/.ssh/config` reader, agent forwarding, FIDO2/`sk-*` security keys, Unix-domain-socket forwarding, admin-console subsystem (built since, §0.2 and §0.6), honeypot/tarpit listener. **Committed for v1 from this backlog:** TOTP 2FA, session recording, keystroke-timing obfuscation, ProxyJump, SFTP quotas/bandwidth, typed audit stream, pre-auth banner (see Goals).

### Optional follow-ups (non-blocking technical debt)

- ✅ **Hermod's single-`Stream` record constructors — resolved 2026-08-12 by deleting them** (Hermod
  `f1debe5c`, PR #10). The survey that prompted it: neither base ctor consumes RDLENGTH — the read is
  commented out in `ADNSResourceRecord(Stream, Type)` **and** in
  `ADNSResourceRecord(DomainName/DNSServiceName, Type, Stream)` — so by contract each record type read it
  itself, and whether it did depended on the record:

  | Constructor family | Consumed RDLENGTH | Used by the response parser |
  |---|---|---|
  | `(DomainName, Stream)` / `(DNSServiceName, Stream)` | **39 of 39** | ✅ the only ones `DNSInfo`'s reflection registers |
  | `(Stream)` | **28 of 39** — missing in `A`, `AAAA`, `CNAME`, `DNAME`, `MX`, `NAPTR`, `NS`, `PTR`, `SOA`, `SRV`, `SSHFP` | ⬜ **no callers anywhere** |

  The live path was uniformly correct, so no parsed response was ever affected — but the eleven broken
  ones were *public* and looked usable: `new TLSA(stream)` worked, `new A(stream)` left the stream two
  bytes out of step, a coin-flip API. Fixing the eleven would have preserved a family nobody called and
  no test could meaningfully cover, so the whole family went instead: **41 files, 1012 deletions, zero
  insertions**, and every record type keeps its `(DomainName|DNSServiceName, Stream)` twin. Verified
  here after the bump — 244 DNS tests, 321 hermetic SSH tests, 93 interop checks, all green.

  Worth remembering for whoever touches this next: DNS is the one Hermod subsystem still parsing from
  `Stream` (1 of 88 files mentions `Span`, and only to *send* a UDP payload), where SSH is at 40 of 103
  and QUIC at 61 of 90 with a `ref struct BufferReader`. A span reader that hands each record an
  RDLENGTH-bounded slice would make this class of bug unexpressible rather than merely absent — the
  right shape if DNS parsing is ever revisited, but a migration, not a fix.

---

## 2. Standards & References

| Area | Reference |
|---|---|
| Architecture / numbers | RFC 4251, RFC 4250 |
| Transport / KEX | RFC 4253 (incl. §7.1 `first_kex_packet_follows` — a guessed KEX packet must be discarded when the guess was wrong; Dropbear's `kexguess2@matt.ucc.asn.au` narrows the test to the KEX method), RFC 9142 (KEX update), RFC 8268 (DH-SHA2), RFC 5656 (ECDH/ECDSA), RFC 8731 (curve25519-sha256), RFC 4344 (CTR) |
| PQ hybrid KEX | draft-ietf-sshm-mlkem-hybrid-kex (`mlkem768x25519-sha256`; verified 2026-08-11: draft-10 approved, sitting in the RFC Editor queue — swap in the RFC number once assigned; names + K-as-string encoding unchanged), **RFC 9941** (`sntrup761x25519-sha512`, 2026-04, registers the bare name next to `@openssh.com`), FIPS 203 (ML-KEM) |
| Auth | RFC 4252 (incl. §5.4 `SSH_MSG_USERAUTH_BANNER`), RFC 4256 (keyboard-interactive), RFC 8332 (rsa-sha2), RFC 8709 (Ed25519), RFC 8308 (ext-info / server-sig-algs) |
| ProxyJump | OpenSSH `ssh_config` `ProxyJump`/`-J` (SSH-over-SSH layered on `direct-tcpip`, RFC 4254 §7) |
| Connection | RFC 4254 |
| AEAD | RFC 5647 + OpenSSH semantics (`aes*-gcm@openssh.com`), OpenSSH `PROTOCOL.chacha20poly1305` |
| MACs | RFC 6668 (hmac-sha2), OpenSSH `-etm@openssh.com` |
| Certificates | OpenSSH `PROTOCOL.certkeys`, `PROTOCOL.krl` (revocation, stretch goal) |
| SFTP | draft-ietf-secsh-filexfer-02 (v3), OpenSSH `PROTOCOL` (extensions) |
| Key formats | OpenSSH `PROTOCOL.key` (openssh-key-v1 + bcrypt_pbkdf), PKCS#8, RFC 7468 (PEM), RFC 4716 |
| Agent | **RFC 9987** (SSH Agent Protocol, 2026-05, Proposed Standard — ex draft-miller-ssh-agent; adds IANA names `agent-connect`/`agent-req`/`agent-forward` alongside the `auth-agent@openssh.com` family, implemented by OpenSSH ≥ 10.3) |
| 2FA / TOTP | RFC 6238 (TOTP), RFC 4226 (HOTP), RFC 4256 (keyboard-interactive), `otpauth://` enrollment URI; Hermod `TOTP` (session-bindable variant) |
| Session recording | asciicast v2 (asciinema recording format) for PTY/exec; structured JSON transcript for SFTP |
| Keystroke timing | OpenSSH `PROTOCOL` (`ping@openssh.com`, `SSH_MSG_PING`/`PONG`, chaff-based timing obfuscation ≥ 9.5); background: Song/Wagner/Tian, "Timing Analysis of Keystrokes and Timing Attacks on SSH" (2001) |
| SSHFP / DNS | RFC 4255 (SSHFP RR, type 44), RFC 6594 (SHA-256, ECDSA), RFC 7479 (Ed25519), IANA SSHFP registry (Ed448 = 6); DNSSEC validation as the trust anchor |
| Security | CVE-2023-48795 "Terrapin" → strict KEX (`kex-strict-c/s-v00@openssh.com`; draft-ietf-sshm-strict-kex adds bare `kex-strict-c`/`-s` names — offer both once peers do) |

Primary interop reference: **OpenSSH** — the OpenBSD upstream project, consumed as portable releases under Linux/WSL2, as Windows OpenSSH (`C:\Windows\System32\OpenSSH`) and as the OpenSSH bundled with **Git for Windows** (`C:\Program Files\Git\usr\bin\ssh.exe`, currently 10.2p1 — the PQ-capable client the interop auto-selection picks up via PATH on this Windows box). The "10.2p1" claims in the milestone notes predate the Windows setup: the project originally started on macOS, whose ssh was 10.2p1. Details and the full peer matrix in §11.

---

## 3. Algorithm Portfolio

Order = default preference. Everything configurable via an options object (enable/disable/reorder).

### Key Exchange
1. ✅ `mlkem768x25519-sha256` — PQ hybrid, OpenSSH default since 10.0
2. ✅ `sntrup761x25519-sha512` (+ alias `@openssh.com`) — PQ hybrid, OpenSSH default 9.0–9.9
3. ✅ `curve25519-sha256` (+ alias `@libssh.org`)
4. ✅ `ecdh-sha2-nistp256` / `-nistp384` / `-nistp521`
5. ✅ `diffie-hellman-group14-sha256` (MUST per RFC 9142), `diffie-hellman-group16-sha512`
6. Later, optional: `mlkem1024nistp384-sha384`
- Pseudo algorithms: `ext-info-c`/`ext-info-s` (RFC 8308), `kex-strict-c-v00@openssh.com`/`kex-strict-s-v00@openssh.com` (Terrapin), `kexguess2@matt.ucc.asn.au` (Dropbear's guessed-KEX rule — sent by **both** roles under the same name, so it must be filtered out of the negotiation candidates)

> **Interop trap:** for the PQ hybrid KEX methods the shared secret K is encoded as an SSH `string` (hash output); for all classic KEX methods it is an `mpint`. This is the single most common interop bug — it gets its own test cases.

### Host Keys / Signatures (user and host auth alike)
- `ssh-ed25519` (+ `ssh-ed25519-cert-v01@openssh.com`)
- `ecdsa-sha2-nistp256/384/521` (+ their `-cert-v01@openssh.com` forms)
- `rsa-sha2-256`, `rsa-sha2-512` (key type `ssh-rsa`, min. 2048 bit, signatures always SHA-2; + `ssh-rsa-cert-v01@openssh.com`)
- `ssh-rsa` (SHA-1): **off by default**, explicit opt-in only
- PQ signatures (ML-DSA for SSH): not standardized yet → extension point in the algorithm registry, track the drafts. Context: the PQ urgency is on the **KEX** (harvest-now-decrypt-later); signatures only matter at attack time and can migrate later.

### Ciphers
1. `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` (hardware AES in the BCL → fastest option on .NET)
2. `chacha20-poly1305@openssh.com` — **OpenSSH's own construction** (two ChaCha20 instances, packet length encrypted separately, Poly1305 over the packet; *not* the IETF AEAD from the BCL)
3. `aes256-ctr`, `aes192-ctr`, `aes128-ctr` (CTR built on top of the BCL AES-ECB transform — the BCL has no CTR mode)
- No CBC/3DES/RC4.

### MACs (only relevant for CTR ciphers; GCM/ChaCha are implicit AEAD)
1. `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com` (encrypt-then-MAC preferred)
2. `hmac-sha2-256`, `hmac-sha2-512`
- No `hmac-sha1`/`-md5` (sha1 at most as opt-in compat).

### Compression
- `none` (default and only option in v1). `zlib@openssh.com` (delayed) as a later feature.

---

## 4. Cryptography Strategy on .NET 10

### What the BCL provides
- AES (ECB transform → CTR by hand), `AesGcm`, SHA-2 family, HMAC-SHA2, RSA (rsa-sha2 = RSASSA-PKCS1-v1_5 with SHA-256/512), ECDSA/ECDH on NIST curves, `RandomNumberGenerator`, `CryptographicOperations.FixedTimeEquals/ZeroMemory`, `PemEncoding`, PKCS#8 import/export
- **New in .NET 10: `System.Security.Cryptography.MLKem`** (FIPS 203), plus `MLDsa`/`SlhDsa`. Caveat: possibly still marked experimental (`SYSLIB5006`) and platform-dependent (Windows CNG with PQC support, or OpenSSL ≥ 3.5). → Spike task in M3: verify availability on the target platforms.

### What is missing → third-party library or self-built
| Gap | Solution |
|---|---|
| X25519, Ed25519 | **BouncyCastle** (`BouncyCastle.Cryptography` 2.x) |
| Raw ChaCha20 + Poly1305 (for the OpenSSH construction) | BouncyCastle primitives, construction built ourselves |
| sntrup761 | BouncyCastle (NTRU Prime) |
| ML-KEM fallback (where BCL/OS cannot) | BouncyCastle |
| `bcrypt_pbkdf` (encrypted openssh-key-v1 files) | small in-house implementation per OpenSSH spec (Blowfish from BC), with test vectors |
| AES-CTR | built on BCL AES-ECB (standard technique, easily testable) |

### Architectural decision
A central **provider abstraction** (`ISshCryptoProvider` + algorithm registry), default provider = "BCL first, BouncyCastle for the gaps". This keeps things swappable: a pure-BC variant (max portability), later a pure-BCL variant (if X25519/Ed25519 ever land in .NET), a FIPS-only profile, hardware-backed keys.

Principle: **no self-implemented crypto primitives** — in-house code only for modes/constructions (CTR, chacha20-poly1305@openssh.com, bcrypt_pbkdf, KDF), each validated against official test vectors.

---

## 5. Architecture & Project Structure

Following the conventions of the sibling projects (own git repo, `.slnx`, `net11.0` (since 2026-11-19; `net10.0` before), `Nullable`, `ImplicitUsings`, `LangVersion latest`, block-scoped namespaces per the GraphDefined template, logging via `Microsoft.Extensions.Logging` + Serilog):

**Relocated 2026-08-11:** the implementation and its test suite moved **into the `libs/Hermod` submodule**.
SSH is now a folder of the `Hermod` project — peer to `DNS/`, `HTTP/`, `SMTP/`, `TCP/` — and ships in the
`org.GraphDefined.Vanaheimr.Hermod` assembly. This repository became the harness around it: demo CLI,
benchmarks, conformance report. The `Client`/`Server` layering survives as a source convention rather than
an assembly boundary (superseding decision §13.2).

```
SSHConformanceTests/            ← this repository: the conformance harness
├── SSHConformanceTests.slnx    (/Dependencies/ folder: Hermod.csproj, HermodTests.csproj, Styx.csproj,
│                               MetrologicalCBOR.csproj, TOTP.csproj, SSHTOTPTool.csproj)
├── libs/                       ← git submodules (same pattern as the sibling projects)
│   ├── Hermod/                 Vanaheimr Hermod — networking stack incl. DNS client (SSHFP!),
│   │   │                       TCP server infrastructure, PKI, logging … and now SSH:
│   │   ├── Hermod/SSH/         ← THE IMPLEMENTATION
│   │   │   ├── Core/           wire format (reader/writer), constants, message numbers,
│   │   │   │                   name-list negotiation, error/disconnect codes
│   │   │   ├── Crypto/         ISshCryptoProvider, KEX implementations (incl. PQ hybrid),
│   │   │   │                   cipher/MAC/AEAD, key derivation (KDF), registry
│   │   │   ├── Keys/           SshPublicKey/SshPrivateKey (Ed25519/ECDSA/RSA), SshKeyGenerator,
│   │   │   │                   formats: openssh-key-v1 (+bcrypt_pbkdf), PKCS#8/PEM, RFC 4716,
│   │   │   │                   authorized_keys, known_hosts, OpenSshCertificate (+builder = mini-CA),
│   │   │   │                   revocation
│   │   │   ├── Transport/      version exchange, binary packet protocol (Pipelines), KEX state machine,
│   │   │   │                   rekeying, strict KEX, ext-info  (symmetric — shared by both roles)
│   │   │   ├── Connection/     channels + window/flow control, channel/global requests, NetworkAcl
│   │   │   ├── Forwarding/     direct-tcpip, tcpip-forward, ProxyJump, ssh-agent, SSHFP
│   │   │   ├── SFTP/           SFTP protocol types (packets, attrs, status), client + server
│   │   │   ├── Recording/      asciicast v2 writer/reader, session + SFTP transcript recorders
│   │   │   ├── Auth/           auth policy/methods, TOTP, audit event model + ISshAuditSink
│   │   │   ├── Client/         SshClient façade  ┐ layering is a source convention now:
│   │   │   └── Server/         SshServer façade  ┘ Client → foundation ← Server, never each other
│   │   └── HermodTests/SSH/    ← the HERMETIC suite: unit + loopback, runnable anywhere
│   ├── Styx/                   Vanaheimr Styx — base utilities (Illias)
│   ├── MetrologicalCBOR.NET/   CBOR for measured values; Styx references it as its sibling
│   ├── TOTP.NET/               the core of Hermod's one-time password; Hermod references it as its sibling
│   └── SSHTOTPTool/            `hermod-ssh-totp`, Hermod's one-time password for unmodified OpenSSH
├── Demo/              ← the `hermod-ssh` CLI (references Hermod + Styx)
├── Tests/             ← the CONFORMANCE suite: everything that needs software the machine
│   ├── interop/                  must provide — WSL, ssh binaries, a Python venv, a NuGet peer.
│   │   ├── python/               Peer drivers (AsyncSSH, Paramiko) speaking a JSON contract
│   │   ├── setup-wsl.sh          Provisioning; .venv-interop/ is created next to it (git-ignored)
│   │   └── docker/               Dockerfiles per peer + version, for the CI matrix (planned)
│   └── CLI/                      demo-CLI tests
├── Benchmarks/        ← BenchmarkDotNet suite → docs/BENCHMARKS.md
└── InteropReport/     ← TRX → docs/INTEROP-MATRIX.md generator
```

**The split rule** (settled 2026-08-11 after the interop suite briefly lived in the submodule): a test that
needs nothing but the code — unit, loopback between our own client and server — belongs in the submodule,
because Hermod's suite must run anywhere. A test that needs software the machine has to provide — WSL, an
`ssh` binary, a Python environment, a NuGet peer — belongs in `Tests/interop/`. Hermod's suite
stays hermetic; this repository is where the world gets involved.

Consequence for day-to-day work: a library change is **two commits** — the submodule first, then the
pointer bump here (push order in §13.5). Running each suite:
`dotnet test libs/Hermod/HermodTests/HermodTests.csproj --filter FullyQualifiedName~Hermod.SSH.Tests` (hermetic)
and `dotnet test Tests/Tests.csproj` (conformance).

**One assembly** (`org.GraphDefined.Vanaheimr.Hermod`, superseding the three-package split of §13.2): transport, crypto, keys and the SFTP protocol sit under the root namespace `org.GraphDefined.Vanaheimr.Hermod.SSH` (SFTP under `….SSH.SFTP`), the high-level APIs under `….SSH.Client` / `….SSH.Server`. **BouncyCastle** (X25519/Ed25519/sntrup761/ChaCha20/…) plus Hermod's DNS/TCP/PKI/logging are available directly — no extra package reference. The harness projects in this repository reference `Hermod.csproj` + `Styx.csproj`.

### Code conventions

Every `.cs` file follows the GraphDefined template (verbatim header in `AGENTS.md`): Apache-2.0 license header (© 2010-2026 GraphDefined GmbH, "This file is part of Vanaheimr Hermod" — this repo is part of that ecosystem), `#region Usings` block, **block-scoped** namespace. Namespaces: `org.GraphDefined.Vanaheimr.Hermod.SSH` (library), `….SSH.SFTP` (SFTP), `….SSH.Tests` (NUnit), `….SSH.CLI` (demo) — unchanged by the 2026-08-11 relocation, since they were always nested under `Hermod`. The header line "This file is part of Vanaheimr Hermod" is now literally true. All code, XML docs, comments and commit messages in English.

### Layer model

```
┌────────────────────────────┬───────────────────────────────┐
│  SshClient  /  SftpClient  │   SshServer  /  SftpSubsystem │   high-level API
├────────────────────────────┴───────────────────────────────┤
│  Connection layer: channels, requests, flow control        │   RFC 4254
├────────────────────────────────────────────────────────────┤
│  Auth layer: methods (client) / pipeline (server)          │   RFC 4252
├────────────────────────────────────────────────────────────┤
│  Transport: version exchange, BPP, KEX, rekey, strict KEX  │   RFC 4253
├────────────────────────────────────────────────────────────┤
│  Crypto provider (BCL + BouncyCastle)  │  keys & certs     │
├────────────────────────────────────────────────────────────┤
│  System.IO.Pipelines over Socket / any IDuplexPipe         │
└────────────────────────────────────────────────────────────┘
```

The transport is built against `IDuplexPipe` (not directly against a socket) → loopback tests entirely without networking, easy unit testing, unusual transports possible. The listener/socket layer can optionally be hosted on Hermod's TCP server infrastructure (`libs/Hermod`, `TCP/`) — decide at the start of M0.

### Demo CLI (`Demo`)

A single `hermod-ssh` tool (System.CommandLine) that makes every feature runnable from a terminal — for
setting up a demo server and driving clients against it (or against real OpenSSH). Verbs grow with the
milestones; the intended surface:

- `keygen` — generate host/user keys (Ed25519/ECDSA/RSA), export any format (`SshKeyGenerator`)
- `serve` — run a demo server: choose host keys, auth methods (authorized_keys / password / **TOTP**),
  access **profiles** (`--sftp-upload-only <root>`, `--sftp-download-only <root>`), SFTP root, forwarding
  policy, **banner**, **session recording**, audit-to-console — the "set up a server" workflow
- `connect` / `exec` — log in, run a command, capture stdout/stderr + exit code, log out (with `-J` jump hosts)
- `sftp` — `get`/`put`/`ls` with progress
- `forward` — local/remote/`-J` tunnels driven from the CLI
- `ca` — issue user/host certificates (mini-CA), inspect them (`ssh-keygen -L`-style)
- `scan` — fetch a host's key / emit its SSHFP record (`ssh-keyscan` / `ssh-keygen -r` style)
- `play` — replay a recorded asciicast session

Doubles as living documentation and as a manual interop driver against `ssh`/`sshd`.

### Core abstractions (sketches)

```csharp
// Wire format — ref structs over Span/IBufferWriter, RFC 4251 §5
public ref struct SshPacketReader { /* ReadUInt32, ReadBoolean, ReadString,
                                       ReadMPInt, ReadNameList, … with hard length limits */ }
public ref struct SshPacketWriter { /* symmetric, over IBufferWriter<byte> */ }

// Algorithm registry — everything replaceable and extensible
public interface IKexAlgorithm       { string Name { get; }  Task<KexResult> ExchangeAsync(…, CancellationToken ct); }
public interface ISignatureAlgorithm { string Name { get; }  bool Verify(…);  byte[] Sign(…); }
public interface IPacketCipher       { /* AEAD and EtM/E&M framing, sequence numbers */ }

// Server side: delegates/handlers instead of inheritance
public sealed class SshServerOptions
{
    public required IReadOnlyList<SshPrivateKey>  HostKeys        { get; init; }   // incl. host certificates
    public required ISshUserAuthenticator         Authenticator   { get; init; }
    public Func<SshSession, ExecRequest,  CancellationToken, Task<ISshChannelHandler?>>? ExecHandler  { get; init; }
    public Func<SshSession, ShellRequest, CancellationToken, Task<ISshChannelHandler?>>? ShellHandler { get; init; }
    public ISftpFileSystem?                       SftpFileSystem  { get; init; }   // enables the SFTP subsystem
    public ISessionRecordingSink?                 Recording       { get; init; }   // asciicast/transcript recording (§7)
    public ISshAuditSink?                         AuditSink       { get; init; }   // typed audit event stream (§8)
    public Func<SshPeer, CancellationToken, Task<string?>>? AuthBanner { get; init; } // SSH_MSG_USERAUTH_BANNER (§6)
    public KeystrokeTimingObfuscation             KeystrokeTiming { get; init; } = KeystrokeTimingObfuscation.InteractiveDefault; // chaff (§9)
    public SshAlgorithmOptions                    Algorithms      { get; init; } = SshAlgorithmOptions.Default;
    public SshServerLimits                        Limits          { get; init; } = new();  // MaxAuthTries, LoginGraceTime, MaxSessions, IdleTimeout, ClientAliveInterval/CountMax, …
}
```

### Target API (a feel for usage)

```csharp
// Client
await using var client = await SshClient.ConnectAsync(
    "server.example.org", 22,
    new SshClientOptions {
        Username      = "achim",
        // Host key trust — ordered chain: pins → known_hosts → host-cert CA → SSHFP DNS → TOFU
        HostKeyPolicy = HostKeyPolicy.Pin("SHA256:hQ0tCUOTFRTM7hkfufR8jSyPCvKuz9r7CH1E7Vq0hkE") // ssh-keygen -lf format
                                     .OrKnownHosts(knownHostsPath)                  // understands @cert-authority too
                                     .OrSshfpDns(sshfpResolver, SshfpTrust.RequireDnssec) // e.g. Hermod-DNS adapter
                                     .OrInteractiveTofu(promptCallback),
        Credentials   = [
            SshCredential.Certificate("id_ed25519-cert.pub", "id_ed25519"),  // cert auth first-class
            SshCredential.PrivateKeyFile("id_ed25519", passphrase),
            SshCredential.Agent()                                            // ssh-agent (Windows named pipe / SSH_AUTH_SOCK)
        ],
        // Jump hosts (ssh -J): tunnel through one or more bastions; each hop has its own policy + credentials
        ProxyJump     = [ SshJumpHost.Parse("achim@bastion1:22"), SshJumpHost.Parse("bastion2") ],
        BannerCallback = (banner, lang) => Console.Error.Write(banner),      // surface SSH_MSG_USERAUTH_BANNER
    }, ct);

// Remote command execution (exec channel): log in once, run commands, capture everything, log out
var result = await client.ExecuteAsync("bash -lc 'uname -a && df -h'", ct);
// → result.ExitCode / result.ExitSignal, result.StandardOutput / result.StandardError (text + raw bytes)

await using var cmd = await client.StartCommandAsync(new SshCommand("wc -c") {
    Input                = dataStream,                    // piped to remote stdin
    EnvironmentVariables = { ["LANG"] = "C.UTF-8" },      // env requests (mind sshd's AcceptEnv)
    UsePty               = false                          // no PTY → stdout/stderr stay separate
}, ct);                                                   // streaming variant for long-running commands
await cmd.StandardOutput.CopyToAsync(localSink, ct);
var exitCode = await cmd.WaitForExitAsync(ct);            // exit-status — or exit-signal if killed
// plus SshCommandLine.Quote(…): safe POSIX-shell argument quoting for composed command lines

// Port forwarding (admin/debugging): -L equivalent + in-process tunnel stream
await using var fwd    = await client.StartLocalForwardAsync(
    new IPEndPoint(IPAddress.Loopback, 15432), "db.internal", 5432, ct);      // binds loopback by default
await using var tunnel = await client.OpenTcpStreamAsync("10.20.5.7", 443, ct); // direct-tcpip as a plain
                                                                                // Stream — no local listener

await using var sftp = await client.OpenSftpClientAsync(ct);
await sftp.UploadFileAsync(localPath, "/remote/file", new SftpTransferOptions { Progress = p }, ct);
await foreach (var entry in sftp.EnumerateDirectoryAsync("/remote", ct)) { … }

// Server
await using var server = new SshServer(new SshServerOptions {
    HostKeys      = [hostKey, hostCertKey],
    Authenticator = SshUserAuthenticator.Create(auth => auth
        .TrustUserCA(caPublicKey)                          // OpenSSH certificates
        .WithAuthorizedKeys(user => LoadAuthorizedKeys(user))   // entries carry optional NotBefore/NotAfter
        .WithPassword((user, pw, ct) => CheckPasswordAsync(user, pw, ct))
        .WithAccessProfile(user => user.Name switch {      // authorization: least privilege per account
            "logdrop"  => SshAccessProfile.SftpUploadOnly  ("D:\\logs\\{username}", allowOverwrite: false),
            "firmware" => SshAccessProfile.SftpDownloadOnly("D:\\firmware"),
            "admin"    => SshAccessProfile.Default with {
                              PortForwarding = ForwardingPolicy.LoopbackOnly,  // tunnel only to services on this host
                              RecordSessions = true                            // capture this profile's sessions (§7)
                          },
            _          => SshAccessProfile.Default
        })
        .WithSecondFactor(user =>                            // TOTP 2FA, e.g. only for admins
            user.Name == "admin" ? TotpValidator.Rfc6238(LoadTotpSecret(user)) : null)),
    SftpFileSystem = new LocalSftpFileSystem(root: "C:\\SftpRoot", readOnly: false),
    Recording      = new AsciicastRecordingSink("D:\\ssh-recordings"),  // + JSON sidecar per session
    AuthBanner     = (peer, ct) => Task.FromResult<string?>("Authorized use only. Sessions are recorded."),
    AuditSink      = new SerilogAuditSink(logger),                      // typed SshAuditEvent stream → SIEM
    ExecHandler    = HandleExecAsync
});
await server.StartAsync(new IPEndPoint(IPAddress.Any, 22), ct);
```

---

## 6. Authentication — Public Keys & Certificates (Core Feature)

### Client
- `publickey` with query-then-sign (wait for `SSH_MSG_USERAUTH_PK_OK`, only then sign); pick the signature algorithm from `server-sig-algs` (ext-info) — RSA keys **always** rsa-sha2
- Certificate auth: `*-cert-v01@openssh.com` as the PK algorithm, signing with the corresponding private key
- `ssh-agent` client: Windows named pipe `\\.\pipe\openssh-ssh-agent`, Unix `SSH_AUTH_SOCK`; lists keys **and** certificates, signs remotely (private key never leaves the agent)
- `password`, `keyboard-interactive`, `none` probe; multi-step auth via `SSH_MSG_USERAUTH_FAILURE partial success`
- Host key verification: ordered source chain, see below

### Host key verification: pinning, known_hosts, certificates, SSHFP

`HostKeyPolicy` is an ordered chain of sources; the first source that reaches a verdict wins:

1. **Explicit pins** — manual fingerprints straight in `SshClientOptions`, no files involved (`HostKeyPolicy.Pin(…)`):
   - `"SHA256:<base64>"` exactly as printed by `ssh-keygen -lf` and by OpenSSH on first connect (SHA-256 over the public-key wire blob, unpadded base64) — copy & paste friendly
   - full public keys: an `SshPublicKey` instance, a `known_hosts`/`authorized_keys`-style line, or a raw key blob (pinning the whole key — strongest form)
   - legacy hex MD5 (`aa:bb:…`): parse support behind an explicit opt-in only, discouraged
   - pins are per host pattern (host, `[host]:port`, wildcards); multiple pins per host = any-match (multi-key hosts: ed25519 + ecdsa + rsa)
2. **known_hosts** files (incl. hashed `|1|…`, `@cert-authority`, `@revoked`) + `KnownHosts.Append` helper to persist TOFU decisions
3. **Host certificates**: presented certificate validated against trusted CA keys (`TrustHostCA(…)` / `@cert-authority` entries)
4. **SSHFP via DNS** (below) — plain host keys only; cert-presenting hosts go through source 3
5. **TOFU / custom callback**: `HostKeyPolicy.Custom(async ctx => …)` receiving host key, all fingerprints (SHA-256/MD5), certificate details and remote endpoint — full control incl. "accept once" vs "accept & persist"; strict mode = chain without sources 4/5

Pins and known_hosts entries also steer the **host-key algorithm negotiation order** (as OpenSSH does): if an Ed25519 key is pinned/known for the host, `ssh-ed25519` moves to the front of our KEXINIT proposal so the server presents exactly that key.

### SSHFP DNS lookups (RFC 4255) — Hermod DNS integration

- SSHFP resource record (DNS type 44): `algorithm` (1 = RSA, 3 = ECDSA, 4 = Ed25519, 6 = Ed448; 2 = DSA legacy), `fp type` (2 = SHA-256, 1 = SHA-1 legacy), fingerprint over the host-key blob
- **Dependency seam:** HermodSSH defines a minimal `ISshfpResolver` — `ValueTask<SshfpLookupResult> QueryAsync(string host, CancellationToken ct)` returning the records **plus a `DnssecValidated` flag**. The SSH core takes no DNS dependency; a thin adapter binds it to the **Hermod DNS client from the `libs/Hermod` submodule** (raw type-44 query, or a registered custom SSHFP record type if the DNS client supports that). An in-process fake resolver serves the tests.
- **Trust model** (`SshfpTrust`): `Off` · `Advisory` (unvalidated SSHFP never auto-accepts — it only annotates the TOFU prompt) · `RequireDnssec` (auto-accept only when the resolver reports authenticated data — mirrors OpenSSH `VerifyHostKeyDNS yes` honoring the AD bit). SHA-256 records preferred; SHA-1-only records are at best advisory.
- **Tooling:** `SshfpRecord.FromHostKey(hostKey, hostname)` emits zone-file lines — the `ssh-keygen -r` equivalent — so our own server's records can be published; interop test pins byte-for-byte equality with `ssh-keygen -r`

### Server — auth pipeline
Pluggable backends behind `ISshUserAuthenticator`; policy: allowed methods, method chains (e.g. `publickey,password` as 2FA via partial success), `MaxAuthTries`, `LoginGraceTime`, uniform (timing-neutral) failure responses to prevent user enumeration.

- `authorized_keys` parser incl. options: `from=`, `command=`, `environment=`, `no-*`/`restrict`, **`cert-authority`**, **`principals=`**, plus **validity windows on plain keys**: `not-before="…"` / `not-after="…"` (HermodSSH extension) and `expiry-time="…"` (OpenSSH-compatible alias of not-after)
- **Key validity windows** — certificate-style `notBefore`/`notAfter` on every authorized key, settable programmatically (`new AuthorizedKey(key) { NotBefore = …, NotAfter = … }`, both optional) or in the file (accepted formats: OpenSSH `YYYYMMDD[HHMM[SS]][Z]` and ISO 8601). Semantics exactly as in certificates: `notBefore ≤ now < notAfter`, evaluated via `TimeProvider` **at authentication time only** (established sessions survive expiry, same as with certs). Outside the window ⇒ generic, timing-neutral auth failure on the wire; the server audit log records the real reason (expired / not yet valid). Portability note: stock `sshd` rejects lines with unknown options — `expiry-time=` is the portable subset, `not-before=` is our extension.
- `TrustedUserCAKeys` equivalent + `AuthorizedPrincipals` mechanism
- **Authorization result:** successful authentication yields an `SshAccessProfile` (via `WithAccessProfile`) attached to the session; effective rights = intersection of server profile ∧ `authorized_keys` options ∧ certificate critical options/extensions — the most restrictive source always wins (details in §7)

### Two-factor authentication (TOTP)

Real 2FA for admin accounts, built on the auth pipeline's existing partial-success chaining — the typical
policy is `publickey,keyboard-interactive`: a valid key/cert gets *partial* success, then a TOTP prompt
(RFC 4256 keyboard-interactive) must be answered before the session opens.

- **`WithSecondFactor(user => …)`** attaches an `ISshSecondFactor` requirement per account (or per access
  profile — e.g. only the `admin` profile needs it); accounts without it keep single-factor publickey
- **`ISshKeyboardInteractiveFactor` / `Totp`** — pluggable; the built-in provider is **standard RFC 6238
  TOTP** ✅ — base32 shared secret, 6/8 digits, HMAC-SHA1/256/512, 30 s step, ±1 step skew tolerance;
  compatible with Google Authenticator / Authy / YubiKey OATH / KeePassXC. `Totp.ProvisioningUri(...)` emits
  the `otpauth://totp/HermodSSH:user?secret=…&issuer=…` URI for QR provisioning. `TotpKeyboardInteractive`
  adapts it to the keyboard-interactive factor. (An SSH-session-bound variant could be added later as a
  standard HMAC-over-*H* construction — **not** via Hermod's `TOTPGenerator`, which is a separate e-mobility
  algorithm with a different alphabet.)
- **Hardening:** replay cache (a code is single-use within its window) ✅, attempt rate-limiting shared with
  `MaxAuthTries`, all comparisons `FixedTimeEquals`, clock via `TimeProvider` (skew + tests deterministic),
  secrets zeroized; the prompt/response text is excluded from session recording (§7)
- **Hermod's own token over keyboard-interactive** ✅ (2026-11-27): `HermodTotpKeyboardInteractive` asks for
  the token of `TOTPGenerator` (the TOTP.ts format, every `TOTPConfig` parameter: secret, validity, length,
  alphabet, hash) **unbound** - the variant an unmodified OpenSSH can take part in; `Answer(config)` is the
  client's side. No replay cache by design: a short `validityTime` keeps the window (±1 slot) small. Where
  both ends are ours, the session-bound `totp@open.charging.cloud` stays the better choice.
- **SSHTOTPTool** ✅ (2026-11-27, own repository [`Vanaheimr/SSHTOTPTool`](https://github.com/Vanaheimr/SSHTOTPTool), submodule `libs/SSHTOTPTool`):
  `hermod-ssh-totp`, a NativeAOT tool that teaches an unmodified OpenSSH that token - `sshd` checks it
  through `pam_exec expose_authtok` (`verify`), `ssh` sends it through `SSH_ASKPASS` (`askpass`, finding the
  configuration by OpenSSH's `(user@host) ` prompt prefix). Findings worth keeping: sshd 10.0p2 asks PAM
  under the fixed service name `sshd` (`SshdAuthPath` does not change it), a pam_exec-only auth stack
  needs `auth optional pam_permit.so` or `pam_setcred()` fails the login, and `PerSourcePenalties` must be
  off for deliberate refusals from one address. Its [README](https://github.com/Vanaheimr/SSHTOTPTool#readme) is the deployment guide.
- Interop: real OpenSSH `ssh` renders our keyboard-interactive prompt and submits the code; our client can
  likewise answer a keyboard-interactive challenge from a PAM/OTP-configured `sshd` (§11.3 #6) - 🔶: ✅ for
  Hermod's token in all three directions (`OpenSshTotpInteropTests`), ⬜ for RFC 6238 codes against a
  `libpam-oath`/`libpam-google-authenticator` sshd

### Authentication banner (`SSH_MSG_USERAUTH_BANNER`, RFC 4252 §5.4)

- **Server:** `AuthBanner` — a static string or `Func<SshPeer, CancellationToken, Task<string?>>` (per-peer,
  e.g. include source IP / time); sent during the authentication phase (the portable-sshd equivalent of
  `Banner`). Emits a `BannerSent` audit event. Independent of the SSH **identification-string** comment and of
  any post-auth MOTD (a shell/PTY concern, not this).
- **Client:** `BannerCallback(string text, string languageTag)` surfaces peer banners (legal notices); no
  callback ⇒ banner ignored safely. Banner text is untrusted peer data — length-capped, control characters
  sanitized before it can reach a terminal.

### Certificate validation (server, user cert) — mandatory check order
1. Parse the format (`PROTOCOL.certkeys`: nonce, pubkey, serial, type, key id, principals, validity, critical options, extensions, signature key, signature)
2. `type == user` (or `host` for host certs — mismatch ⇒ reject)
3. CA key is trusted (TrustedUserCAKeys / `cert-authority` entry); the CA key itself must **not** be a certificate
4. CA signature over the TBS data is valid (respect signature algorithm policy, e.g. enforce rsa-sha2)
5. `valid_after ≤ now < valid_before`
6. Login name ∈ `valid principals` (or an explicit principal mapping)
7. Evaluate critical options: `source-address` (CIDR match against peer IP), `force-command` (pass through to the session), **unknown critical option ⇒ reject**; unknown extensions ⇒ ignore; extensions (`permit-pty`, `permit-port-forwarding`, …) passed through as session permissions
8. Key/cert not revoked (v1: list of keys/serials/key IDs; binary KRL format as stretch goal)
9. Only then: verify the client's signature with the public key **embedded in the certificate**

### Key generation
`SshKeyGenerator`: create `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521` and `ssh-rsa` (2048/3072/4096) key pairs (the `ssh-keygen -t` equivalent), export to openssh-key-v1 (optionally passphrase-encrypted via bcrypt_pbkdf), PKCS#8/PEM and RFC 4716, with fingerprints. Feeds the mini-CA and tests; the **server auto-generates missing host keys on first run** into its config directory (matching the sibling SMTPServer's first-run crypto pattern).

Private-key files are always written **owner-only** via `SshPrivateKeyFile` (POSIX mode `0600`; on Windows a protected DACL with a single ACE for the current user) — the file is created empty, locked down, and only then filled, so key material never sits on disk under an inherited ACL. OpenSSH refuses private keys anybody else can read: Windows' `ssh-keygen.exe` fails such a key with *"Bad permissions … UNPROTECTED PRIVATE KEY FILE"* (Git-for-Windows' MSYS build does not, so interop tests must not rely on whichever `ssh-keygen` `PATH` happens to resolve first).

### Mini-CA
`OpenSshCertificateBuilder`: issue user/host certificates (equivalent of `ssh-keygen -s`), incl. all fields/options. Required for tests, useful as a product feature (e.g. short-lived certificates from an auth service).

---

## 7. SFTP, Access Control & Session Recording

**Version 3** (the de-facto standard, draft-ietf-secsh-filexfer-02) + OpenSSH extensions:

| Extension | Server | Client | Note |
|---|---|---|---|
| `posix-rename@openssh.com` | ✅ | ✅ `PosixRenameAsync` | |
| `statvfs@openssh.com` | ✅ | ✅ `StatVfsAsync` | session quota surfaced as free space — the host's real figures are none of a jailed session's business |
| `fstatvfs@openssh.com` | ✅ | ✅ `SftpFileStream.StatVfsAsync` | answers identically; neither variant consults its argument |
| `limits@openssh.com` | ✅ | ✅ `LimitsAsync` | |
| `fsync@openssh.com` | ✅ | ✅ `SftpFileStream.SyncToDiskAsync`, `UploadAsync(SyncToDisk: true)` | reaches `ISftpFileSystem.FlushAsync`; refused up front when unadvertised, never silently skipped |
| `hardlink@openssh.com` | ❌ | ❌ | **decision, not a gap:** a hard link defeats the per-session byte quota - the same bytes under a second name, counted once. (It used to say the file system had no links at all; since symbolic links arrived that reason is gone, this one stands.) |
| `lsetstat@openssh.com` | ✅ | ✅ `LSetAttributesAsync` | SETSTAT that does not follow a final symbolic link (`chmod -h`); `LocalSftpFileSystem` sets a file as SETSTAT does and refuses a link itself rather than follow it; the client sends it only where it was offered, never falls back to a SETSTAT that would follow. Against OpenSSH's `sftp` in `RealSftpClient_MakesAndFollowsSymlinks_OnOurServer` |
| `expand-path@openssh.com` | ❌ | ❌ | **decision 2026-08-12, not a gap:** it is REALPATH plus tilde expansion, and tilde expansion presupposes home directories a root-jailed session does not have — `~` *is* `/`, and `~user` has no honest answer (mapping it to the root claims every user shares a home; refusing it advertises a half-kept promise). The only thing it buys is `cd ~` at an interactive prompt, which our automated clients never type and OpenSSH's `sftp` already handles by falling back to REALPATH. Against that: new code in the path-resolution layer, i.e. exactly where the jail lives. If it is ever wanted, the honest shape is `~` and `~/…` → jail root, `~user` refused |
| `copy-data` | ✅ | ✅ `CopyAsync` (paths) / `CopyDataAsync` (handles) | server-side copy, bytes never cross the network. **Metered like the upload it replaces** — the quota sees every written byte and the upload limiter throttles the loop, since a client pays no bandwidth for a copy and an unmetered one would walk around every limit the session has; the read side is *not* also charged to the download limiter, which would bill the same bytes twice. Same handle on both ends is refused (OpenSSH allows non-overlapping ranges; telling those apart needs a length that may be "until EOF"). Validated against OpenSSH `sftp`'s `cp` — the five fields are not self-describing on the wire, so an independent encoder is the only real check |
| `home-directory`, `users-groups-by-id@openssh.com` | ❌ | ❌ | **deliberately not offered:** both leak host paths / UID-to-name mappings out of a jailed session |

### Client
- Complete operations: open/read/write/close, stat/lstat/fstat/setstat, mkdir/rmdir/remove/rename, symlink/readlink, realpath
- `SftpFileStream` (a real `Stream` with seek), `UploadFileAsync`/`DownloadFileAsync` with progress
- **Pipelining** as the performance core: N parallel outstanding read/write requests (window e.g. 32–64 requests × 32–256 KiB), adopt limits from `limits@openssh.com`
- `IAsyncEnumerable<SftpEntry>` for directory listings

### Server
- SFTP as a built-in subsystem of `SshServer`
- `ISftpFileSystem` abstraction: `LocalSftpFileSystem` (root jail!) and `InMemorySftpFileSystem` (tests); custom backends (DB, blob storage, virtual) pluggable
- Request dispatcher with parallel processing but correct ordering guarantees per handle
- **Path canonicalization & traversal protection** (`SSH_FXP_REALPATH`, `..`, symlinks, Windows specifics: ADS, reserved names, `\` vs `/`) — dedicated negative test suite
- Version negotiation: we are v3; peers requesting v4–v6 must be answered correctly with v3 (see interop §11.3)

### Access profiles (server-side least privilege)

Authorization is a first-class server concept: authentication yields an `SshAccessProfile` per session
(§6), and everything the session attempts is checked against it — **default-deny**, most restrictive
source wins (server profile ∧ authorized_keys options ∧ certificate constraints).

- **`SshAccessProfile`** — session-level rights: shell / exec / PTY / port & agent forwarding / subsystems,
  optional forced command. The `SftpOnly…` presets deny everything except the SFTP subsystem — the
  machine-account pattern for devices.
- **`SftpPermissions`** — operation-level rights as `[Flags] SftpOperations` (Read, Write, Create, Overwrite,
  Delete, Rename, List, Stat, SetAttrs, Mkdir, Rmdir, Symlink, …) plus a **per-profile root jail** with
  `{username}` templating (e.g. `D:\logs\{username}` → per-device drop directories).
- **`SftpQuota` (quotas & bandwidth per profile)** — resource caps so a single account can't exhaust the host:
  - **Size caps:** `MaxFileSize`, `MaxBytesPerSession`, `MaxFileCount`, `MaxOpenHandles`; optional
    **directory-tree quota** (total bytes under the root jail, checked on write) for the log-drop case
  - **Bandwidth throttling:** per-session (and optional per-account, shared across sessions) upload/download
    byte-rate limits via a token-bucket `RateLimitedStream` — smooths device fleets hammering the firmware
    server; the presets take an optional `bandwidth:` argument
  - **Enforcement at the same central gate:** exceeding a size cap answers `SSH_FX_FAILURE` /
    `SSH_FX_QUOTA_EXCEEDED`-style status (v3 has no quota code → documented status + message), mid-write
    overruns stop cleanly and remove the partial file, if this upload created it, rather than leaving a
    truncated artifact; a file that was there before stays (Hermod PR #596);
    `limits@openssh.com` advertises our per-operation ceilings so well-behaved clients pre-chunk correctly
- **Ready-made profiles** (the two driving use cases):
  - `SshAccessProfile.SftpUploadOnly(root, allowOverwrite: false)` — **log upload**: allows `REALPATH`,
    `OPEN(CREATE|WRITE)`, `WRITE`, `CLOSE` (+ optional `MKDIR`, `STAT`, tolerated `SETSTAT` on the session's
    own handles); no reads, no directory listings (uploaders cannot see each other's files), no
    delete/rename; overwriting existing files is optional (default off → `SSH_FX_FAILURE` on collision)
  - `SshAccessProfile.SftpDownloadOnly(root)` — **firmware distribution**: allows `OPEN(READ)`, `READ`,
    `CLOSE`, `OPENDIR`/`READDIR`, `STAT`, `REALPATH`; every mutating operation denied
  - `SshAccessProfile.SftpReadWrite(root)` and `.Default` (full session per server options)
- **Enforcement point:** one central gate in the SFTP request dispatcher — every packet type (incl.
  extensions: `copy-data` = Read+Write, `fsync` = Write, `posix-rename` = Rename, `statvfs` = Stat,
  `limits` = always allowed) maps to required `SftpOperations`; denied requests answer
  `SSH_FX_PERMISSION_DENIED` and leave the session and all other handles fully intact.
- **Client-reality check** (pinned by interop tests): the standard `sftp put` sequence
  (`REALPATH → OPEN → WRITE → CLOSE [→ SETSTAT]`) must succeed under upload-only; common clients must see a
  clean "Permission denied" on forbidden operations — never hangs or dropped connections.

### Port forwarding & network ACLs (client + server)

Port forwarding is an essential admin/debugging feature — and the most dangerous one to leave wide open.
Both roles share one reusable rule engine:

**`NetworkAcl` rule engine**
- Ordered allow/deny rules, first match wins, configurable default — profiles default to **deny**
- Matchers: exact IP, CIDR (IPv4 + IPv6), hostname wildcard patterns, ports (single / ranges / sets)
- Presets: `NetworkAcl.LoopbackOnly` (127.0.0.0/8 + ::1), `NetworkAcl.PrivateNetworksOnly` (RFC 1918 +
  ULA fc00::/7 + link-local), `NetworkAcl.Subnet("10.20.0.0/16")`, `.To("db.internal", 5432)`,
  `.Ports(80, 443, 8000..8999)`
- **DNS-rebinding safe:** for `direct-tcpip` requests carrying hostnames, the ACL is evaluated against
  **all resolved addresses**, and exactly that resolution result is dialed (no re-resolve between check
  and connect); hostname-pattern rules are an opt-in addition, never the sole gate

**Server side** (`SshAccessProfile.PortForwarding`, a `ForwardingPolicy`)
- `direct-tcpip` (`ssh -L`, client tunnels *through* the server): destination ACL — e.g. loopback-only
  (only services on the SSH host itself), this-subnet-only, explicit host:port allowlist; the
  OpenSSH-equivalent of `PermitOpen` + `AllowTcpForwarding local`
- `tcpip-forward` (`ssh -R`, remote listen): listen ACL — permitted bind addresses (loopback vs any,
  `GatewayPorts` semantics) and port ranges (e.g. ≥ 1024 only, or an explicit set); equivalent of `PermitListen`
- Presets: `ForwardingPolicy.None` (default — and hard-off in the SFTP-only profiles), `.LoopbackOnly`,
  `.PrivateNetworks`, `.Subnet(…)`, `.Custom(acl)`
- Intersection as everywhere: profile ∧ `authorized_keys` (`permitopen=`/`permitlisten=`/`no-port-forwarding`)
  ∧ certificate (`permit-port-forwarding`) — most restrictive wins
- Every allow **and deny** decision is logged and metered — admins want to see refused attempts
- Denials answer `SSH_MSG_CHANNEL_OPEN_FAILURE` (`ADMINISTRATIVELY_PROHIBITED`) / request failure — the
  session stays healthy

**Client side**
- `StartLocalForwardAsync(localEndPoint, host, port)` / `StartRemoteForwardAsync(…)` → `IAsyncDisposable`
  handles with live stats; local listeners bind **loopback by default**, non-loopback binds are explicit opt-in
- `OpenTcpStreamAsync(host, port)` — a `direct-tcpip` channel as a plain `Stream` without any local listener
  (in-process tunneling for admin tooling: DB clients, HTTP calls through the jump host)
- The same `NetworkAcl` engine is available client-side to cap what local applications may request through
  a tunnel (relevant for the dynamic/SOCKS forward, which stays a stretch goal)

### Jump hosts / ProxyJump (client)

The everyday `ssh -J bastion target` admin pattern — reach a target that's only routable from a bastion.
Almost free here: the transport already runs on `IDuplexPipe`, so a hop is just **SSH-over-SSH**.

- `SshClientOptions.ProxyJump` = an ordered list of `SshJumpHost` (each `user@host:port` with its **own**
  `HostKeyPolicy` + `Credentials` — jump hosts are not more trusted than the target)
- Mechanism: connect + authenticate to hop 1, open a `direct-tcpip` channel to hop 2, wrap **that channel's
  `Stream` as the `IDuplexPipe`** for the next `SshClient`, repeat — the final client speaks end-to-end with
  the target, so **host-key verification and auth for the target happen through the tunnel** (the bastion
  never sees the target session's plaintext or credentials)
- Arbitrary chain depth; each hop is torn down in reverse on dispose; a failure at any hop reports which one
- `SshJumpHost.Parse("achim@bastion:22")` and a parser for the `-J host1,host2` comma syntax; reading it from
  `~/.ssh/config` (`ProxyJump`/`ProxyCommand`) stays parked with the config-reader
- Composes with everything downstream: exec, SFTP and even further local/remote forwards run over the
  tunneled connection unchanged

### Session recording (server-side, compliance & demos)

Opt-in per server (`Recording` sink) and gated per access profile (`RecordSessions`) — capture what happened
in a session in a replayable, tamper-evident-ish form.

- **`ISessionRecordingSink`** — pluggable target: `AsciicastRecordingSink` (files in a rotating directory),
  or custom (stream to blob storage / a SIEM / Hermod logging). One recording per channel, plus a per-session
  JSON **sidecar** (who: user + key fingerprint / cert key-id / principal; from where: peer endpoint; when:
  `DateTimeOffset` start/end; which access profile; session id; disconnect reason)
- **Formats:**
  - **PTY / shell** → **asciicast v2** (asciinema JSON-lines: header + `[elapsed, "o", data]` output events) —
    replayable with `asciinema play` or the web player; window size + resizes captured (`[t,"r","CxR"]`)
  - **exec** → asciicast (output) plus a header line with the exact command, argv and exit status/signal
  - **SFTP** → structured operation transcript (op, path, offset, length, result, `DateTimeOffset`) — not
    asciicast; enough to reconstruct exactly which bytes/paths a device touched (pairs with the upload/download
    profiles: a full audit trail of every firmware fetch and log drop)
- **Redaction is mandatory, not optional:** password and keyboard-interactive **inputs** (incl. TOTP codes)
  are never written; by default recording captures channel **output** (what a reviewer sees on replay), with
  input/keystroke capture as an explicit opt-in that still masks credential prompts
- **Streaming & bounded:** events flow to the sink incrementally via `PipeWriter`-style backpressure (never
  buffer a whole session in memory); size/time caps with rotation (✅ §0.2: parts by `RecordingRotation`, a
  directory kept by `RecordingRetention`); a crash leaves a valid partial asciicast
- **Ties into the audit story:** the same events feed `System.Diagnostics.Metrics`/`ILogger`, so recording and
  live monitoring share one pipeline

---

## 8. Async, Performance & Observability

- Public API fully `Task`/`ValueTask` + `CancellationToken`; `IAsyncDisposable`; no sync-over-async; internal loops over `PipeReader`/`PipeWriter`
- Channel flow control = real backpressure (window ↔ `PipeWriter` flush), no unbounded buffering
- `Span<byte>`/`Memory<byte>` parsers, `ArrayPool`/`MemoryPool`, zero-copy where possible; wipe key material via `CryptographicOperations.ZeroMemory`, never pool buffers holding secrets
- `TimeProvider` instead of `DateTime.UtcNow`/`Task.Delay` → timeouts/rekey testable with `FakeTimeProvider`; **`DateTimeOffset` everywhere** (`DateTime` never appears in public API or models — certificate validity, key windows, timestamps; third-party `DateTime` values are converted at the boundary)
- **IPv6 is first-class, not an afterthought:** dual-stack listeners (`IPAddress.IPv6Any` with `DualMode`, or explicit v4+v6 binds), `IPAddress`/`IPEndPoint` (never string hosts) internally, IPv6 literals in known_hosts/`[host]:port` and forwarding targets, the `NetworkAcl` engine matches v4 **and** v6 CIDRs; loopback tests exercise `::1`
- Rekeying: after 1 GiB or 1 h (configurable), initiable from both sides, without blocking active channels
- Observability: `ILogger` (Serilog-compatible like the sibling projects), `System.Diagnostics.Metrics` (handshakes, active sessions, bytes, auth failures), optional `ActivitySource`
- Benchmarks (BenchmarkDotNet, separate project, not NUnit): handshake latency, throughput per cipher, SFTP throughput. Target: SFTP ≥ 100 MB/s loopback with AES-GCM

### Typed audit event stream

Free-text logs are for humans; **auditing is for machines**. Every security-relevant thing that happens emits
a strongly-typed event, so fleet operators can feed a SIEM without regex-parsing log lines.

- **`SshAuditEvent`** — an immutable record hierarchy, every event carrying a common envelope: monotonic
  sequence no., `DateTimeOffset`, connection id (correlates all events of one connection), peer endpoint, and
  the server/client role. Emitted by **both** roles.
- **Event catalog** (grows with the milestones): `ConnectionOpened`/`Closed`, `VersionExchanged`,
  `KexCompleted` (negotiated KEX/cipher/MAC/host-key alg + whether PQ/strict-KEX were used),
  `HostKeyAccepted`/`Rejected` (how it was trusted: pin/known_hosts/cert/SSHFP), `BannerSent`,
  `AuthAttempt` (method, key fingerprint / cert key-id / principal) → `AuthSucceeded` (with the assigned
  `SshAccessProfile`) / `AuthFailed` (**with the real, un-sanitized reason** — the wire stays timing-neutral,
  the audit log tells the truth: unknown user / bad key / expired key window / expired cert / wrong TOTP / …),
  `SessionOpened`/`Closed`, `ChannelOpened` (session/`direct-tcpip`/`tcpip-forward`), `ExecRequested`
  (command), `SubsystemRequested`, `SftpOperation` (op/path/bytes/result), `PolicyDenied`
  (ACL/profile/quota — what and why), `Rekeyed`, `LimitExceeded`, `Disconnected` (code + description).
- **`ISshAuditSink`** — pluggable: `SerilogAuditSink`/`ILoggerAuditSink` (structured properties, not string
  interpolation), an `IAsyncEnumerable<SshAuditEvent>` observer for in-process consumers, or a custom SIEM
  forwarder. **Never blocks the connection**: bounded queue with an explicit overflow policy (drop-oldest +
  a counter, or apply backpressure) — configurable, because dropping audit events is itself a security event.
- **One source of truth:** metrics counters, `ILogger` entries and session-recording sidecars are all derived
  from this event stream, so they can never disagree about what happened.

---

## 9. Security Hardening

- **Strict KEX** (Terrapin, CVE-2023-48795): send/detect the markers, sequence number reset at `SSH_MSG_NEWKEYS`, tolerate no foreign messages during KEX ⇒ immediate disconnect
- Hard limits: max packet size (payload ≤ 256 KiB, minimum support 35 000 bytes), name-list/mpint/string length caps, max channels/session, window clamps
- DoS: `LoginGraceTime`, `MaxAuthTries`, connection limits (MaxStartups semantics), optional per-source penalties
- **Connection liveness & timeouts** (both roles, `TimeProvider`-driven): keepalive probes via `keepalive@openssh.com` global requests that expect a reply; N consecutive unanswered probes ⇒ dead-peer disconnect (`ClientAliveInterval`/`ClientAliveCountMax` on the server, `ServerAliveInterval`/`ServerAliveCountMax` on the client). Separate **idle timeout** (no channel data for a configured span ⇒ disconnect). Both emit audit events (§8) and never fire while legitimate traffic flows — important for flaky device links
- Constant time: `FixedTimeEquals` for MAC/signature/password comparisons; identical response timing for "unknown user" vs "wrong key"
- Defensive parsers: validate all lengths before allocation, no unbounded growth, fuzzing-friendly (SharpFuzz as a stretch goal)
- Clear trust boundaries: everything from the peer is untrusted until MAC/AEAD-verified; auth decisions only from verified data
- Security review checklist as a gate before v1 (incl. running `/security-review` over the code base)

### Keystroke-timing obfuscation

In an interactive PTY session each keystroke is its own packet, so the encrypted inter-packet timing leaks
typing rhythm — enough to narrow down passwords (Song/Wagner/Tian 2001). Mitigation, matching OpenSSH ≥ 9.5:

- **`SSH_MSG_PING`/`SSH_MSG_PONG` (`ping@openssh.com`) — correctness first:** understand, answer and (when
  obfuscating) send these chaff packets. We must tolerate a peer's chaff from the moment interactive channels
  exist — so PING/PONG handling ships with the connection layer (M6), independent of our own obfuscation.
- **`KeystrokeTimingObfuscation` option** (both roles, default on for interactive PTY sessions like OpenSSH):
  while a PTY channel is active, real keystroke packets are sent on a **fixed cadence** (≈ 20 ms grid) and the
  gaps filled with chaff PINGs, so an observer sees a constant-rate stream instead of keystroke timing;
  the chaff stream stops shortly (~1 s) after typing pauses to bound overhead. Interval + enable configurable.
- **Scope & honesty:** protects interactive typing only (not bulk transfer, which isn't timing-sensitive that
  way); it is traffic-analysis mitigation, not perfect — documented as such.
- Uses `TimeProvider` for the cadence so tests are deterministic (`FakeTimeProvider`).

---

## 10. Testing Strategy (NUnit)

**Stack:** NUnit 5 + `NUnit3TestAdapter` + `Microsoft.NET.Test.Sdk` + `NUnit.Analyzers` + `coverlet.collector`.
Async tests with `[CancelAfter(…)]` + `CancellationToken` parameter, `Assert.ThatAsync`, `TestCaseSource` for matrices. Categories: `Unit` (fast, deterministic, default), `Loopback`, `Interop` (see §11), `Slow`.

### 10.1 Unit tests (per layer, with test vectors)
- Wire format: mpint round-trips (leading zeros, sign handling, 0, maximum sizes), string/name-list/bool/uint64, error cases (truncated, oversized)
- KDF: key derivation A–F incl. the extension iteration, session ID constancy across rekeys — vectors cross-checked against OpenSSH
- Crypto: RFC 7748 vectors (X25519), RFC 8032 (Ed25519), NIST KATs (ML-KEM), OpenSSH regress vectors (chacha20-poly1305@openssh.com, bcrypt_pbkdf), Wycheproof (X25519, AES-GCM), our CTR against NIST SP 800-38A
- Negotiation: algorithm selection logic (RFC 4253 §7.1) incl. corner cases (no common algorithm, ext-info, strict-KEX markers, guessed KEX packets)
- Keys/formats: openssh-key-v1 (plain + bcrypt_pbkdf-encrypted), PKCS#8/PEM, RFC 4716, authorized_keys (all options), known_hosts (hashed, cert-authority, revoked, wildcards, ports)
- Key generation: `SshKeyGenerator` produces valid Ed25519/ECDSA/RSA keys, round-trips through every export format (openssh-key-v1 plain + bcrypt_pbkdf, PKCS#8/PEM, RFC 4716), fingerprints match; server first-run generates host keys once and reuses them
- Connection liveness: with FakeTimeProvider, N unanswered keepalive probes ⇒ dead-peer disconnect (and *not* one probe short); idle timeout fires only after true inactivity; legitimate traffic resets both timers
- IPv6: `NetworkAcl` v6 CIDRs, known_hosts/`[host]:port` with v6 literals, `IPEndPoint` parsing/formatting, loopback handshake over `::1`
- Authorized-key validity windows: parser round-trips (`not-before`/`not-after`/`expiry-time`, OpenSSH date formats incl. `Z` suffix + ISO 8601), decision matrix (no window / only notBefore / only notAfter / inside / before / after / exact boundary values — `notBefore ≤ now < notAfter`), FakeTimeProvider crossing the boundary (auth-time check only, established sessions unaffected)
- **Certificate suite** (focus area): valid / expired / not-yet-valid / wrong principal / foreign CA / tampered signature / unknown critical option ⇒ reject / unknown extension ⇒ accept / `source-address` violation / user cert used as host cert (and vice versa) / CA key is itself a cert / revoked — each from both client and server perspective
- SFTP: packet round-trips, attrs encoding, path canonicalization incl. traversal attacks
- SFTP access profiles: table-driven permission matrix — every SFTP packet type (incl. extensions) × profile (upload-only, download-only, read-write, custom) → expected allow/deny; per-profile root jails against traversal; intersection logic (profile ∧ authorized_keys options ∧ cert constraints)
- `NetworkAcl` engine: CIDR matching (IPv4/IPv6, edge prefixes /0 /32 /128), port ranges/sets, rule ordering & first-match, presets (loopback, private networks, subnet), hostname rules with a mock resolver, DNS-rebinding case (name resolves to allowed **and** disallowed addresses → deny)
- TOTP: **RFC 6238 official test vectors** (SHA-1/256/512), base32 secret round-trips, `otpauth://` URI generation, ±1 step skew window, replay rejection (same code twice → deny), FakeTimeProvider stepping across slots; Hermod session-bound variant: a code bound to session A is rejected under session B
- Session recording: asciicast v2 output parses back / plays (round-trip through a minimal asciicast reader), exec header carries command + exit status, SFTP transcript reconstructs the op sequence, **redaction**: password/keyboard-interactive/TOTP inputs never appear in the recording, partial (crash-truncated) recording is still valid
- Keystroke-timing obfuscation: with FakeTimeProvider, injected keystrokes at irregular intervals produce an output packet cadence that is ~constant (timing decorrelated from input); chaff present while "typing", stops after the idle timeout; `SSH_MSG_PING` → correct `SSH_MSG_PONG`
- SFTP quotas/bandwidth: size-cap decisions (`MaxFileSize`/`MaxBytesPerSession`/`MaxFileCount`/tree quota) at boundaries; token-bucket rate limiter throughput under FakeTimeProvider (asserted bytes-per-interval); mid-write overrun → clean stop + partial upload removed
- Audit events: envelope correctness (sequence, connection id correlation, `DateTimeOffset`), `AuthFailed` carries the real reason while the paired wire response is generic, sink overflow policy (drop-oldest increments the counter vs backpressure), structured-property serialization round-trip
- ProxyJump: `-J host1,host2` parsing + `SshJumpHost.Parse`, chain assembly order, per-hop policy isolation (a hop's `HostKeyPolicy` applies to that hop only)
- Auth banner: control-character/length sanitization of untrusted banner text before it can reach a terminal

### 10.2 Loopback integration tests (no networking)
Our client ↔ our server over an in-memory `IDuplexPipe`:
- **Full handshake matrix**: every KEX × cipher × MAC × host key format (TestCaseSource, cartesian) — every combination must establish a session + echo channel
- Auth flows positive/negative (key not authorized, key outside its validity window — not yet valid / expired, cert expired, wrong password, MaxAuthTries, partial-success chain)
- Exec semantics against an in-process command handler: exit-status vs exit-signal, stderr separation, stdin piping, binary-safe round-trips, output larger than the channel window, cancellation tears down the handler, parallel exec channels on one session
- Rekey mid-transfer (initiated from both sides), large transfers (> 1 GiB trigger via FakeTimeProvider/byte counters), cancellation at every point, abrupt disconnects, parallel channels
- SFTP round-trips on temp directories + in-memory FS, aborts mid-transfer, resume
- Access profiles end-to-end: an upload-only session can create + write, but READ/READDIR/REMOVE/RENAME return `SSH_FX_PERMISSION_DENIED`; download-only as the mirror image; denied operations leave the session and open handles healthy
- Port forwarding end-to-end against `ForwardingPolicy` profiles: allowed `direct-tcpip` targets reach an in-process echo server, denied targets get `CHANNEL_OPEN_FAILURE (ADMINISTRATIVELY_PROHIBITED)` with the session intact; `tcpip-forward` bind/port ACLs (denied binds → request failure); remote-forward round-trips; `OpenTcpStreamAsync` data integrity through the tunnel
- 2FA end-to-end: `publickey,keyboard-interactive` chain — key alone yields partial success, correct TOTP completes auth, wrong/expired/replayed code fails with attempts counted against `MaxAuthTries`; session-bound variant rejects a code minted for another session
- Recording end-to-end: an exec + a scripted PTY session produce valid asciicast files matching the actual I/O; an upload-only SFTP session yields a transcript listing exactly the writes; recording a 2FA login never captures the code
- ProxyJump end-to-end: our client reaches a target **through one and two in-process bastions**; the target's host key is verified end-to-end and a wrong-key bastion vs wrong-key target are distinguished; exec + SFTP work unchanged over the tunneled hop; disposing tears hops down in reverse
- Quotas/bandwidth end-to-end: an upload exceeding `MaxFileSize` fails cleanly with no partial file left; a throttled download's duration matches the configured rate (FakeTimeProvider); a full session's audit stream contains exactly the expected typed events in order
- Robustness: corrupted/truncated/oversized packets, wrong MAC, messages in the wrong state, Terrapin scenario (injected messages before NEWKEYS ⇒ abort)

### 10.3 Definition of Done per feature
A feature is done when: unit + loopback tests green, interop demonstrated against OpenSSH (and the peers listed for that milestone in §12), negative tests present, XML docs on the public API.

---

## 11. Interoperability Test Program

Interop is not an afterthought here — it is the primary acceptance mechanism. Principles:

- **OpenSSH is the reference.** The OpenBSD upstream project, consumed as portable OpenSSH under Linux (WSL2 + containers) and as Windows OpenSSH. Every feature must interop with it in **both roles** (our client ↔ their server, their client ↔ our server) before it counts as done.
- **Breadth catches what the reference forgives.** Independent implementations (PuTTY, Dropbear, TinySSH, Go, Python, Java, …) exercise different corners: minimal algorithm sets, different message ordering, vendor quirks.
- **Every quirk becomes a pinned test.** Any peer-specific behavior discovered (e.g. PuTTY's `winadj@putty.projects.tartarus.org` channel request) is recorded in a quirk registry document and covered by a regression test that simulates the quirk in-process — so the lesson survives even when the peer isn't installed.

### 11.1 Peer implementations & tiers

Feature columns re-verified 2026-08-11 (release-notes/registry survey) — **re-verify again when wiring each peer in.**

**Tier 1 — gating (run in CI on every merge; feature-complete matrix):**

| Peer | Roles vs us | Certs | PQ KEX | Notes |
|---|---|---|---|---|
| OpenSSH portable, current (≥ 10.x; upstream 10.6 as of 2026-10) | both | yes | mlkem768 + sntrup761 | primary reference; WSL2 (Debian 13 ships 10.0p2) + Docker for upstream-current |
| OpenSSH 9.9 / 9.6 / 8.9 (containers) | both | yes | varies | version spread, **in the nightly since 2026-11-25** (§0.3): first-mlkem, first-strict-kex (Ubuntu's 8.9p1 has it backported, so the released 8.9p1 runs as well), pre-ML-KEM negotiation fallback; behaviour gates — **≥ 10.3 empty cert principals match nothing ✅** and **≥ 10.4 no non-KEX traffic during a post-auth rekey ✅**, both adopted in the library and pinned by hermetic regression tests on 2026-10-04, each verified to fail without its fix. The first was a defect, not a gap: the validator read an empty principals list as "valid for all", so a certificate naming nobody authenticated everybody. The second was wider than the gate — the transport documented itself as single-writer without enforcing it, so a data packet could interleave with a key exchange and corrupt framing, quite apart from what 10.4 does about it. **Interop assertion for the principals gate ✅** (2026-10-04, `OpenSshCertificateInteropTests`): peer against peer — their `ssh-keygen` issues the certificates, their `sshd` judges them, their `ssh` presents them — asserting the *version-appropriate* behaviour rather than skipping, so it runs on every leg. The path took a probe to find: over `TrustedUserCAKeys` even 10.0p2 refuses an empty list, because there the principal is the only thing binding the certificate to a login name; the wildcard lived in `authorized_keys` behind a `cert-authority` marker, and that is what 10.3 changed. Both branches are verified, not assumed: 10.0p2 accepts (`Accepted publickey … ID empty-cert`), a locally built 10.5p1 refuses (`Certificate lacks principal list`, citing the `cert-authority` line). **The ≥ 10.4 rekey gate ✅ since then** (§0.3): it once needed a rekey trigger the client API did not have, and `SshRekeyLimits` (§0.2) became that trigger; `OpenSshRekeyInteropTests` rekeys while data streams, against `ssh` and `sshd`, each side starting the rekeys in turn. **Still ⬜, for a structural reason rather than effort, is the agent-name gate:** it cannot be provoked at all — a conformant peer sends `agent-req` only where `agent-forward` was advertised through EXT_INFO, and advertising a feature we refuse to serve would be a lie on the wire. **IANA agent names ✅** (2026-10-04), and smaller than §11.1 made it sound: it concerns agent *forwarding* advertised via EXT_INFO, so our agent client — which speaks only core codepoints — was never affected, and the refusal never depended on the name either. What was missing was the **audit**: `SshSessionChannel`'s `PolicyDeniedEvent` matched the `@openssh.com` spelling alone, so the draft's `agent-req` (§5.2) was denied *silently*, which cannot be told from a feature nobody asked for. Both spellings are audited now and pinned by a test. Defensive rather than urgent: the draft permits the standard name only where support was advertised through EXT_INFO and we advertise nothing but `server-sig-algs`, so a conformant 10.3 peer still sends the vendor name. `agent-connect` (§5.3) is left alone on purpose — the multiplexer refuses unknown channel types with no audit sink at all, for *every* type, a wider gap than this one |
| Windows OpenSSH (`System32\OpenSSH`) | both | yes | none in inbox 9.5p2 (the Microsoft build omits even sntrup761) | native Windows path, agent named pipe; Git for Windows' bundled 10.2p1 covers the PQ cases |

**Tier 2 — automated matrix (nightly / on demand):**

| Peer | Roles vs us | Certs | PQ KEX | Why it matters |
|---|---|---|---|---|
| Dropbear (`dropbear`/`dbclient`) | both ✅ **wired in 2026-08-11** (15 tests, **both roles**) | no | sntrup761 + mlkem768 (≥ 2025.87, both default-on) | embedded-world defaults, small algo set; SHA-1 disabled by default since 2025.87. **Found the `first_kex_packet_follows` defect.** Quirks pinned: guesses via `kexguess2@matt.ucc.asn.au`; `dropbearconvert` needed for its own key format; known_hosts keyed by host name **without** `[host]:port`; walks the whole directory path when checking `authorized_keys` permissions, so scratch space must not sit under `/tmp`; accepts no subsystem but `sftp`, not even under a forced command (`command=` runs for `exec`, and for `sftp` with only the SFTP server's path in `SSH_ORIGINAL_COMMAND`) |
| TinySSH (`tinysshd`) | server only ✅ **wired in 2026-08-11** (3 tests, **exercises our client**) | no | sntrup761 only (no ML-KEM as of 20260601) | radically minimal: ed25519 + chacha20 + sntrup761 only — forces our minimal-path negotiation |
| PuTTY `plink`/`psftp` (Windows + `putty-tools` on Linux) | client only | user certs (≥ 0.78) | sntrup761 (≥ 0.78), ML-KEM (≥ 0.83 ✓; 0.84 current) — **wired in 2026-08-11 (11 tests)**: 6-method key-exchange matrix, exec, host-key pinning via `-hostkey`, `puttygen` reading our `openssh-key-v1`, 256 KB through its flow control. Quirks pinned: plink needs a **PPK** (it refuses `openssh-key-v1` outright), and `-sshlog` gives its own protocol trace as evidence. Note plink 0.83 sends **no** `winadj` for a plain `exec`, so that contract is pinned hermetically instead | independent lineage; famous quirks (`winadj@…`); exercises our **server** |
| AsyncSSH (Python) | both ✅ **wired in 2026-08-11** (client role; 5 tests) | yes (user+host, can also issue) | mlkem (≥ 2.18; since 2.24 via PyCA cryptography, no liboqs needed — **verified: it completes `mlkem768x25519-sha256` with us**), sntrup761 (still needs liboqs) | most scriptable feature-rich peer; great for cert edge cases + SFTP v4–v6 negotiation |
| Paramiko (Python) | both ✅ **wired in 2026-08-11** (client role; 7 tests) | client-side certs (partial) | no (✓ through 5.0.0) | very widely deployed; conservative algorithm set; 5.0 drops all SHA-1 KEX + GSSAPI, adds AES-GCM. **Our legacy-refusal counterpart**: it offers CBC/3DES and we must not take them, and its GEX-only offer gives us a real "no common algorithm" case |
| ncclient (Python, NETCONF) | client ✅ **wired in 2026-11-24** (2 tests) | no | no (Paramiko underneath) | the NETCONF client of network automation; drives a standard subsystem (RFC 6242) on our server in both framings, rather than SSH itself |
| Go `x/crypto/ssh` (small test harness binaries) | client ✅ **wired in and green 2026-08-11 (4 tests)**; `setup-wsl.sh` provisions `golang-go` (Go 1.24.4 here) | yes (first-class) | mlkem768 (≥ v0.38.0, default-first; no sntrup761) | strict, spec-literal implementation — catches sloppiness; harness sources live in `Tests/interop/go/` |
| SSH.NET (NuGet) | client only, **in-process** | no | sntrup761 + mlkem768 (≥ 2025.0.0 ✓ — our in-process test negotiates ML-KEM) | runs directly inside NUnit — zero orchestration cost, fast server-role smoke tests; pinned at 2026.0.0 |
| curl with libssh/libssh2 (SFTP) | client only ✅ **wired in 2026-08-11 (2 tests)** | n/a | n/a | exercises our SFTP server through a completely different stack — a third C lineage, arriving as an embedded *library* in a general-purpose transfer tool rather than as an SSH client. Host key pinned via `--hostpubsha256` (base64 SHA-256 **without** our `SHA256:` prefix); reads `openssh-key-v1` directly. Note libssh2 ≤ 1.11.1 carries CVE-2026-55200 (Debian backports the fix); we are the server here in any case |

**Tier 3 — extended / periodic (weekly or manual, best effort):**

| Peer | Roles vs us | Notes |
|---|---|---|
| Apache MINA SSHD 2.13 (`interop/mina/MinaPeer.java`) | both ✅ **wired in 2026-11-26 (51 checks)** | the Java lineage, embedded in Jenkins, Gerrit and JGit; no defect found (§0.3). Debian's 2.13.2 has `sntrup761x25519-sha512@openssh.com` but no ML-KEM (that arrived in 2.15.0 via BC); cert support in recent versions; 2.18.0 adopts OpenSSH 10.3's empty-principals semantics. Runs on every commit like libssh, since `setup-wsl.sh` provisions it |
| libssh 0.11 (`interop/libssh/libssh_peer.c`) | both ✅ **wired in 2026-11-26 (43 checks)** | third C lineage besides OpenSSH/Dropbear, embedded rather than run as a tool; found the SSH_FXP_SYMLINK order defect (§0.3); its own SFTP server cannot rename; Debian's 0.11.5 has no post-quantum KEX. Runs on every commit like the Tier 2 peers, since `setup-wsl.sh` provisions it |
| Russh 0.66 (`interop/russh/`, Rust) | both ✅ **wired in 2026-11-26 (51 checks)** | the Rust lineage, with russh-sftp on top; no defect found (§0.3). Has `mlkem768x25519-sha256`; sntrup761 only since 0.66, behind its opt-in feature `kex-sntrup`, which the peer does not enable. Needs Rust 1.89, newer than Debian 13's 1.85, so its compiler comes from rustup at the version `rust-toolchain.toml` pins, and its crates from crates.io as `Cargo.lock` pins them. Runs on every commit like libssh and MINA |
| JSch 0.2 (`interop/jsch/JschPeer.java`, mwiede fork) | client ✅ **wired in 2026-11-26 (28 checks)** | the other Java lineage, in Ant, Maven wagons, Eclipse and Jenkins plugins; no defect found (§0.3). Debian's `libjsch-java` 0.2.19 is the maintained fork under JCraft's old name; it has `sntrup761x25519-sha512@openssh.com` (on BouncyCastle) but no ML-KEM, and no server role. Runs on every commit like MINA |
| WinSCP (scripted via `winscp.com /script`) | client only | most popular Windows SFTP client (PuTTY-derived core) |
| FileZilla | client only | manual smoke test per release |
| wolfSSH 1.6 (`interop/wolfssh/wolfssh_peer.c`) | both ✅ **wired in 2026-11-26 (42 checks)** | the embedded C lineage beside Dropbear, on wolfCrypt; no defect found (§0.3). Not packaged by Debian, so `build-wolfssh.sh` builds the pinned release (SHA-256 checked) against Debian's wolfSSL 5.7.2. No post-quantum KEX, no ChaCha20 and only encrypt-and-MAC HMACs there, so AES-GCM is the one cipher family in common; no symlinks in its SFTP. Runs on every commit like libssh |
| **OpenBSD (native)** in a VM (Hyper-V/QEMU) | both | the literal upstream on its home OS — manual smoke per release, closes the "official OpenBSD SSH" loop :-) |
| Legacy OpenSSH (7.x/8.x containers) | both | validates our legacy opt-in policy + clean "no common algorithm" failures |

### 11.2 Environments

**WSL2 (primary local environment, explicitly in scope):**
- Ubuntu LTS distro with an idempotent setup script `Tests/interop/setup-wsl.sh`: `openssh-server openssh-client dropbear-bin tinysshd putty-tools curl socat` + a Python venv with `asyncssh`/`paramiko` (+ optional Go toolchain for the x/crypto harness)
- Orchestration from NUnit via `wsl.exe -e …`; test instances only (no system sshd): `sshd -D -e -f <tempconfig>` as a non-root user on high ports, per-test host keys/`TrustedUserCAKeys`/`RevokedKeys`
- **Networking:** Windows → WSL works via `localhost` (localhostForwarding). WSL → Windows host needs the host IP (default route) in NAT mode — or enable `networkingMode=mirrored` in `.wslconfig` (Windows 11) so `localhost` works in both directions. The harness auto-detects both setups.
- **Key permission gotcha:** private keys on `/mnt/c` appear world-readable → OpenSSH refuses them. The harness always copies key material into the WSL home directory and `chmod 600`s it.
- `tinysshd` is inetd-style → run it under `socat`/systemd socket activation.

**Docker / Testcontainers (version matrix + CI):**
- Dockerfiles per peer+version under `Tests/interop/docker/`; orchestrated from NUnit via the `Testcontainers` NuGet package
- Covers the OpenSSH version spread (8.9/9.6/9.9/10.x), Dropbear, TinySSH, MINA, AsyncSSH, libssh — reproducible locally and in CI (hosted CI runners have no WSL; containers provide the same peers there)

**Windows native:** Win32-OpenSSH (`ssh`, `sshd`, `sftp`, `ssh-keygen`, `ssh-agent` incl. the named-pipe agent), PuTTY `plink`/`psftp`, WinSCP CLI.

**In-process:** SSH.NET as a client against our in-process server — the cheapest cross-implementation signal, suitable even for the per-commit run.

### 11.3 Test dimensions (checklist per peer, where supported)

1. **Version exchange:** identification strings with comments, pre-banner lines, CRLF handling
2. **KEX:** every mutually supported method (incl. PQ hybrids); preference-order fallbacks; strict-KEX on/off peers; guessed-KEX packets; clean failure when no common algorithm
3. **Host keys:** every mutual algorithm; `server-sig-algs` honored (RSA keys must end up rsa-sha2); host certificates where supported
4. **Ciphers/MACs:** full sub-matrix vs OpenSSH; per-peer supported subset elsewhere; ETM vs E&M
5. **ext-info:** peers that send it, peers that don't
6. **Auth:** publickey per key type; certificates (issue with `ssh-keygen`, verify with peer — and vice versa); password; keyboard-interactive; partial-success chains; `MaxAuthTries` behavior; **TOTP 2FA**: real `ssh` renders our keyboard-interactive prompt and a code from a standard authenticator app (RFC 6238) completes `publickey,keyboard-interactive`; our client answers a keyboard-interactive challenge from an OTP-configured `sshd` (🔶 2026-11-27: with Hermod's own token ✅ - `OpenSshTotpInteropTests`, real `ssh` + [`hermod-ssh-totp`](https://github.com/Vanaheimr/SSHTOTPTool) as askpass against our server, our client against `sshd` + `pam_exec` + the tool, and the two OpenSSH ends together; the PAM cases run as root in the Debian container leg only, since they rewrite `/etc/pam.d/sshd`; RFC 6238 against a PAM OTP module ⬜); **auth banner**: our server's `SSH_MSG_USERAUTH_BANNER` shows up in the real `ssh` client, and our client surfaces a banner from an `sshd` configured with `Banner`
7. **Channels (plumbing):** shell with PTY (`pty-req`, `window-change`; scripted expect-style checks); window stress (tiny windows, huge bursts); parallel channels
8. **Remote command execution end-to-end** — the everyday "log in to a Linux box, run a bash command, capture the output, log out" workflow (the friendly kind of remote code execution, not the CVE kind). Runs with our client against real Linux sshds (WSL2 + containers), and mirrored against our server using `ssh`/`plink` as clients:
   - stdout capture (`uname -a`, `lsb_release -a`), stderr kept separate (`ls /nonexistent`), exit codes (`exit 42`, `false` → 1, command not found → 127)
   - exit-signal instead of exit-status (remote process killed → e.g. `KILL`, incl. core-dumped/error-message fields)
   - stdin piping (`wc -c` over 10 MiB), binary-safe `cat` round-trip — byte-identical output doubles as a whole-transport integrity check
   - large output with backpressure (≥ 256 MiB via `seq`/`dd`, bounded client memory), long-running command + cancellation (`sleep 300` → channel torn down, session stays usable, remote process verified gone)
   - parallel exec channels on one connection (vs sshd `MaxSessions`), env requests (`AcceptEnv` interplay), UTF-8 and deliberately invalid output bytes
   - PTY vs no-PTY exec semantics (merged output + CRLF translation vs separate streams — documented and asserted)
   - `SshCommandLine.Quote` round-trips: arguments with spaces, quotes, `$`, backticks, newlines survive the remote shell
   - Windows sshd as exec target (cmd.exe/PowerShell semantics, different quoting) — smoke level
9. **Port forwarding & ACLs:** real `ssh -L`/`-R` (and `plink`) against our server under different `ForwardingPolicy` profiles — allowed targets connect end-to-end, denied targets yield failures that real clients surface cleanly (no hangs, no drops); our client's forwards against `sshd` restricted via `PermitOpen`/`PermitListen`/`AllowTcpForwarding` (denials surfaced as clear errors); remote-forward round-trips in both directions
10. **Known global/channel-request quirks:** `winadj@putty.projects.tartarus.org` (must answer CHANNEL_FAILURE, not die), `no-more-sessions@openssh.com`, `hostkeys-00@openssh.com` after auth, `keepalive@openssh.com`, **`ping@openssh.com` (`SSH_MSG_PING`→`PONG`)** — respond correctly to unknown requests with/without `want_reply`; OpenSSH ≥ 9.5 sends keystroke-timing chaff by default → our client/server must accept it and interoperate with our own obfuscation on/off
11. **Rekey:** forced rekeys (`RekeyLimit 512K` on the peer / byte trigger on ours) mid-transfer, both directions
12. **SFTP:** against OpenSSH `sftp`/`sftp-server`, `psftp`, WinSCP, curl, AsyncSSH (which will ask for v4–v6 → must settle on v3 correctly); extensions (`limits@`, `posix-rename@`, `statvfs@`, `fsync@`, `copy-data`); large files, thousands of small files, weird filenames (UTF-8, spaces, quotes, newlines), resume, abort mid-transfer; **access profiles against real clients**: upload-only accepts `put` from the `sftp` CLI while `get`/`ls`/`rm` are cleanly denied, download-only serves `get`/curl while uploads are denied, WinSCP/`psftp` handle denials gracefully
13. **Disconnect semantics:** clean disconnect codes both ways; behavior on abrupt TCP resets
14. **Keepalives/timeouts:** `ServerAliveInterval`-style traffic must not confuse us
15. **Jump hosts / ProxyJump:** our client reaches a target `sshd` **through a real OpenSSH bastion** (`-J`), and a real `ssh -J our-server target` uses **our server as the bastion** (our `direct-tcpip` carries their inner session), also to a destination of the application's (`OpenSshJumpDestinationsInteropTests`, §0.6); two-hop chains; mixed vendors on the path (OpenSSH bastion → Dropbear target)

### 11.4 Certificate & key tooling interop (core-feature deep dive)

- **Key format round-trips with `ssh-keygen`:** every key type, openssh-key-v1 plain + passphrase-encrypted (bcrypt_pbkdf), PKCS#8, RFC 4716 — import theirs, export ours, `ssh-keygen -l`/`-y` agree on fingerprints; keys minted by our `SshKeyGenerator` authenticate against real `sshd`
- **IPv6 transport:** our client ↔ `sshd` and real `ssh` ↔ our server over IPv6 (`::1` and a v6 test address), known_hosts with v6 literals
- **Certificates, both directions:** (a) `ssh-keygen -s` issues → we authenticate with it and our server validates it; (b) our `OpenSshCertificateBuilder` issues → `sshd` accepts it and `ssh-keygen -L -f` pretty-prints it (external structural validator); AsyncSSH as a second independent cert validator/issuer
- **Server-side cert configs vs real `sshd`:** `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, `RevokedKeys`, `cert-authority`/`principals=` in authorized_keys — same scenarios mirrored onto our server with the `ssh` CLI as client
- **`expiry-time` parity:** the same authorized_keys file with `expiry-time=` entries behaves identically under our server and `sshd` (accepted before the deadline, rejected after)
- **Host certificates:** `sshd` with `HostCertificate` → our client validates via `@cert-authority` known_hosts; our server presents a host cert → `ssh` with `@cert-authority` accepts it
- **SSHFP:** our zone-record generator vs `ssh-keygen -r` (identical output for every key type); client-side SSHFP verification E2E against the in-process fake resolver (DNSSEC flag on/off → auto-accept vs advisory-only)
- **Critical options end-to-end:** `force-command`, `source-address` (positive + violation), certs with unknown critical options must be rejected by both sides
- **KRL (stretch):** `ssh-keygen -k` generates KRLs → we honor them; `ssh-keygen -Q` cross-checks our revocation decisions
- **Agent:** OpenSSH agent on Windows (named pipe) and in WSL (`SSH_AUTH_SOCK`), keys + certs from the agent; Pageant optional
- **PPK (optional):** import PuTTY key files via `puttygen` round-trips

### 11.5 Harness architecture

- `InteropTestBase` with **environment discovery**: probes for `wsl.exe` + distro, Docker, native binaries (`ssh -V` parsing for version-dependent expectations); missing prerequisites ⇒ `Assert.Ignore` with a precise message — never red because a tool is absent, never silently green without running
- **Process orchestration:** temp `sshd_config`/`dropbear` args, dynamic high ports, startup readiness probes, hard timeouts, full peer logs (`sshd -ddd`, `plink -v`) captured and attached to failing tests via `TestContext.AddTestAttachment`, alongside our own packet trace
- **Category taxonomy:** `[Category("Interop")]` plus per-peer/per-environment (`Interop.OpenSSH`, `Interop.WSL`, `Interop.Docker`, `Interop.PuTTY`, …) and per-role (`ClientRole`/`ServerRole`) — arbitrary slicing via `dotnet test --filter`
- **Peer capability model:** a small declarative table per peer (supported KEX/ciphers/auth/SFTP versions per version) drives test generation — the matrix stays honest as peers evolve
- **Quirk registry:** `docs/INTEROP-QUIRKS.md`, one entry per discovered quirk (peer, version, behavior, our handling, link to the pinned in-process regression test)
- **Interop matrix report:** a small tool renders NUnit results into `docs/INTEROP-MATRIX.md` (peer × feature: pass/fail/n-a) — the living conformance statement of the project

### 11.6 CI strategy

- **Per commit** ✅ (`.github/workflows/ci.yml`, since 2026-08-13 with the full peer set): the whole conformance suite on a Debian 13 container leg — every peer at trixie's versions, provisioned by `setup-wsl.sh`, every check run and none skipped, in ~16 s of test time — plus a Windows leg (only the checks that need no WSL; hosted runners have none; **74 of 162** on 2026-11-03, **116 of 391** and then **248 of 395** on 2026-11-27) adding the genuinely different Windows OpenSSH build and, since 2026-11-27, AsyncSSH, Paramiko, ncclient, the Go harness, MINA SSHD, JSch and Russh as native Windows processes (§0.3)
- **Nightly** ✅ (`.github/workflows/nightly.yml`, since 2026-08-13), split into a fatal and an informational half the way Hermod's own nightly is — a red that can mean "a mirror was slow" must not share a colour with a red that means our code broke:
  - *fatal:* the pinned suite three times against one provisioning (~30 s of test time each, while apt/pip/Go cost minutes — so repeating the part that varies is nearly free). This is what a per-commit gate structurally cannot report: one of three failing is a flake and says so, three of three is a regression, and failures only in runs 2 and 3 mean the suite does not clean up after itself
  - *informational:* the **forward half of the version spread** — the newest upstream OpenSSH, discovered from the release listing rather than pinned, built from source into a private prefix under `RUNNER_TEMP` and put on `PATH` for the OpenSSH fixtures (which resolve their binaries through `PATH` already, so this needs no harness change). It is the only way to reach the *versions* the §11.1 behaviour gates need, because no distribution ships them: trixie stops at 10.0p2 while upstream is at 10.6p1. **Result (2026-08-13): 43 of 43 against 10.5p1; (2026-10-27): 44 of 44 against 10.6p1** — both directions, our client against their `sshd` and their `ssh` against our server, `mlkem768x25519-sha256` and `sntrup761x25519-sha512` included. We therefore interoperate three minor versions ahead of anything Debian ships, and this half's evidence is in hand rather than promised. (Passing every check proves nothing broke, not that the gates' *specific* behaviours are exercised. One of them now is: `OpenSsh_EmptyCertPrincipals_MatchNothingFrom_10_3` asserts against the built release that empty cert principals match nothing — the 44th check. IANA agent names and the post-auth-rekey disconnect cannot be driven from outside; see §11.1.) The first attempt read 32 of 43, and all eleven failures were our build rather than the release — a lesson worth not repeating: run OpenSSH out of its build directory and you get an `sshd` that rejects the `-o UsePAM=no` the fixture sends (`--without-pam`), looks for its configuration under `/usr/local/etc`, and since 9.8 re-executes a `$libexecdir/sshd-session` that was never installed. `--prefix` plus `make install-nokeys` answers all three
  - *fatal:* the **backward half** ✅ (2026-11-25, job `openssh-spread`) — OpenSSH 8.9p1 as Ubuntu 22.04 ships it and as released, 9.6p1 as Ubuntu 24.04 ships it, 9.9p1 built from source, the OpenSSH fixtures in each, every lane held to its own skip count (§0.3). Era-matched where a distribution still offers the release, source-built in the same image where the distribution's patches would hide the very property the release stands for (Ubuntu backported strict KEX into 8.9p1) or where none does any more (9.9). Still open: Tier 2 peers at non-distro versions. The Windows runner covers Win32-OpenSSH (plink runs through WSL, so the hosted runner skips it)
- **Dependency pins** ✅ (`.github/dependabot.yml`, since 2026-08-13): a daily submodule check turns a moved `libs/Hermod` or `libs/Styx` into a *pull request* rather than a red night. Since a `pull_request` run builds `refs/pull/N/merge`, its verdict is "this pin, merged into master" — exactly the question a pin bump asks — so green means one click applies it and red names a short commit range. This is the blind spot the gate cannot see by design: it tests what the pointers say, never what Hermod has done since. Two things were learned the hard way on 2026-10-04:
  - **Both pins travel in one grouped pull request** (`groups:`, since 2026-10-04). They are not independent: Hermod's master regularly calls a Styx API that arrived days earlier, so one PR per submodule builds each against the *other's* old pin — a combination that exists nowhere and that nobody will ever ship. It failed exactly so, on both legs, with `'CBORValue' does not contain a definition for 'GetValue'`: `GetValue(CBORValue)` had landed in Styx `c530de16` while the Hermod-only PR left Styx on the old pin. Merging Styx first and rebasing Hermod onto it turned both legs green at once — the manual version of what the group now does automatically. The same pattern had reddened both pin PRs on 2026-08-14 and went undiagnosed then, which is why it cost an afternoon the second time
  - **A new dependency of Styx is a new submodule here** (2026-12-27): Styx now references MetrologicalCBOR.NET as its sibling, which this repository did not have, so the pins of Hermod and Styx could no longer move, and the nightly's `against-submodule-masters` was red every night from 2026-12-17 on. No pin pull request can bring a submodule along; `libs/MetrologicalCBOR.NET` was added by hand and joins the group and that job by existing. The next day Hermod's one-time password moved its core into TOTP.NET, a sibling likewise, and `libs/TOTP.NET` followed the same way - together with a new `libs/SSHTOTPTool`, which used a type that moved
  - **"Daily" holds only for as long as somebody merges.** It did until 2026-09-16, when two pin PRs were opened and left untouched; Dependabot then paused itself and ran **nothing for eighteen days**, so the pins quietly fell 454 (Hermod) and 18 (Styx) commits behind while the nightly kept reporting green on the old ones. A single `@dependabot recreate` comment woke it — nothing was misconfigured. An unattended Dependabot is not a mechanism but a habit, which is why the branch protection below matters more than it looks
  - **The Russh peer's crates and the Go peer's modules** (`cargo` and `gomod`, since 2026-11-26): the two peers that no `apt` update ever moves. For Russh, `Cargo.toml` pins russh and russh-sftp exactly and `Cargo.lock` every crate beneath them. Weekly, all crates in one grouped PR (russh and russh-sftp release in step), with a seven-day cooldown, the opposite of the submodules' zero: these are strangers' releases fetched at test time, and a broken or compromised crate is usually yanked within days. A Russh release that needs a newer Rust than `rust-toolchain.toml` pins turns the PR red on the Debian leg; the fix is to raise that channel on the same PR. The Go peer needed a fix first: its `go.mod` named only x/crypto and the harness ran `go mod tidy`, so `github.com/pkg/sftp` was resolved to whatever was newest on the day of each run. `go.mod` and a committed `go.sum` now pin both, and the harness runs a plain `go build`. x/crypto 0.54 already needs Go 1.25, newer than Debian 13's 1.24, so the go command fetches the toolchain `go.mod` asks for (`GOTOOLCHAIN=auto`), as it already did before this change.
- **Branch protection** ✅ (since 2026-10-04): `master` requires both checks — `windows-latest` and `debian-13-container` — in *strict* mode, so a branch must be up to date with its base before it can be merged. That is the direct answer to the failure above: it blocks the dangerous variant, a pull request that went green against a stale base and breaks `master` the moment the other one merges. It also turns "green without a run is not green" into a platform rule rather than a matter of someone noticing — the pull request that never received a run could not have been merged today. Deliberately **not** enabled: required reviews (a one-maintainer repository that commits straight to `master`) and linear history (merge commits are the convention here). `enforce_admins` is off, so the maintainer's direct pushes still work; force-pushing and deleting `master` are off
- **Weekly/manual:** Tier 3, incl. the native OpenBSD VM smoke test
- **Local dev box:** the full WSL2 suite (closest match to the "OpenSSH under Linux/WSL" requirement); `dotnet test --filter Category=Interop.WSL`

---

## 12. Milestones

| # | Status | Content | Acceptance (DoD) | Effort* |
|---|---|---|---|---|
| **M0** | ✅ | Repo/solution skeleton (`SSH.slnx`, **Core/Client/Server split** + Tests + Demo, Hermod/Styx referenced → BouncyCastle available), wire format (`SshPacketReader`/`Writer`, mpint & co.), message/disconnect constants, NUnit setup, demo-CLI scaffold, interop harness prereqs (`setup-wsl.sh`) | round-trip and error-case tests green (38 tests, incl. RFC 4251 §5 mpint vectors) ✅ | S |
| **M1** | ✅ | Minimal modern transport: version exchange, KEXINIT negotiation, `curve25519-sha256` + `ssh-ed25519` + `aes256-gcm@openssh.com`, NEWKEYS, KDF, **strict KEX from day one**, **dual-stack IPv6 listener** (`SshTcp`/`SshTcpListener`), OpenSSH interop test — loopback both roles ✅, TCP IPv4 + `::1` ✅, real OpenSSH client ↔ our server decrypts `SERVICE_REQUEST` ✅ (KEX+KDF+GCM match byte-for-byte). Residual interop breadth (our client ↔ real `sshd`; full WSL harness) tracked in the interop program | loopback handshake green (IPv4 + `::1`); handshake vs OpenSSH ✅ (server role) | L |
| **M2** | ✅ | Transport complete: rekeying, `chacha20-poly1305@openssh.com`, AES-CTR + EtM HMACs, `ecdh-nistp*`, `group14/16`, `rsa-sha2`, `ecdsa`, ext-info/`server-sig-algs` — **all done ✅**: chacha20-poly1305 (default), AES-CTR + HMAC-SHA2-ETM, ecdh-sha2-nistp256/384/521, diffie-hellman-group14-sha256/group16-sha512, ecdsa/rsa-sha2 host keys, rekeying (`SshTransport` + `RekeyAsync`, strict-KEX seq reset, stable session id), ext-info/server-sig-algs (`ExtInfoMessage`, server emits EXT_INFO after NEWKEYS). Cipher + KEX + host-key matrices green; OpenSSH interop across chacha20/gcm/ctr-etm × curve25519/nistp256/nistp521/group14/group16 × ed25519/ecdsa-nistp256/rsa-sha2-512, rekey loopback (both roles × 3 cipher families + peer-initiated), real `ssh` receives our EXT_INFO/server-sig-algs. (Non-ETM E&M HMACs intentionally omitted.) | full loopback matrix green; cipher/MAC sub-matrix vs OpenSSH ✅ | M–L |
| **M3** | ✅ | **PQ hybrid**: `mlkem768x25519-sha256` (BCL `MLKem`) + `sntrup761x25519-sha512` (+`@openssh.com`, BC sntrup761); `SshKeyExchange` generalised to client/server model for the asymmetric KEM flow, `SshKem` abstraction, **K-as-string encoding** (the interop trap). OpenSSH-validated: real `ssh` 10.2p1 completes both hybrids with our server through NEWKEYS (BC sntrup761 matches byte-for-byte); interop auto-picks a PQ-capable ssh (skips on Win-bundled 9.5). Loopback + unit + interop green | automated interop vs OpenSSH ≥ 9.9 (server role ✅; client role + TinySSH sntrup761 grow with the interop program) | M |
| **M4** | ✅ | **Auth + keys**: publickey (query-then-sign, server-sig-algs), **password**, **keyboard-interactive**, **TOTP 2FA** (`publickey,keyboard-interactive`, standard **RFC 6238**, replay cache, `otpauth://`), method chaining via partial success, **auth banner**, **typed audit stream** (`SshAuditEvent` + `ISshAuditSink`); key formats (openssh-key-v1 incl. bcrypt_pbkdf, PKCS#8/PEM RSA/ECDSA, RFC 4716) + **`SshKeyGenerator`** (+ first-run host key), authorized_keys/known_hosts (incl. **notBefore/notAfter validity windows**), host-key policy chain (fingerprint pinning, known_hosts, TOFU). OpenSSH-validated: real `ssh` auths with ssh-keygen ed25519/ecdsa/rsa keys; ssh-keygen reads our keys (written **owner-only** via `SshPrivateKeyFile` — Windows protected-DACL / POSIX 0600 — so OpenSSH's "permissions too open" check accepts them; this closed the last M4 interop gap, `6f460b0`) & we read its bcrypt-encrypted keys. **179 M4 tests green** (full suite 269, ssh-keygen interop 8/8). Forward-referenced items since delivered: **cert auth → M5 ✅**, **ssh-agent → M8 ✅**; residual client ↔ real `sshd` breadth + Ed25519-PKCS#8 tracked in the interop program. | done ✅ (loopback + ssh-keygen/ssh interop, both directions) | L |
| **M5** | ✅ | **Certificates**: `SshCertificate` parser + `SshCertificateValidator` (full §6 check order: type, CA trust, CA signature, validity, principals, unknown-critical-option reject, revocation), `OpenSshCertificateBuilder` mini-CA (`ssh-keygen -s` equiv), **user cert auth** (`CertifiedKey` + `SshAuthenticationPolicy.WithCertificateAuthority`, cert-aware `SshSignature.Verify`), **host certificates** (`HostKeyPolicy.HostCertificate` / `@cert-authority`, cert host-key negotiation), revocation by serial/key-id/key. OpenSSH-validated: we verify+validate ssh-keygen's CA-signed certs; `ssh-keygen -L` reads our issued certs | done ✅ (loopback user+host cert auth, validator negative suite, ssh-keygen interop both directions). Later: binary KRL, source-address CIDR enforcement, AsyncSSH cross-check | L |
| **M6** | ✅ | Connection layer: **channels + window-based flow control, `exec`/`shell` + `pty-req`/`env` accept, `exit-status`, capture stdout/stderr ✅** (`SshConnection.ExecuteAsync` client + `ServeExecAsync` server + `SshExecContext`/`SshCommandResult`/`SshExecHandler`) — **the "log in, run a command, capture output, log out" core, OpenSSH-validated** (real `ssh user@host cmd` runs on our server, gets our output + exit code; loopback incl. 200 KiB multi-packet). **Streaming `SshCommand` ✅** (`SshConnection.StartCommandAsync` → `SshCommandProcess`: incremental stdout/stderr `Stream`s, piped stdin with channel flow control, `env`/`pty-req`, `WaitForExitAsync`; concurrent `ServeCommandAsync` server that consumes stdin as it streams). **Keepalive/idle timeouts ✅** (`SshLivenessMonitor` state machine — `ClientAlive*`/`ServerAlive*` equiv — driven by `TimeProvider`; `SshConnectionOptions` wires `keepalive@openssh.com` probing + dead-peer + idle-timeout into `SshCommandProcess`; `SSH_MSG_PING`/`PONG` handled). **Session recording ✅** (asciicast v2 `AsciicastWriter`/`AsciicastReader` — streaming, crash-truncation-tolerant; `SessionRecorder` output-only-by-default with input redaction, byte cap, `TimeProvider` timing; SFTP `SftpTranscriptRecorder`; `ISessionRecordingSink` → `InMemoryRecordingSink`/`DirectoryRecordingSink` + JSON metadata sidecar; teed into `ServeCommandAsync`). **`SshCommandLine.Quote` ✅** (POSIX-shell arg quoting). Deterministic liveness units (N probes, *not one short*; idle only on true inactivity; responsive-but-silent peer still times out); loopback streaming/keepalive + recording integration (asciicast matches actual I/O, exec header carries command+exit, SFTP transcript reconstructs ops, credentials/input never captured, partial recording still valid). subsystems besides SFTP ✅ since then (§0.2, `SshServerOptions.Subsystems`); size/time rotation of recordings ✅ since then (§0.2, `RecordingRotation`, `RecordingRetention`) | remote-exec E2E ✅; streaming stdout/stdin + large-output loopback ✅; liveness deterministic + idle/keepalive integration ✅; recording round-trip + redaction + e2e ✅ | L |
| **M7** | ✅ | **SFTP v3 client + server done ✅** (`SftpClient` upload/download/list/stat/mkdir/remove/rename over a channel duplex; `SftpServer` dispatch to `ISftpFileSystem`; `InMemorySftpFileSystem`; `SftpProtocol`/`SftpFileAttributes`/`SftpStatusCode`; subsystem channels `SshConnection.Open/AcceptSubsystemAsync` + `SshChannelDuplex` flow control) — loopback upload/download (100 KiB multi-chunk) + list/rename/remove + error status green; **access profiles ✅** (`SshAccessProfile.SftpUploadOnly`/`SftpDownloadOnly` + `SftpPermissions` gate the server — log-upload / firmware-download presets); **`LocalSftpFileSystem` ✅** (real-disk backing with a **root jail**: `Path.GetFullPath` containment rejects `..`/absolute/drive escapes with `PermissionDenied`, `RandomAccess` offset I/O, optional read-only mode; unit traversal-containment + real-disk round-trip + wire loopback that lands bytes on disk). **Quotas & bandwidth ✅** (`SftpLimits`: `MaxFileSize`/`MaxBytesPerSession`/`MaxFileCount` + upload/download `TokenBucketRateLimiter` throttle, all `TimeProvider`-driven; `SftpQuotaTracker` rejects at the boundary and a mid-write overrun discards the partial upload + keeps the session healthy; wired into `SftpServer.ServeAsync(Limits:)`). **Extensions ✅** (`posix-rename@openssh.com` atomic replace, `fsync@openssh.com`, `statvfs@openssh.com` — surfaces the session quota as free space, `limits@openssh.com` — reports max packet/read/write and the limit of open handles that is enforced; advertised in VERSION, `SftpClient.ServerExtensions`/`Supports`/`PosixRenameAsync`/`StatVfsAsync`/`LimitsAsync`). **Two corrections 2026-08-12:** `fstatvfs@openssh.com` was answered by the dispatcher but **missing from the VERSION advertisement**, so a peer that honours the advertisement — the only thing it can go by — never asked for it (and its argument was parsed as a path, though it is a handle); and `fsync@openssh.com` returned OK **without flushing anything**, on the reasoning that `RandomAccess` writes are durable, which they are not — they sit in the page cache. It now routes through the new `ISftpFileSystem.FlushAsync` (default no-op, honest for an in-memory store; `LocalSftpFileSystem` overrides it with `RandomAccess.FlushToDisk`), and the client can finally *ask*: `SftpFileStream.SyncToDiskAsync` + `UploadAsync(SyncToDisk:)`, both of which **throw when the server never advertised the extension** rather than returning as if the guarantee had been given. See §7. **Pipelining ✅** (`SftpClient` refactored to a background reader + request-id correlation → many requests in flight; upload/download pipeline WRITE/READ over a 16-request window with short-read reassembly). **`SftpFileStream` ✅** (seekable client `Stream` over a remote file, offset-based READ/WRITE, `CopyToAsync`-friendly; `OpenFileStreamAsync`). **Server robustness ✅** (FSTAT via handle→path registry, SETSTAT/FSETSTAT accepted-and-ignored, channel EOF terminates the read + close handshake). **Real `sftp` interop ✅** (`OpenSshSftpInteropTests`: the OpenSSH `sftp` CLI puts + gets 40 KB against our `LocalSftpFileSystem` byte-for-byte, exercising INIT/VERSION/limits@/realpath/open/write/read/close/fstat/fsetstat). | loopback client↔server ✅ (in-memory + local FS); traversal jail ✅; quotas boundary + partial-discard ✅; token-bucket rate math deterministic ✅; extensions + pipelined 1 MiB + file-stream loopback ✅; **real `sftp` CLI put/get ✅** | L |
| **M8** | ✅ | **`NetworkAcl` engine + `ForwardingPolicy` presets ✅** (first-match, default-deny; IPv4/IPv6 CIDR incl. /0../32/128, port ranges/sets, host wildcards; presets LoopbackOnly/PrivateNetworksOnly/Subnet; **DNS-rebinding safe** `AllowsAll`). **`direct-tcpip` + `OpenTcpStreamAsync` ✅** (`SshForwarding`: client tunnel as a plain `Stream` via `SshChannelStream`; ACL-gated server relay, denials → `CHANNEL_OPEN_FAILURE (ADMINISTRATIVELY_PROHIBITED)`, session stays healthy). **ProxyJump / jump-host chaining ✅** (`SshProxyJump.ConnectThroughAsync` = SSH-over-SSH via `DuplexPipe.FromStream` over a direct-tcpip tunnel; target host-key verify + auth end-to-end, bastion sees nothing; `SshJumpHost.Parse`/`ParseChain`; `SshTunneledConnection` reverse teardown). **ssh-agent client ✅** (`SshAgentClient` over Windows named pipe / `SSH_AUTH_SOCK`; `ListIdentities`/`Sign`; `SshAgentKey : ISshHostKey` → agent-backed publickey auth). **SSHFP DNS ✅** (`SshfpRecord.FromHostKey` = `ssh-keygen -r` equivalent, `ISshfpResolver`+`SshfpLookupResult` DNSSEC flag, `SshfpTrust` Off/Advisory/RequireDnssec, `SshfpVerifier` verdicts). **Connection multiplexer ✅** (`SshChannelMultiplexer` + `SshMuxChannel`: one receive loop demuxes to concurrent channels, window-credit-on-read decouples channels; open/accept, global requests, PING/rekey/DISCONNECT central) → **`tcpip-forward` (remote `-R`) ✅** (`SshRemoteForwarding`: server binds gated by `ForwardingPolicy.TcpIpForward`, opens `forwarded-tcpip` per inbound connection; client relays to a local target). **Host-key rotation ✅** (`hostkeys-00@openssh.com` + `hostkeys-prove-00@openssh.com`, draft-ietf-sshm-hostkey-update (adopted 2026-04 from draft-miller-sshm-hostkey-update): server advertises all `HostKeys` post-auth and signs proof challenges over `"hostkeys-prove-00@openssh.com" ‖ session-id ‖ hostkey`; client challenges every advertised key and trusts only proven ones — all-or-nothing, cross-session replay rejected, and the advertisement **must contain the session's own host key** or the update is voided; `SshServerOptions.AdvertiseHostKeys` / `SshClientOptions.HostKeysReceived`; mux gained payload-carrying global-request replies via `SshGlobalRequestReply` + a composable `GlobalRequestResponder`; the server announces **before** the mux dispatch loop starts, so the advertisement precedes the first channel-open confirmation on the wire and a client's prove round-trip completes before a short-lived `exec` can close the session — sshd's `notify_hostkeys` sequencing; announced any later, the proof reply races the exec's exit-status/close and a loaded OpenSSH client disconnects unproven, silently never updating `known_hosts` — surfaced as a full-suite-only flake of the rotation interop test, fixed 2026-08-11). **Hermod-DNS `ISshfpResolver` adapter ✅** (`HermodSshfpResolver` over Hermod's `IDNSClient`: SSHFP lookup → `SshfpRecord` mapping that drops unassigned algorithm/hash numbers, feeds `SshfpVerifier`; a failed lookup degrades to "no records" so SSHFP can never break a login; **DNSSEC-validated only when a `DNSSECValidator` is supplied and returns `Secure`**, so `RequireDnssec` never auto-accepts an unsigned answer). Required fixing SSHFP in the Hermod submodule first (`160cd023`): the wire parser always threw (compared a 20/32-**byte** fingerprint against hex-char lengths 40/64) and `SSHFP_Algorithm` lacked Ed25519(4)/Ed448(6), so no Ed25519 SSHFP record could be read — both fixed plus hex `RText`, with a 58-case offline matrix (every algorithm × fingerprint type across wire-parse, server-serialize→parse, zone-file and DoH/JSON); 51/58 were red before the fix | ACL matrix ✅; direct-tcpip loopback (echo through tunnel + ACL denial) ✅; ProxyJump 1-hop exec-on-target + wrong-key-reject ✅; ssh-agent fake-loopback list/sign + agent-backed auth ✅ + real-agent interop; **SSHFP records match `ssh-keygen -r` byte-for-byte** (ed25519/ecdsa/rsa) ✅; **two concurrent exec channels on one connection** ✅; **remote `-R` echo through the server listener** ✅ | L |
| **M9** | ✅ | **Audit catalog complete ✅** (full `SshAuditEvent` hierarchy + common envelope [seq/connId/peer/role], `SshAuditContext` stamping, non-blocking `BoundedAuditSink` with `AuditOverflowPolicy` drop-oldest/newest/block + drop counter). **Keystroke-timing obfuscation ✅** (`KeystrokeTimingObfuscator` — fixed-cadence real+chaff-PING, stops after idle window, `TimeProvider`-deterministic; `KeystrokeTimingObfuscation` options). **DoS/liveness config ✅** (`SshServerLimits` MaxAuthTries/LoginGraceTime/MaxSessions/MaxPacketSize/ClientAlive*/IdleTimeout → `CreateLivenessMonitor`). Strict-KEX / constant-time / length caps already land in M1–M6. **Fuzz-light suite ✅** (`ParserFuzzTests`, category `Fuzz`: every parser reachable from a peer — `SshPacketReader` primitives, `KexInitMessage`/`ExtInfoMessage` decode, identification string, public-key blobs, signatures, **host certificates**, SSHFP blobs, hostkeys-prove payloads, authorized_keys/known_hosts, openssh-key-v1, asciicast — fed systematic truncations, bit flips, hostile 4-byte length prefixes and noise. Contract: succeed **or** reject with a typed exception, but never `NullReference`/`IndexOutOfRange`/`ArgumentOutOfRange`/`Overflow`/`OutOfMemory` and never allocate on an unvalidated length. Deterministic seed + per-test volume assertions so an empty corpus cannot pass unnoticed, plus a harness self-test proving a crash *is* detected. **No defects found** — clean across 4 independent seeds; the length-cap-before-allocation discipline holds). **Security review run ✅ + findings fixed (Batch 1) ✅** — the review found 5 confirmed issues; four are fixed, each with a regression test verified to fail without its fix: **(1)** `SSH_FXP_EXTENDED` fell through a permissive `_ => None` fallback and `AllowsSftp(None)` is always true, so `posix-rename@openssh.com` (which deletes its target first) gave a download-only session arbitrary delete/rename — extensions now classify by name and the fallback is **deny-by-default**; **(2)** OPEN counted only `Write`/`Create` as writing while the file system also writes on `Truncate`/`Append`, so `pflags=TRUNC` alone let a download-only session zero any readable file without ever sending a WRITE — now uses the same mask as the rest of the code; **(3)** the façade resolved the forwarding target twice and ACL-checked only the first, a DNS-rebinding bypass of `ForwardingPolicy` — the binding check now happens **at the dial site against the addresses actually dialed** (plus an injectable `SshServerOptions.AddressResolver`, matching `SshForwarding`'s existing seam, so the attack is testable); **(4)** `force-command`/`source-address`/`verify-required` were whitelisted as "known" purely so such certificates would pass, while nothing ever read them — a CA's restriction became a silent no-op, so `KnownCriticalOptions` is now **empty** and such certificates are rejected until enforcement exists. **(5) Host-key verification now fails closed ✅ (Batch 2)** — a null verifier used to accept *any* host key, so the shortest compiling client call authenticated nothing and was trivially machine-in-the-middled (the KEX signature proves key *possession*, not *identity*). The transport now refuses a missing verifier with an actionable message; `SshClientOptions.VerifyHostKey` is **`required`** so the compiler enforces the decision; `SshProxyJump.ConnectThroughAsync` takes it as a **mandatory** parameter (an unverified target lets the *bastion itself* terminate the inner handshake — the exact promise that API makes); skipping the check must now be spelled out as `SshHostKeyVerification.AcceptAnyUnsafe`, which is what the 40 loopback test call-sites and the demo CLI were changed to say. `HostKeyPolicy.ForHost(host, port)` is the production shape. **`force-command` + `source-address` are now enforced ✅** (the earlier deferral was too broad): `SshSessionRestrictions` carries a credential's constraints from authentication into the session via `SshAuthResult.Restrictions`, read straight off the authenticated certificate blob — no `ISshUserAuthenticator` change needed. `force-command` replaces whatever the client requested (a bare `shell` included) and the original is exposed as `SshExecContext.OriginalCommand` (OpenSSH's `SSH_ORIGINAL_COMMAND`); `source-address` is checked against the peer address, which needed `SshTcpListener.AcceptWithPeerAsync` (additive — the old `AcceptAsync` discarded the endpoint) and answers a violation with an explicit DISCONNECT rather than a silent drop. An unevaluable peer address counts as a mismatch. `SshCertificateValidator.Validate` gained `EnforcedCriticalOptions`, defaulting to **none**, so a caller that does not apply restrictions still cannot accept a restricted certificate. **`authorized_keys` options are enforced too ✅**: `command=` (forced command, original kept as `SshExecContext.OriginalCommand`), `from=` (address/CIDR list), `restrict`, `no-pty`/`pty` and `no-port-forwarding`/`port-forwarding` — carried on `AuthorizedKey.Restrictions` and surfaced through a **default-implemented** `ISshUserAuthenticator.GetRestrictionsAsync` (so existing authenticators are unaffected). Certificate and authorized_keys restrictions **intersect, stricter side winning** (`SshSessionRestrictions.And`), and `no-port-forwarding` narrows the server's own `ForwardingPolicy`. **Fail-closed parsing:** a line carrying an option that cannot be enforced is *rejected* — `permitopen=`, a `from=` hostname pattern or negation, or anything unknown — since an option exists to take access away and honouring the line without it would grant more than was written. Options that only restrict a capability this implementation never offers (X11, agent forwarding, user-rc) are accepted as already satisfied. The class XML doc, which had claimed `from=`/`restrict`/`no-*` support the parser did not have, now states exactly what is enforced. **SSH.NET in-process interop ✅** (`SshNetInteropTests`, categories `Interop`/`Interop.InProcess`): an independent .NET SSH lineage drives our **server** from inside the NUnit process — no containers, no WSL, no external binaries, so it runs on any machine and in any CI and can gate every commit rather than a nightly job. Covers publickey auth against a key our own `SshKeyGenerator` wrote, exec output + exit status, host-key rejection when the pinned key differs, SFTP upload/list/download byte-for-byte (40 KB, multi-chunk), and several sessions multiplexed on one connection. **Negotiates `mlkem768x25519-sha256` + `ssh-ed25519` + `aes128-ctr` + `hmac-sha2-256-etm@openssh.com`** — i.e. a third-party implementation completes our **post-quantum hybrid KEX**, and the test asserts no SHA-1 KEX or legacy cipher is reachable. **Interop report generator ✅** (`InteropReport`, `hermod-ssh-interop-report <trx…> [-o docs/INTEROP-MATRIX.md]`): parses the TRX of an interop run into a **capability × peer** matrix — the living conformance statement. TRX carries the fixture, test name, outcome and captured output but **not** NUnit categories, so peer and capability are derived from the names via a table the tool owns, with an `INTEROP-MATRIX: peer=… feature=…` line in a test's own output as an override. Crucially it distinguishes ❌ *ran and disagreed* from ⚪ *peer unavailable on this machine — no evidence either way*, so an incomplete run cannot read as success, and exits non-zero on a real failure so CI can gate on the matrix itself. First output committed as [docs/INTEROP-MATRIX.md](docs/INTEROP-MATRIX.md): 38 passed / 0 failed / 1 not exercised across OpenSSH + SSH.NET, over 11 capabilities. **AsyncSSH + Paramiko wired in ✅ (2026-08-11)** — the first WSL-hosted peers, driven through `wsl.exe` by `WslInterop` plus two small Python drivers (`interop/python/*.py`) that speak a JSON contract and report a `stage` so a stall says where it stalled. Both bind our server to `IPv4Address.Any`, since a WSL peer cannot reach a loopback listener on the Windows host (§11.2). Where a test must prove a *specific* algorithm ran, it constrains what the peer may offer rather than trusting what the peer reports: AsyncSSH restricted to `mlkem768x25519-sha256` proves the **PQ hybrid interoperates with a third, pure-Python lineage** (.NET `MLKem` ↔ PyCA `cryptography`); Paramiko restricted to `curve25519-sha256@libssh.org` proves the classical path and the alias spelling; Paramiko restricted to `diffie-hellman-group-exchange-sha256` — which it has and we deliberately do not — proves a genuinely empty intersection **fails cleanly and leaves our listener healthy**. Paramiko also offers CBC and 3DES, and the test asserts we take neither. **12 tests, all green.** | audit catalog tests (envelope/sequence/overflow) ✅; keystroke-timing decorrelation deterministic ✅; nightly job ✅, its version spread from 8.9 to the newest upstream release (§11.6) | M–L |
| **M10** | 🔶 | **Demo CLI ✅** (`hermod-ssh`: `keygen`/`scan`/`ca`/`exec`/`serve`/**`connect`**/**`sftp`**/**`forward`**/**`play`** working end-to-end — client verbs driven through the `SshClient`/`SshServer` façade; `serve` offers exec + `--sftp-root` SFTP + loopback forwarding at once; `play` replays an asciicast v2 recording with real inter-event timing (`--speed`/`--max-idle`/`--instant`, exit status propagated); verified against a live server: exec+connect stream, sftp put/ls/get round-trips byte-for-byte, forward `-L` binds+tunnels, play honors timing + exit code). **README updated ✅** (feature status + CLI examples). XML docs land per file as written. **BenchmarkDotNet baseline ✅** (`Benchmarks`, separate project as §8 requires: handshake latency per KEX, per-cipher record throughput, SFTP throughput; results in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)). **The baseline does *not* meet the §8 target — and pinpoints why**: SFTP reaches ≈33–44 MiB/s against the stated **≥100 MB/s** (~40 %). The per-cipher numbers explain it: a 32 KiB record runs at **≈504 MB/s on `aes256-gcm`** but only **≈46 MB/s on `chacha20-poly1305`** (our first preference, and the façade exposes no cipher knob) and **≈7 MB/s on `aes256-ctr`+EtM** — and ChaCha20's 46 MB/s lands right on the measured SFTP figure, so **the cipher is the bottleneck, not SFTP/mux/window**. **Target now met on downloads after a SIMD ChaCha20 core ✅** (`ChaCha20`, `Vector128<UInt32>` — NEON on ARM, SSE/AVX on x86, one implementation): ChaCha20 record throughput **47 → 132 MB/s**, now **6.6× off AES-GCM (was 14.5×)**, and SFTP **31–60 → 87–111 MB/s**, i.e. **8 MiB downloads clear the §8 ≥100 MB/s target** (111 MB/s) with the rest at 87–96. A fourth round batched the **AES-CTR** keystream (one `EncryptEcb` per 16-byte block → 64 blocks per call, plus a wide XOR): **64.7× → 2.5× off AES-GCM, ~26× better**, 13.6 → 191 MB/s, allocation 449 → 102 KB. A third round had removed three per-chunk copies from the SFTP **write** path (`Data.ToArray()`, `WrittenSpan.ToArray()`, and the framing buffer — now pooled), saving **96 MB per 32 MiB upload** exactly as predicted and closing the upload/download gap from ~34 % to 9–17 %. All figures from a **full-fidelity job**; the earlier short-run numbers proved unreliable (see the doc's "Reading these numbers"). Validated against **RFC 8439 §2.3.2 + §2.4.2 vectors** and real OpenSSH. The default cipher order stays ChaCha20-first: correct for the ARM device fleet, where AES-GCM has no AES-NI advantage. Getting there took two rounds — **cause was the ChaCha20 core, *not* allocation; the first hypothesis was wrong and the allocation fix disproved it**: `ChaCha20Poly1305Cipher` was rewritten onto BouncyCastle's span overloads to encrypt/decrypt in place, removing **64 KB per record / 66 MB per 32 MiB transfer** (exactly the predicted 1024×64 KB) — and **throughput did not move**. The 14× gap to AES-GCM is BouncyCastle's scalar `ChaChaEngine` versus AES-NI. Remedies: a vectorised ChaCha20, or reconsidering the ChaCha20-first default on AES-NI hardware (a fleet policy decision, left open). Also corrected: an earlier "AES-GCM allocates 630 B" figure was a short-run artifact (the same unmodified code later measured 96 KB) — single short-run numbers are hints, not evidence. Handshake (full job): `curve25519` **0.64 ms**, `mlkem768x25519` **1.50 ms (2.35×)**, `ecdh-nistp256` 6.7 ms, **`sntrup761x25519` 75 ms (118×, and a listed default)**. *Correction:* a short run had put ML-KEM at 1.3× and this line called PQ "nearly free" — the full job says **2.35×**; still cheap in absolute terms (1.5 ms/connection, 50× cheaper than the other PQ hybrid) so ML-KEM stays the default, but the framing was a measurement artifact. Recorded as a baseline to optimise against, not fixed in the same breath. ⬜ still: NuGet packaging (deferred by decision — see §13) | demo keygen→scan→ca pipeline test ✅; exec/connect/sftp/forward + serve E2E via façade ✅; play replay smoke-tested ✅ | S–M |

\* Rough relations: S ≈ a few days, M ≈ 1–2 weeks, L ≈ 2–4 weeks (single person, focused). Realistic overall frame **5–7 months** including the extended interop program (the matrix infrastructure adds ~2–4 weeks spread across milestones); a working modern core (M0–M5: transport + PQ + keys + certs) is reachable around the halfway mark.

Ordering logic: first the **narrow modern path** (Ed25519 + Curve25519 + AES-GCM) to a working handshake, then broaden. Auth/certs (M4/M5) before the connection layer because they are the declared core feature and only require the transport. Interop harness grows with the features from M1 on — never as a big bang at the end.

### M9 notes — the interop and CI work, as it landed

**And it immediately earned its keep — a real defect:** every AsyncSSH login hung. AsyncSSH pads authentication with `SSH_MSG_IGNORE` to blunt traffic analysis; RFC 4253 §11 lets a peer send that (and `SSH_MSG_DEBUG`/`SSH_MSG_UNIMPLEMENTED`) **at any time** and requires the receiver to skip it — our authentication loop treated the first one as a protocol violation. They are now consumed centrally in `SshTransport.ReceivePacketAsync`, so every reader benefits instead of each having to remember. The exception is deliberate and tested: while a key exchange is in flight, **strict KEX refuses them**, because tolerating an ignorable packet there is precisely what let Terrapin shift the sequence numbers. Pinned by `Transport/IgnoreMessageTests.cs` (3 loopback tests) so it holds on machines without WSL. **Two further defects fell out of the same investigation:** `SshServer` swallowed *every* connection-handling exception and never closed the pipe, so any protocol error left the peer waiting until its own timeout and leaked the socket — it now sends a DISCONNECT, closes the connection, and reports the detail to the audit sink (the peer gets a generic reason; it may not be authenticated); and the auth loop's error did not name the message it actually found, which is what made the diagnosis slow.

**Dropbear + TinySSH wired in ✅ (2026-08-11)** — and with them the **first coverage of our client against third-party servers**. Dropbear is exercised in both directions: `dbclient` drives our server (exec + exit status, host-key refusal, a six-method key-exchange matrix), and **our client authenticates to and runs a command on a real `dropbear`** — `dropbearconvert` reading our `openssh-key-v1` file is itself a key-format proof from a third parser. TinySSH, being server-only and the most minimal implementation in existence (one host-key type, one cipher, two key exchanges), forces our client's narrow path: it completes `sntrup761x25519-sha512@openssh.com` **and** `curve25519-sha256`, which makes this the first test where **our client drives the post-quantum hybrid** rather than answering one. Its authentication is out of scope by design — TinySSH reads only `~/.ssh/authorized_keys` of the account it runs as, with no equivalent of Dropbear's `-D`, and no test may write a usable key into a developer's real account. **15 tests, all green.**

**A second real defect, and a worse one than the first:** `first_kex_packet_follows` (RFC 4253 §7.1). A peer may append a *guessed* key-exchange packet to its KEXINIT, and the receiver must read and discard it when the guess was wrong. We parsed the field and never acted on it — so with Dropbear, which guesses on every connection, **six of seven key exchanges failed**: we fed a packet meant for another algorithm into the exchange hash, and the symptom was `Bad hostkey signature` at the far end. Only sntrup761 worked, because that is what Dropbear happens to guess. The fix also required implementing Dropbear's **`kexguess2@matt.ucc.asn.au`**, which narrows the RFC's guess test to the key exchange alone (the RFC also demands the host-key algorithm match, which a client can rarely predict); without advertising it, Dropbear re-sends the packet and *that* desynchronises the stream instead. Advertising it brings a hazard the RFC markers do not have — both peers send the identical name, so it could be "negotiated" as the key exchange itself — hence marker filtering in `AlgorithmNegotiation`. Pinned by `Transport/KexGuessTests.cs` (6 unit tests) plus the Dropbear key-exchange matrix. **Nobody else caught this:** OpenSSH, PuTTY, AsyncSSH, Paramiko and SSH.NET all set the flag to false. Textbook §11 — breadth catches what the reference forgives.

Two diagnostics landed with it, both earned the hard way: `SshServer` now emits `KexCompletedEvent` (the audit catalog had defined it while nothing ever raised it), and the KEX/auth failures name the message they actually found instead of only what they expected.

**PuTTY wired in ✅ (2026-08-11)** — 11 tests over `plink`/`puttygen`, including the full key-exchange matrix (PuTTY does ML-KEM since 0.83) and a quarter-megabyte pushed through its flow control. Two quirks recorded: plink **cannot read `openssh-key-v1`** and needs a `puttygen`-converted PPK, exactly as Dropbear needs `dropbearconvert`; and its `-sshlog` protocol trace makes the peer's own view available as test evidence. The famous `winadj@putty.projects.tartarus.org` request turned out **not** to be sent by plink 0.83 for a plain `exec`, even under load — so rather than leave a test that silently proves nothing, the contract (unknown request **with** `want_reply` → `CHANNEL_FAILURE`; **without** → no reply at all, or the peer's reply queue desynchronises) is pinned deterministically in the library's own `Connection/ChannelRequestContractTests.cs`, and the interop test asserts it only if a winadj actually appears.

**Go `x/crypto/ssh` wired in ✅ (2026-08-11)** — a small harness in `Tests/interop/go/`, compiled on demand inside WSL and speaking the same JSON contract as the Python drivers. Go is the strictest peer available: spec-literal, a deliberately narrow algorithm set, `mlkem768x25519-sha256` first in its defaults since v0.38.0, and — unlike Dropbear and PuTTY, which each need a conversion tool — it reads our `openssh-key-v1` private key **directly**, so a successful login is a statement about our key writer too. The tests **skip with instructions** on a machine without Go rather than failing; `setup-wsl.sh` now installs `golang-go`. **Verified green against Go 1.24.4** on the first real run — exec with exit status, the restricted-offer PQ handshake, and `FixedHostKey` refusing a foreign key. Provisioning it also surfaced a bug in `setup-wsl.sh`: the venv had been relocated with the interop move, and `activate` hard-codes the path it was created at, so `pip` fell through to the system interpreter and Debian refused it under PEP 668. The script now calls the venv's own `python3 -m pip` and recreates the environment if its interpreter is gone.

**curl/libssh2 wired in ✅ (2026-08-11)** — the last Tier-2 peer: SFTP upload and download byte-for-byte through libssh2, plus host-key pinning. It reaches our subsystem as an embedded library inside a general-purpose transfer tool, which is exactly why it is worth having.

**And the long-standing hole is closed: our client now faces a real `sshd` ✅ (2026-08-11).** Every OpenSSH test until now drove *their* client against *our* server, so our own KEXINIT, exchange-hash computation, signature verification, authentication requests and SFTP client had only ever been judged by our own code or by the small implementations. An unprivileged `sshd` on a high port — its own host key, an isolated authorized-keys file, nothing of the developer's setup consulted — now judges all of it: a **5-method key-exchange matrix in the client role** (both PQ hybrids included), exec with exit status, host-key refusal, and **our SFTP client against OpenSSH's `sftp-server`**, the mirror of the existing test where their `sftp` CLI drives our subsystem. Finite-field DH is deliberately absent from that matrix: OpenSSH 10.0 dropped it from the *server* defaults, so those cases would test sshd's configuration rather than our interoperability — the server-role matrix still covers them, because there we do the offering.

**Per-commit CI landed ✅ (2026-08-13):** [.github/workflows/ci.yml](.github/workflows/ci.yml) — GitHub Actions, the same two legs as Hermod's own CI (`windows-latest` + `debian:13` container, `fail-fast: false`), recursive submodule checkout, plus `openssh-client` and a job-scoped ssh-agent in the container. Measured on a local Debian 13 before committing: **41 of 94 checks run, 53 skip, 0 fail** — against **7 of 94** with the same tree and no provisioning. The Debian leg is the one that proves the post-quantum work: OpenSSH 10.0p2 on OpenSSL 3.5.6 completes **both** hybrid key exchanges against our server (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`). **Confirmed on the runners at the first attempt** (master `754afad`, 2026-08-13): both legs green — the Debian container in 70 s (apt 8 s, recursive checkout 3 s, build 34 s, test 7 s) and Windows in 157 s (build 55 s, test 34 s), with the two Linux-only steps correctly skipped on the Windows leg. That settles the three things local verification structurally could not reach: the apt-before-checkout bootstrap, the recursive submodule clone over the public HTTPS URLs, and the Windows leg at all. Two things it did not settle have since been settled as well. **Fixed (`24b7f8e`):** the per-leg pass/skip counts used to vanish with the console log when a run aged out; the test step now also writes TRX and each leg uploads it as an artifact (`test-results-windows-latest` / `test-results-debian-13-container`, retained 90 days), which `InteropReport` consumes directly — so the interop matrix can finally be generated from CI runs rather than only from local ones. Downloading an artifact needs authentication, so an anonymous observer still sees only the verdict. For scale, the same suite on a developer Windows box with WSL present runs **70 of 94** rather than the container's 41, because there the eight WSL-gated fixtures actually execute. **Answered (2026-08-13):** the `pull_request` path. That run had failed having recorded **zero jobs**, i.e. before any job started, six seconds after which the merge landed and took `refs/pull/1/merge` (and later the run's own record) with it — a workflow defect would have failed *inside* a job, so the suspicion was that the merge overtook its own PR run. Three Dependabot pull requests have since run the path properly, each recording both jobs and going green on both legs, which confirms it: the path works, and that one run was a merge race rather than a defect. The concurrency block has since been changed so a push can no longer produce the same class of hole in the other direction — see the commit that keys pushes on the SHA. **The harness blocker is gone ✅ (2026-08-13):** `interop/WslInterop.cs` used to refuse on anything but Windows, which grounded all eight remaining fixtures (AsyncSSH, curl\libssh2, Dropbear, Go `x/crypto/ssh`, OpenSSH-as-server, Paramiko, plink, TinySSH) on Linux regardless of what was installed. It now runs the same commands natively, with the platform difference confined to three places — command dispatch, path translation and host resolution. Measured on Debian 13 with the peers provisioned: **93 of 94 run, 1 skips, 0 fail, in 13 s** (the skip is the ssh-agent check, which CI's agent step already covers, so a provisioned runner sees 94/94). Windows is unchanged at 91/94, verified across three runs. **The nightly landed too ✅ (2026-08-13):** [.github/workflows/nightly.yml](.github/workflows/nightly.yml), split into a fatal half (the pinned suite three times, for the flakes a single run per commit cannot distinguish from noise) and an informational one (the newest upstream OpenSSH, built from source) — the shape and the first two nights' results are in §11.6. The provisioning-and-cost question this line used to pose answered itself when `setup-wsl.sh` went into the per-commit gate: the peers cost seconds, so the gate takes them and the nightly buys the *version spread* instead. The backward half of that spread followed on 2026-11-25 (§0.3).

**The harness could not stop what it started ✅ (2026-08-13):** `WslServer.DisposeAsync` had never once reaped a peer daemon — a check found ~85 orphaned `sshd -D -e -p …` processes parented to init, spanning days of runs, each still listening and still holding its port. The mechanism could not have worked: `StartServerAsync` tagged the command with a marker as a **shell comment**, which bash strips before `exec`, so the marker never reached the peer's argv for `pkill -f` to find — and OpenSSH rewrites its own command line to `sshd: … [listener]` anyway, so no pattern over argv could have matched either. Killing `wsl.exe` with `entireProcessTree` only ever ended the Windows half of the bridge. The peer now records **its own PID and start time** just before it `exec`s, under `setsid` so it owns its process group, and disposal signals that group — TERM, then KILL. The start time (fixed at fork, unchanged by `exec`) is what makes it safe: a PID the kernel has since recycled no longer matches and is never signalled, which is also what lets `InteropPeerCleanup`, a `[SetUpFixture]` backstop, collect PID files left by a run that died before it could clean up. The obvious alternative was tried and rejected on evidence: a marker in the **environment** survives `exec` but not OpenSSH, whose `setproctitle` reuses the argv *and environment* memory — a tagged `sshd` has no tag left in `/proc/<pid>/environ` by the time anyone looks. Pinned by `Tests/interop/WslPeerLifecycleTests.cs`, which starts a real `sshd` (deliberately: any other daemon passes even with a broken mechanism) and asserts nothing of it survives disposal.

**And a second defect it uncovered, which had been quietly halving the Windows evidence ✅ (2026-08-13):** the shell scripts embedded in `interop/WslInterop.cs` are C# raw string literals, and a raw string literal keeps the line endings of its **source file**. `.gitattributes` pins `*.sh` to LF but cannot see a script inside a `.cs` file, so on any Windows checkout with `core.autocrlf=true` every embedded script arrives at bash with a trailing `\r` on each line. It does not fail loudly: `mkdir "$d"` creates a directory whose name ends in a carriage return while `echo > "$d/f"` writes to one that does not, and a `for … ; do` header becomes an outright syntax error — which is what `ResolveWindowsHostAsync` is built from, so it always returned `null` and every fixture that has a peer dial *our* server skipped itself blaming the Windows firewall. Measured on a fresh worktree: **16 of 54 `Interop.WSL` tests ran, 37 skipped, 1 failed** — and **54 of 54 pass** with the line endings normalised once, at the boundary, in `CreateStartInfo`. This was invisible on the checkout the numbers above were measured on, whose copy of the file predates `autocrlf` and is still LF on disk; the recorded Windows figures therefore describe that working tree, **not** a fresh clone or the `windows-latest` CI leg, and are worth re-measuring. **Re-measured ✅ (2026-11-03, at `1808f19`):** a fresh clone with `core.autocrlf=true`, `WslInterop.cs` CRLF on disk, runs **161 of 162** on the developer box (the skip is ssh-agent; a first run read 160 because the first WSL fixture met a cold WSL, a second run did not), so the boundary normalisation holds where the defect would bite. The `windows-latest` CI leg at the same commit runs **74 of 162**: the 87 checks behind WSL skip there, and so does ssh-agent.

---

## 13. Risks & Open Decisions

### Risks
| Risk | Mitigation |
|---|---|
| `System.Security.Cryptography.MLKem` platform-dependent / possibly experimental (SYSLIB5006) | spike in M3; BouncyCastle fallback designed in from the start |
| No X25519/Ed25519 in the BCL | BouncyCastle (established in this ecosystem); provider abstraction keeps a BCL migration path open |
| PQ hybrid interop traps (K encoded as string, hash choice) | dedicated test vectors + early OpenSSH ≥ 9.9 interop test |
| Managed chacha20-poly1305 is slow | planned as: AES-GCM as default, ChaCha as compatibility cipher. **Done differently** (M10 row): a SIMD ChaCha20 core (`Vector128<UInt32>`) brought it from 14.5× to 6.6× off AES-GCM, and ChaCha20 stays first in the default order for the ARM fleet; whether AES-GCM should lead on AES-NI hardware is open (§0.4) |
| PTY/shell hosting in the server (ConPTY, Unix openpty) | protocol complete; hosting delegated to demo/extension |
| Self-built constructions (CTR, bcrypt_pbkdf, OpenSSH ChaCha construction) | only with official test vectors + interop proof |
| Interop matrix maintenance cost (peers evolve, CI time) | tiering (§11.1), per-commit smoke vs nightly matrix, capability tables per peer version |
| WSL not available on hosted CI runners | harness abstracts "how to reach a Linux shell": WSL locally, containers in CI — same peers either way |
| Scope creep (SSH is huge) | non-goals list, milestone gates, legacy only as opt-in |

### Open decisions (please confirm/decide)
1. ✅ **Naming — resolved (2026-07-23):** namespace `org.GraphDefined.Vanaheimr.Hermod.SSH` (+ `.SFTP`/`.Tests`/`.CLI`) with the GraphDefined Apache-2.0 file header on every `.cs` file (template in `AGENTS.md`). The namespaces survived the 2026-08-11 relocation into the Hermod submodule unchanged — they were always nested under `Hermod`.
2. ✅ **Package split — resolved (2026-07-23), superseded (2026-08-11):** the original decision was three packages `HermodSSH.Core` / `.Client` / `.Server`. The implementation has since **moved into the `libs/Hermod` submodule** as `Hermod/SSH/` (with `Client/` and `Server/` as subfolders) and now ships **inside the `org.GraphDefined.Vanaheimr.Hermod` assembly**, like DNS, HTTP, SMTP and TCP. The layering is preserved as a source convention. No separate HermodSSH NuGet packages — which also settles the packaging item left open in M10.
3. ✅ **BouncyCastle — resolved (2026-07-23):** yes, used; `libs/Hermod` + `libs/Styx` both reference `BouncyCastle.Cryptography` 2.7.0 (bumped 2026-08 for the 2.7.0 security release). Since the SSH code now lives inside Hermod itself, that reference is direct rather than transitive — still no extra package on our side.
4. ✅ **Demo CLI — resolved (2026-07-23):** yes, `Demo` is a wanted first-class deliverable for standing up a server and connecting clients (command design in §5). Scaffolded in M0, grows with the features, polished in M10.
5. ✅ **CI provider — resolved (2026-08-13): GitHub Actions.** The repo has **three** remotes, renamed on 2026-08-13 so that the name says which one leads: **`origin` = `github.com/Vanaheimr`** (the primary write target), `git1` = `git1.graphdefined.com:5001` and `git2` = `git2.graphdefined.com:5002` (both self-hosted mirrors, now named symmetrically — `git1.graphdefined.com` is the same host as the older `git.graphdefined.com`, verified by an identical ed25519 host key). The same three names in `libs/Hermod` and `libs/Styx`, and `branch.master.remote` points at `origin` in all three, so a bare `git push` goes to GitHub. Push order is unchanged: submodule before parent. Two earlier constraints in this item have since dissolved: the deploy key is no longer needed, because `.gitmodules` was switched to the public `https://github.com/Vanaheimr/...` URLs (2026-08-12) and an anonymous recursive clone builds and tests green; and the "self-hosted GitLab presumably available" guess is moot now that the mirrors are public. The §11.6 shape holds — a **Linux runner** for the apt peers plus a **Windows runner** for Win32-OpenSSH and `plink` — and the first workflow implements the per-commit half of it (M9); the nightly and a Dependabot submodule check followed on 2026-08-13, and the backward version spread on 2026-11-25. SSH.NET remains the peer that needs no infrastructure at all: it runs **in-process inside NUnit** and was already green on both legs before any provisioning.
6. ⬜ Tier 3 peers: any that matter specifically to you (e.g. WinSCP because your users use it)? Commercial peers (Rebex) only if a license exists. libssh, Apache MINA SSHD, Russh, JSch and wolfSSH went first without waiting for the answer (2026-11-26, §0.3).
7. ✅ **Hermod DNS integration — resolved (2026-07-23):** Vanaheimr Hermod + Styx are vendored as git submodules under `libs/` (internal `git.graphdefined.com` URLs, same as SMTPServer). The SSHFP adapter binds to the Hermod DNS client; the SSH core still only depends on `ISshfpResolver`. Since 2026-08-11 both live in the same repository and assembly.

---

## 14. First Concrete Steps (M0)

0. ✅ Git repo on `master` + `.gitignore`, `libs/Hermod` & `libs/Styx` submodules, conventions (`AGENTS.md`: file template, namespace)
1. ✅ Create `SSH.slnx` + `HermodSSH.Core`/`.Client`/`.Server` (net10.0) + `Tests` (NUnit) + `Demo`, Hermod/Styx submodules referenced on Core, adopting the sibling-project conventions *(that layout held until 2026-08-11, when the library and its tests moved into the Hermod submodule — see §5)*
2. ✅ Implement `Core/SshPacketReader|Writer` + constants (`SshMessageNumber`, `DisconnectReason`)
3. ✅ NUnit suite for the wire format incl. error cases (38 tests green)
4. ✅ Set up WSL prerequisites (`Tests/interop/setup-wsl.sh`, idempotent, syntax-checked under WSL) so the M1 interop harness has a target from day one; `.gitattributes` keeps `*.sh` LF
5. ✅ Then straight into M1: version exchange + KEXINIT, compared against a local OpenSSH server

---

## Appendix A — Build journal (M1–M4)

*How the first four milestones landed, kept as it was written at the time (2026-07/08). Test counts and
"next" pointers in it are historical; the current state is §0, the milestone table is §12.*

**Current state (2026-08-11):** **M0 ✅**, **M1 ✅**, **M2 ✅**, **M3 ✅**, **M4 ✅**, **M5 ✅**, **M6 ✅ (connection + remote exec + streaming `SshCommand` + keepalive/idle liveness + session recording, OpenSSH-validated)**, **M7 ✅ (SFTP v3 client+server, access profiles, local FS + root jail, quotas/bandwidth, extensions, pipelining, `SftpFileStream`, real-`sftp`-validated)**, **M8 ✅ (NetworkAcl + direct-tcpip + **connection multiplexer** + remote `-R` + ProxyJump + ssh-agent + SSHFP incl. the Hermod-DNS resolver + host-key rotation `hostkeys-00@openssh.com`)**, **M9 🔶 (audit catalog + keystroke-timing obfuscation + server limits; fuzz/CI pending)**, **M10 🔶 (demo CLI complete incl. connect/sftp/forward/play + README + BenchmarkDotNet baseline & §8 perf work; NuGet packaging pending)**. **High-level `SshClient`/`SshServer` façade ✅** (over the multiplexer: one connection multiplexes **exec + SFTP + direct-tcpip + remote `-R`**; `SshClientOptions`/`SshServerOptions`; `ISftpDuplex` seam runs SFTP over a mux channel via `StreamSftpDuplex`; `OpenSftpClientAsync`). Core/Client/Server
split (net10.0, GraphDefined conventions, BouncyCastle via submodules). The **modern transport works
end-to-end and interops with real OpenSSH**: version exchange → KEXINIT negotiation → curve25519-sha256 →
ssh-ed25519 host-key signature → KDF → NEWKEYS → aes256-gcm, both roles, over an in-memory `IDuplexPipe`
**and real TCP (IPv4 + `::1`)**, strict-KEX + ext-info advertised and detected. **77 NUnit tests green**,
including a real-OpenSSH interop test: our server completes the handshake with the actual `ssh` client
(OpenSSH 10.2) and **decrypts its `SERVICE_REQUEST`**, proving KEX + KDF + AES-GCM match OpenSSH byte-for-byte.
Remaining interop breadth (our client ↔ real `sshd`, full WSL harness) grows with the interop program.
**M2 ✅ complete:** added AES-CTR + HMAC-SHA2-256/512 **encrypt-then-MAC**, **chacha20-poly1305@openssh.com**
(now the default cipher), the **NIST ECDH key exchanges** (`ecdh-sha2-nistp256/384/521`, `SshKeyExchange`
abstraction, variable SHA-256/384/512), the **classic finite-field DH key exchanges**
(`diffie-hellman-group14-sha256` / `group16-sha512`, RFC 3526 MODP groups 14/16, mpint `e`/`f` +
modexp, peer-value validation), **ECDSA + RSA host keys** (`ISshHostKey` + `SshSignature.Verify`
signature abstraction — reused later for pubkey auth), **rekeying** (`SshTransport`, a stateful
transport owning the mutable cipher/sequence state; `RekeyAsync` re-runs the KEX over the encrypted
channel, fresh keys but the same session id; strict-KEX resets the sequence numbers after every
NEWKEYS; shared KEX core `SshKexCore`), and **ext-info / server-sig-algs** (RFC 8308: `ExtInfoMessage`,
the server emits `SSH_MSG_EXT_INFO(server-sig-algs)` right after its first NEWKEYS, the client parses it
via `TryHandleExtInfo`). Full cipher, KEX **and** host-key matrices green;
**OpenSSH-validated** across chacha20-poly1305/gcm/ctr-etm × curve25519/nistp256/nistp521/**group14/group16** ×
ed25519/ecdsa-nistp256/rsa-sha2-512, plus real `ssh` receiving our EXT_INFO / server-sig-algs. **125 tests
green.** (Non-ETM E&M HMACs intentionally still omitted — EtM only.)
**M4 ✅ complete (auth + keys):** on top of everything below, **password** (RFC 4252 §8) and
**keyboard-interactive** (RFC 4256) authentication, **method chaining via partial success**, and
**TOTP 2FA** (`publickey,keyboard-interactive`) with a **standard RFC 6238** validator (RFC 6238 test
vectors green; base32 secret, ±1-step skew, single-use replay cache, `otpauth://` enrolment URI) —
composed through `SshAuthenticationPolicy` (`WithPublicKey`/`WithPassword`/`WithSecondFactor`). A **typed
audit stream** (`SshAuditEvent` records + `ISshAuditSink`) emits banner/auth-method/success/failure events.
(Note: Hermod's `TOTPGenerator` is a different e-mobility construction, so TOTP uses the standard RFCs, not
that type.) **179 tests green.**
**M4 (public-key foundation):** **public-key authentication** landed (RFC 4252): the `ssh-userauth`
service request/accept, the `publickey` method with the **query-then-sign** flow, banner and
success/failure handling — driven by `UserAuthentication` over `SshTransport`, with a pluggable
`ISshUserAuthenticator` (server) and `SshSignature.Verify` reused for the client-signature check. The
client picks the signature algorithm from the server's `server-sig-algs` (so RSA keys use rsa-sha2-256/512,
never SHA-1). **OpenSSH-validated:** real `ssh` authenticates to our server with ssh-keygen ed25519/ecdsa/rsa
keys and we verify the signature. **Key material** landed too: `SshFingerprint` (SHA256/MD5), `SshPublicKey`
(authorized_keys line + RFC 4716), `OpenSshPrivateKey` (openssh-key-v1 read incl. bcrypt-encrypted, write),
`BcryptPbkdf` (eksblowfish KDF using BouncyCastle's Blowfish constants), PKCS#8/PEM for RSA/ECDSA, and
`SshKeyGenerator` (+ first-run host key) — validated against `ssh-keygen` (we read its unencrypted &
bcrypt-encrypted keys; it reads ours). **Key trust**: `AuthorizedKeysFile` (options + `notBefore`/`notAfter`
validity windows), `KnownHostsFile` (hashed `|1|`, wildcards, `@cert-authority`/`@revoked`), and the
`HostKeyPolicy` chain (pins → known_hosts → TOFU) wired to the client's host-key verification. Still open
in M4: password/keyboard-interactive + TOTP 2FA, typed audit stream. **172 tests green.**
**M3 ✅ complete (post-quantum hybrid KEX):** `mlkem768x25519-sha256` (ML-KEM-768 via the .NET BCL `MLKem`)
and `sntrup761x25519-sha512` (+ `@openssh.com` alias, sntrup761 via BouncyCastle) — both now the default
top KEX preference, matching OpenSSH 10. `SshKeyExchange` was generalised to an explicit client/server
model (`StartClient` / `ServerRespond` / `ClientFinish`) so the asymmetric KEM flow (server encapsulates
against the client's public key) fits alongside ECDH/DH; a `SshKem` abstraction wraps the two KEMs.
**The PQ interop trap is handled:** the hybrids encode the shared secret K (the KEX hash output) as an
SSH `string`, not an mpint (`EncodeSharedSecret` override) — verified. **OpenSSH-validated**: real
`ssh` (10.2p1) completes both hybrids with our server and decrypts through NEWKEYS (BouncyCastle's
sntrup761 matches OpenSSH byte-for-byte). Interop auto-selects an ssh that supports the method (the
Windows-bundled OpenSSH 9.5 lacks PQ, so those cases skip on it). **134 tests green.** Next: **M4 (auth + keys)**.
