/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// <b>Our client against the reference server</b> — the direction the interop program had been
    /// missing all along.
    ///
    /// <para>
    /// Every OpenSSH test until now drove <i>their</i> client against <i>our</i> server, which says
    /// nothing about our client's own KEXINIT, its signature verification, its authentication requests or
    /// its SFTP client. Those had only ever spoken to our own server, or to the small implementations
    /// (Dropbear, TinySSH). Here a real <c>sshd</c> is the judge — including its <c>sftp-server</c>
    /// subsystem, so our SFTP <i>client</i> finally faces OpenSSH's SFTP <i>server</i> rather than ours.
    /// </para>
    ///
    /// <para>
    /// The daemon runs unprivileged on a high port inside WSL, with its own host key and an isolated
    /// authorized-keys file, so nothing of the developer's real SSH setup is touched or consulted.
    /// </para>
    /// </summary>
    [TestFixture]
    [Category("Interop")]
    [Category("Interop.WSL")]
    [Category("Interop.OpenSSH")]
    public class OpenSshServerInteropTests
    {

        #region (private) harness

        private const String Marker = "OPENSSH_SERVER_INTEROP_OK";

        internal sealed record Daemon(WslServer Server, Byte[] HostKeyBlob, ISshHostKey UserKey, String WslRoot, String WindowsRoot, Byte[]? HostCertificateBlob = null)
        {
            /// <summary>
            /// The port the daemon ended up on — chosen by the harness, which may have had to retry.
            /// </summary>
            public Int32 Port => Server.Port;
        }


        /// <summary>
        /// Start an unprivileged <c>sshd</c> that trusts exactly one key: the one we just generated.
        /// </summary>
        /// <param name="WithSftp">Also offer the <c>sftp</c> subsystem.</param>
        /// <param name="ExtraOptions">Further <c>-o</c> options for sshd, verbatim.</param>
        /// <param name="HostKeyType">The host key's type, as <c>ssh-keygen -t</c> takes it.</param>
        /// <param name="WithHostCertificate">Also present a host certificate for that key (sshd's <c>HostCertificate</c>), issued by a CA that <c>ssh-keygen</c> makes for it.</param>
        /// <param name="Subsystems">Further subsystems, by name: each one's value is a shell script, which sshd runs for it as its own <c>Subsystem</c> line does.</param>
        internal static async Task<Daemon> StartSshdAsync(CancellationToken CancellationToken, Boolean WithSftp = false, String ExtraOptions = "", String HostKeyType = "ed25519", Boolean WithHostCertificate = false, IReadOnlyDictionary<String, String>? Subsystems = null)
        {

            WslInterop.SkipIfUnavailable();

            var identifier  = Guid.NewGuid().ToString("N");
            var windowsRoot = Path.Combine(Path.GetTempPath(), "hermod_sshd_" + identifier);
            Directory.CreateDirectory(windowsRoot);

            var userKey = SshHostKey.GenerateEd25519();
            await SshKeyGenerator.WriteKeyPairAsync(userKey, Path.Combine(windowsRoot, "user"), "sshd-interop", CancellationToken);

            var home    = await WslInterop.HomeAsync(CancellationToken);
            var wslRoot = $"{home}/.hermod-interop/sshd_{identifier}";
            var staging = WslInterop.ToWslPath(windowsRoot);

            // Each subsystem's script is written here and copied across, rather than spelled out on sshd's
            // command line: sshd splits a Subsystem line into words and joins them again with single
            // spaces, so quoting inside it would not survive.
            var scripts = (Subsystems ?? new Dictionary<String, String>()).Select((entry, index) => (entry.Key, Script: $"subsystem_{index}.sh")).ToArray();

            foreach (var (name, script) in scripts)
                await File.WriteAllTextAsync(Path.Combine(windowsRoot, script), "#!/bin/sh\n" + Subsystems![name].ReplaceLineEndings("\n"), CancellationToken);

            // sshd insists on sane permissions even with StrictModes off for some paths, and the host key
            // must be its own — generated by ssh-keygen so nothing about this test depends on our writer.
            var (prepared, _, prepareError) = await WslInterop.RunAsync([
                                                  "-e", "bash", "-c",
                                                  $"mkdir -p {wslRoot} && chmod 700 {wslRoot} && " +
                                                  $"echo 'PrintMotd no' > {wslRoot}/sshd_config && " +
                                                  $"cp {staging}/user.pub {wslRoot}/authorized_keys && " +
                                                  $"chmod 600 {wslRoot}/authorized_keys && " +
                                                  String.Concat(scripts.Select(entry => $"cp {staging}/{entry.Script} {wslRoot}/ && chmod 700 {wslRoot}/{entry.Script} && ")) +
                                                  $"ssh-keygen -t {HostKeyType} -f {wslRoot}/hostkey -N '' -q" +
                                                  (WithHostCertificate
                                                       ? $" && ssh-keygen -t ed25519 -f {wslRoot}/ca -N '' -q" +
                                                         $" && ssh-keygen -q -s {wslRoot}/ca -I hermod-interop-host -h -n 127.0.0.1 {wslRoot}/hostkey.pub"
                                                       : "")
                                              ], CancellationToken);

            if (prepared != 0)
                Assert.Ignore($"Could not prepare the sshd workspace: {prepareError}");

            var (printed, hostKeyText, printError) = await WslInterop.RunAsync([
                                                         "-e", "ssh-keygen", "-y", "-f", $"{wslRoot}/hostkey"
                                                     ], CancellationToken);

            if (printed != 0)
                Assert.Ignore($"Could not read the sshd host key: {printError}");

            var hostKeyBlob = Convert.FromBase64String(
                                  hostKeyText.Split('\n')
                                             .First(line => line.Length > 0)
                                             .Split(' ')[1]);

            Byte[]? hostCertificateBlob = null;

            if (WithHostCertificate)
            {

                var (read, certificateText, readError) = await WslInterop.RunAsync([
                                                             "-e", "cat", $"{wslRoot}/hostkey-cert.pub"
                                                         ], CancellationToken);

                if (read != 0)
                    Assert.Ignore($"Could not read the sshd host certificate: {readError}");

                hostCertificateBlob = Convert.FromBase64String(certificateText.Trim().Split(' ')[1]);

            }

            // internal-sftp rather than a path to sftp-server: the in-process server is always the one that
            // belongs to this sshd, whereas /usr/lib/openssh/sftp-server is the distribution's - which, under a
            // source-built sshd on PATH, is another release than the one under test - and lives elsewhere on
            // other distributions.
            var subsystem = (WithSftp ? "-o Subsystem=\"sftp internal-sftp\" " : "") +
                            String.Concat(scripts.Select(entry => $"-o Subsystem=\"{entry.Key} {wslRoot}/{entry.Script}\" "));

            // A configuration file of its own, not the distribution's: what /etc/ssh/sshd_config says - and
            // the drop-ins it includes - is the machine's business, and the fixture depends on none of it.
            // Older releases also make it a conflict: sshd 8.9 reads the command line first and then rejects
            // the distribution's own 'Subsystem sftp' line as a duplicate of ours, and exits. The file holds
            // the one line of Debian's that would otherwise change what a session sees - PrintMotd, which
            // its configuration turns off because PAM prints the motd, while UsePAM is off here.
            //
            // The mkdir rides inside the command substitution: run as root, sshd refuses to start
            // without the privilege-separation directory /run/sshd, and /run is a tmpfs — a fresh CI
            // container or a rebooted machine has no /run/sshd until something creates it. Run as an
            // ordinary user the mkdir fails (silently, hence 2>/dev/null), and an unprivileged sshd
            // does not want the directory in the first place.
            var daemon = await WslInterop.StartServerAsync(
                             port =>
                                 $"$(mkdir -p /run/sshd 2>/dev/null; command -v sshd || echo /usr/sbin/sshd) -D -e -p {port} " +
                                 $"-f {wslRoot}/sshd_config " +
                                 $"-h {wslRoot}/hostkey " +
                                 (WithHostCertificate ? $"-o HostCertificate={wslRoot}/hostkey-cert.pub " : "") +
                                 $"-o AuthorizedKeysFile={wslRoot}/authorized_keys " +
                                 $"-o StrictModes=no -o UsePAM=no -o PidFile=none " +
                                 $"-o PasswordAuthentication=no -o KbdInteractiveAuthentication=no " +
                                 subsystem +
                                 (ExtraOptions.Length > 0 ? ExtraOptions + " " : "") +
                                 $"-o ListenAddress=127.0.0.1",
                             CancellationToken);

            return new Daemon(daemon, hostKeyBlob, userKey, wslRoot, windowsRoot, hostCertificateBlob);

        }

        /// <summary>
        /// The KEXINIT a running sshd sends, read on a connection of its own that goes no further: our
        /// identification string out, theirs in, then the first packet - unencrypted, as every packet is
        /// before the first NEWKEYS. What a server offers is a property of its build and configuration,
        /// not of its version number, so the tests that depend on it ask the server.
        /// </summary>
        private static async Task<KexInitMessage> ReadServerKexInitAsync(Daemon Daemon, CancellationToken CancellationToken)
        {

            var pipe = await SshTcp.ConnectAsync(new IPSocket(IPv4Address.Localhost, IPPort.Parse(Daemon.Port)), CancellationToken);

            try
            {
                await SshVersionExchange.WriteAsync(pipe.Output, SshIdentificationString.Default, CancellationToken);
                await SshVersionExchange.ReadAsync (pipe.Input,  CancellationToken);
                return KexInitMessage.Decode(await SshPacketFraming.ReadPacketAsync(pipe.Input, NullTransportCipher.Instance, CancellationToken: CancellationToken));
            }
            finally
            {
                await pipe.Output.CompleteAsync();
                await pipe.Input. CompleteAsync();
            }

        }

        internal static async Task StopAsync(Daemon Daemon)
        {
            await Daemon.Server.DisposeAsync();
            try { Directory.Delete(Daemon.WindowsRoot, recursive: true); } catch { }
            try { await WslInterop.RunAsync(["-e", "rm", "-rf", Daemon.WslRoot], CancellationToken.None); } catch { }
        }

        /// <summary>
        /// The user sshd will authenticate — it runs unprivileged, so only its own account.
        /// </summary>
        internal static Task<String> WhoAsync(CancellationToken CancellationToken)
            => WslInterop.WhoAmIAsync(CancellationToken);

        #endregion


        #region OurClient_Rekeys_AgainstRealOpenSshServer

        /// <summary>
        /// Rekeying against the reference server, started from either end: our client with a 64 KiB
        /// limit renews the keys while sshd streams 16 MiB at it - so sshd's data keeps arriving after our
        /// KEXINIT went out - and, the other way round, an sshd with <c>RekeyLimit 64K</c> renews them and
        /// our client follows. OpenSSH 10.4 and later drop a peer that sends anything but KEX messages
        /// during such an exchange; the nightly runs this against the newest release.
        ///
        /// <para>
        /// Why so much: sshd sends a whole channel window (2 MiB) before it waits for us, so what is
        /// already in flight when our KEXINIT goes out arrives under the old key, held back until the
        /// exchange is over. Our end can rekey only about once per window it grants.
        /// </para>
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        [TestCase(true,  TestName = "OurClient_Rekeys_AgainstRealOpenSshServer(we start the rekeys)")]
        [TestCase(false, TestName = "OurClient_Rekeys_AgainstRealOpenSshServer(sshd starts the rekeys)")]
        public async Task OurClient_Rekeys_AgainstRealOpenSshServer(Boolean WeStart, CancellationToken CancellationToken)
        {

            // sshd rekeys on every 64 KiB it sends; 2 MiB are plenty for that, and 16 MiB would be 500 rekeys.
            var size   = WeStart ? 16 * 1024 * 1024 : 2 * 1024 * 1024;

            var daemon = await StartSshdAsync(CancellationToken, ExtraOptions: WeStart ? "" : "-o RekeyLimit=64K");
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username       = User_Id.Parse(user),
                                                 Credentials    = [ daemon.UserKey ],
                                                 VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob),
                                                 RekeyLimits    = WeStart ? new SshRekeyLimits { DataVolume = 64 * 1024, Interval = null } : null
                                             },
                                             CancellationToken);

                var result = await client.Execute($"head -c {size} /dev/zero", CancellationToken);
                var kexes  = client.Multiplexer.Transport.KeyExchangeCount;

                TestContext.Out.WriteLine($"{result.StandardOutputBytes.Length} bytes, {kexes} key exchanges");

                Assert.Multiple(() => {
                    Assert.That(result.ExitCode,                    Is.EqualTo(0), $"sshd log:\n{daemon.Server.Output}");
                    Assert.That(result.StandardOutputBytes.Length,  Is.EqualTo(size), "every byte across the rekeys");
                    Assert.That(result.StandardOutputBytes.All(b => b == 0), Is.True);
                    Assert.That(kexes,                              Is.GreaterThanOrEqualTo(5), "many rekeys on the way");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_RunsCommand_OnRealOpenSshServer

        /// <summary>
        /// The acceptance test for our client: it verifies OpenSSH's host key, authenticates with a key our
        /// own generator wrote, opens a session and reads back what the remote shell printed — all judged by
        /// the implementation everyone else is measured against.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_RunsCommand_OnRealOpenSshServer(CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken);
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var result = await client.Execute($"echo {Marker}", CancellationToken);

                TestContext.Out.WriteLine($"sshd replied: {result.StandardOutput.Trim()} (exit {result.ExitCode})");

                Assert.Multiple(() => {
                    Assert.That(result.StandardOutput, Does.Contain(Marker),
                                $"our client must read the remote command's output.\n{daemon.Server.Output}");
                    Assert.That(result.ExitCode, Is.EqualTo(0), "and must see the remote exit status");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_RecordsTheHostKey_OfRealOpenSshServer

        /// <summary>
        /// Which host key our client met, in its own audit and in OpenSSH's words: trusted because
        /// <c>ssh-keyscan</c> put it into a (hashed) <c>known_hosts</c>, or because an <c>@cert-authority</c>
        /// line names the CA of its host certificate - and named by the fingerprint <c>ssh-keygen -l</c>
        /// prints, which is what an operator has to compare it with.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        [TestCase(false, TestName = "OurClient_RecordsTheHostKey_OfRealOpenSshServer(ssh-keyscan)")]
        [TestCase(true,  TestName = "OurClient_RecordsTheHostKey_OfRealOpenSshServer(host certificate)")]
        public async Task OurClient_RecordsTheHostKey_OfRealOpenSshServer(Boolean WithHostCertificate, CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken, WithHostCertificate: WithHostCertificate);
            var user   = await WhoAsync(CancellationToken);

            try
            {

                var knownHosts = WithHostCertificate
                                     ? $"@cert-authority [127.0.0.1]:{daemon.Port} {await OutputOfAsync(CancellationToken, "cat", $"{daemon.WslRoot}/ca.pub")}"
                                     : await OutputOfAsync(CancellationToken, "ssh-keyscan", "-H", "-t", "ed25519", "-p", daemon.Port.ToString(), "127.0.0.1");

                var audit      = new CollectingAuditSink();

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username       = User_Id.Parse(user),
                                                 Credentials    = [ daemon.UserKey ],
                                                 VerifyHostKey  = HostKeyPolicy.Pin().OrKnownHosts(KnownHostsFile.Parse(knownHosts)).ForHost("127.0.0.1", IPPort.Parse(daemon.Port)),
                                                 AuditSink      = audit
                                             },
                                             CancellationToken);

                Assert.That((await client.Execute($"echo {Marker}", CancellationToken)).StandardOutput, Does.Contain(Marker), daemon.Server.Output);

                var accepted     = (HostKeyAcceptedEvent) audit.Events.Single();
                var fingerprint  = await FingerprintAsync(daemon, WithHostCertificate ? "hostkey-cert.pub" : "hostkey.pub", CancellationToken);
                var authority    = WithHostCertificate ? await FingerprintAsync(daemon, "ca.pub", CancellationToken) : null;

                Assert.Multiple(() => {
                    Assert.That(accepted.TrustSource,           Is.EqualTo("known_hosts"));
                    Assert.That(accepted.Fingerprint,           Is.EqualTo(fingerprint), "as ssh-keygen -l names it");
                    Assert.That(accepted.CertificateAuthority,  Is.EqualTo(authority));
                    Assert.That(accepted.PeerEndpoint,          Is.EqualTo($"127.0.0.1:{daemon.Port}"));
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_RecordsAChangedHostKey_AndTellsRealOpenSshServerNothing

        /// <summary>
        /// A host known by another key: the audit says so, and sshd's log that nobody asked it for anything -
        /// not even with a user name.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_RecordsAChangedHostKey_AndTellsRealOpenSshServerNothing(CancellationToken CancellationToken)
        {

            // sshd logs every authentication request at DEBUG1.
            const String request  = "userauth-request for user";

            var daemon  = await StartSshdAsync(CancellationToken, ExtraOptions: "-o LogLevel=DEBUG");
            var user    = await WhoAsync(CancellationToken);

            try
            {

                var port     = IPPort.Parse(daemon.Port);
                var before   = SshPublicKey.FromHostKey(SshHostKey.GenerateEd25519()).ToAuthorizedKeyLine();
                var audit    = new CollectingAuditSink();
                var options  = new SSHClientOptions {
                                   Username       = User_Id.Parse(user),
                                   Credentials    = [ daemon.UserKey ],
                                   VerifyHostKey  = HostKeyPolicy.Pin().OrKnownHosts(KnownHostsFile.Parse($"[127.0.0.1]:{port} {before}\n")).ForHost("127.0.0.1", port),
                                   AuditSink      = audit
                               };

                await Assert.ThatAsync(async () => { await using var client = await SSHClient.Connect("127.0.0.1", port, options, CancellationToken); },
                                       Throws.TypeOf<SshHostKeyRejectedException>());

                // sshd has seen the end of that connection, so nothing of it is still on its way to the log.
                await LoggedAsync(daemon, "Connection (closed|reset) by .*preauth", CancellationToken);

                var rejected     = (HostKeyRejectedEvent) audit.Events.Single();
                var fingerprint  = await FingerprintAsync(daemon, "hostkey.pub", CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(rejected.Reason,       Is.EqualTo("known_hosts: the host is known by another key"));
                    Assert.That(rejected.Fingerprint,  Is.EqualTo(fingerprint));
                    Assert.That(daemon.Server.Output,  Does.Not.Contain(request));
                });

                // The log would have shown it: the same client, told the right key.
                await using (await SSHClient.Connect("127.0.0.1", port, options with { VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob) }, CancellationToken))
                    await LoggedAsync(daemon, request, CancellationToken);

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        private static async Task LoggedAsync(Daemon Daemon, String Pattern, CancellationToken CancellationToken)
        {

            var deadline = DateTimeOffset.UtcNow.AddSeconds(15);

            while (!Regex.IsMatch(Daemon.Server.Output, Pattern))
            {

                if (DateTimeOffset.UtcNow > deadline)
                    Assert.Fail($"sshd did not log '{Pattern}':\n{Daemon.Server.Output}");

                await Task.Delay(50, CancellationToken);

            }

        }

        // "256 SHA256:… comment (ED25519)"
        private static async Task<String> FingerprintAsync(Daemon Daemon, String KeyFile, CancellationToken CancellationToken)
            => (await OutputOfAsync(CancellationToken, "ssh-keygen", "-l", "-E", "sha256", "-f", $"{Daemon.WslRoot}/{KeyFile}")).Split(' ')[1];

        private static async Task<String> OutputOfAsync(CancellationToken CancellationToken, params String[] Command)
        {

            var (exitCode, output, error) = await WslInterop.RunAsync([ "-e", .. Command ], CancellationToken);

            Assert.That(exitCode, Is.Zero, $"{String.Join(' ', Command)}: {error}");

            return output;

        }

        #endregion

        #region OurClient_AuthenticatesWithTwoKeys_AgainstRealOpenSshServer

        /// <summary>
        /// A multi-factor chain, judged by the reference server: <c>AuthenticationMethods
        /// publickey,publickey</c> makes the first accepted key a partial success, and only a second,
        /// different key lets the user in. A key sshd does not know comes first, so the chain also has to
        /// survive a refusal on the way.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_AuthenticatesWithTwoKeys_AgainstRealOpenSshServer(CancellationToken CancellationToken)
        {

            var daemon    = await StartSshdAsync(CancellationToken, ExtraOptions: "-o AuthenticationMethods=publickey,publickey -o LogLevel=VERBOSE");
            var user      = await WhoAsync(CancellationToken);
            var secondKey = SshHostKey.GenerateEd25519();

            try
            {

                var (added, _, addError) = await WslInterop.RunAsync([
                                               "-e", "bash", "-c",
                                               $"echo 'ssh-ed25519 {Convert.ToBase64String(secondKey.PublicKeyBlob)} second' >> {daemon.WslRoot}/authorized_keys"
                                           ], CancellationToken);

                if (added != 0)
                    Assert.Ignore($"Could not add the second key: {addError}");

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ SshHostKey.GenerateEd25519(), daemon.UserKey, secondKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var result = await client.Execute($"echo {Marker}", CancellationToken);

                // sshd logs a partial success at VERBOSE only, hence the log level above. The key it finally
                // accepts is the second one it knows - with the chain ignored, it would have been the first.
                Assert.Multiple(() => {
                    Assert.That(result.StandardOutput,  Does.Contain(Marker), $"both keys together let us in.\n{daemon.Server.Output}");
                    Assert.That(daemon.Server.Output,   Does.Match(LogLine("Partial", user, daemon.UserKey)), "sshd took the first key it knows as one factor of two");
                    Assert.That(daemon.Server.Output,   Does.Match(LogLine("Accepted", user, secondKey)),     "and the second as the other");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        // "Partial publickey for user from 127.0.0.1 port 53638 ssh2: ED25519 SHA256:…", on one line.
        private static String LogLine(String Outcome, String User, ISshHostKey Key)
            => $"{Outcome} publickey for {Regex.Escape(User)} .*{Regex.Escape(SshFingerprint.Sha256(Key.PublicKeyBlob))}";

        #endregion

        #region OurClient_KeepAlive_IsAnsweredByRealOpenSshServer

        /// <summary>
        /// Our keepalive probes against the reference server, during a command that keeps the channel
        /// quiet for longer than several of them: sshd refuses <c>keepalive@openssh.com</c> - it is a
        /// client's request it does not serve - and that refusal has to count as the answer it is, or the
        /// client would give up a perfectly live connection.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_KeepAlive_IsAnsweredByRealOpenSshServer(CancellationToken CancellationToken)
        {

            // sshd logs every global request at DEBUG1.
            var daemon = await StartSshdAsync(CancellationToken, ExtraOptions: "-o LogLevel=DEBUG");
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username           = User_Id.Parse(user),
                                                 Credentials        = [ daemon.UserKey ],
                                                 VerifyHostKey      = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob),
                                                 KeepAliveInterval  = TimeSpan.FromMilliseconds(300),
                                                 KeepAliveCountMax  = 2
                                             },
                                             CancellationToken);

                var quiet = await client.Execute($"sleep 3; echo {Marker}", CancellationToken);
                var after = await client.Execute($"echo {Marker}",          CancellationToken);

                var probes = Regex.Matches(daemon.Server.Output, @"rtype keepalive@openssh\.com want_reply 1").Count;

                Assert.Multiple(() => {
                    Assert.That(quiet.StandardOutput, Does.Contain(Marker), $"the connection outlived the quiet command.\n{daemon.Server.Output}");
                    Assert.That(after.StandardOutput, Does.Contain(Marker), "and still takes commands after it");
                    Assert.That(probes,               Is.GreaterThanOrEqualTo(4), $"sshd saw the probes.\n{daemon.Server.Output}");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_LocalForwards_ThroughRealOpenSshServer_HalfCloseIncluded

        /// <summary>
        /// <c>ssh -L 0:host:port</c> from our client against the reference server: our client listens, and
        /// a connection made there reaches a target on sshd's side through a <c>direct-tcpip</c> channel.
        /// The target reads to the end of its input before it answers, so the answer arrives only if the
        /// local side's half-close reached it as an end of input, and the connection outlived it.
        /// </summary>
        /// <remarks>
        /// The target is started by a command run over the same SSH connection, so it listens where sshd
        /// connects whatever the WSL networking mode. It writes its port to a file, renamed into place so
        /// that nobody reads half of it.
        /// </remarks>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_LocalForwards_ThroughRealOpenSshServer_HalfCloseIncluded(CancellationToken CancellationToken)
        {

            const String target = """
                                  import os, socket, sys
                                  listener = socket.socket()
                                  listener.bind(("127.0.0.1", 0))
                                  listener.listen(1)
                                  with open(sys.argv[1] + ".tmp", "w") as f:
                                      f.write(str(listener.getsockname()[1]))
                                  os.rename(sys.argv[1] + ".tmp", sys.argv[1])
                                  connection, _ = listener.accept()
                                  data = b""
                                  while True:
                                      chunk = connection.recv(65536)
                                      if not chunk:
                                          break
                                      data += chunk
                                  connection.sendall(data[::-1])
                                  connection.close()
                                  """;

            var daemon = await StartSshdAsync(CancellationToken);
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var dir      = (await client.Execute("mktemp -d", CancellationToken)).StandardOutput.Trim();
                var portFile = $"{dir}/port";
                var serving  = client.Execute($"timeout 60 python3 -c '{target}' {portFile}", CancellationToken).AsTask();

                UInt16 targetPort;
                while (!UInt16.TryParse((await client.Execute($"cat {portFile} 2>/dev/null", CancellationToken)).StandardOutput.Trim(), out targetPort))
                {
                    Assert.That(serving.IsCompleted, Is.False, $"the target ended before it listened.\n{(serving.IsCompleted ? serving.Result.StandardError : "")}");
                    await Task.Delay(100, CancellationToken);
                }

                await using var forward = client.StartLocalForward(new IPSocket(IPv4Address.Localhost, IPPort.Auto), "127.0.0.1", IPPort.Parse(targetPort));

                using var local = new System.Net.Sockets.TcpClient();
                await local.ConnectAsync(System.Net.IPAddress.Loopback, forward.LocalEndPoint.Port.ToInt32(), CancellationToken);

                var stream = local.GetStream();
                await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(Marker), CancellationToken);
                local.Client.Shutdown(System.Net.Sockets.SocketShutdown.Send);

                var answer = new MemoryStream();
                await stream.CopyToAsync(answer, CancellationToken);

                var served = await serving;

                Assert.Multiple(() => {
                    Assert.That(System.Text.Encoding.UTF8.GetString(answer.ToArray()), Is.EqualTo(new String(Marker.Reverse().ToArray())),
                                $"the target saw the end of our input, and its answer came back.\n{daemon.Server.Output}");
                    Assert.That(served.ExitCode, Is.Zero, served.StandardError);
                });

                await client.Execute($"rm -rf {dir}", CancellationToken);

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_JumpsThroughRealOpenSshServer

        /// <summary>
        /// <c>ssh -J</c> from our client with sshd as every jump host and as the server: each hop is a
        /// <c>direct-tcpip</c> tunnel sshd opens to itself, and the login at its end runs through it. The
        /// jump hosts borrow the server's options, so one key and one host-key check serve every hop.
        /// </summary>
        [TestCase(1)]
        [TestCase(2)]
        [CancelAfter(120000)]
        public async Task OurClient_JumpsThroughRealOpenSshServer(Int32 Hops, CancellationToken CancellationToken)
        {

            // sshd logs every direct-tcpip channel it opens at DEBUG1.
            var daemon = await StartSshdAsync(CancellationToken, ExtraOptions: "-o LogLevel=DEBUG");
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username       = User_Id.Parse(user),
                                                 Credentials    = [ daemon.UserKey ],
                                                 VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob),
                                                 ProxyJump      = Enumerable.Repeat(new SSHJumpHost("127.0.0.1", IPPort.Parse(daemon.Port)), Hops).ToArray()
                                             },
                                             CancellationToken);

                var result = await client.Execute($"echo {Marker}", CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(result.StandardOutput.Trim(), Is.EqualTo(Marker), $"exec at the end of the chain.\n{result.StandardError}");
                    Assert.That(Regex.Matches(daemon.Server.Output, "server_request_direct_tcpip").Count, Is.EqualTo(Hops),
                                $"one tunnel per jump host.\n{daemon.Server.Output}");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_RemoteForward_HalfCloses_ThroughRealOpenSshServer

        /// <summary>
        /// A half-close crosses our client's end of a <c>-R</c> forward: on sshd's side a command connects
        /// to the forward, sends a question and shuts down its sending side; on ours a target reads to the
        /// end and only then answers. The answer arrives only if the end of input reached the target as such.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_RemoteForward_HalfCloses_ThroughRealOpenSshServer(CancellationToken CancellationToken)
        {

            const String asker = """
                                 import socket, sys
                                 connection = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
                                 connection.sendall(sys.argv[2].encode())
                                 connection.shutdown(socket.SHUT_WR)
                                 answer = b""
                                 while True:
                                     chunk = connection.recv(65536)
                                     if not chunk:
                                         break
                                     answer += chunk
                                 sys.stdout.write(answer.decode())
                                 """;

            var daemon = await StartSshdAsync(CancellationToken);
            var user   = await WhoAsync(CancellationToken);

            var target = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            target.Start();

            _ = Task.Run(async () => {
                try
                {
                    while (true)
                    {
                        using var connection = await target.AcceptTcpClientAsync(CancellationToken);
                        var stream   = connection.GetStream();
                        using var question = new MemoryStream();
                        await stream.CopyToAsync(question, CancellationToken);
                        var answer = question.ToArray();
                        Array.Reverse(answer);
                        await stream.WriteAsync(answer, CancellationToken);
                    }
                }
                catch { }
            }, CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                await using var forward = await client.RequestRemoteForward("127.0.0.1",
                                                                                IPPort.Auto,
                                                                                "127.0.0.1",
                                                                                IPPort.Parse(((System.Net.IPEndPoint) target.LocalEndpoint).Port),
                                                                                CancellationToken);

                var asked = await client.Execute($"timeout 10 python3 -c '{asker}' {forward.BoundPort} {Marker}", CancellationToken);

                Assert.That(asked.StandardOutput, Is.EqualTo(new String(Marker.Reverse().ToArray())),
                            $"the target's answer to the whole question.\n{asked.StandardError}\n{daemon.Server.Output}");

            }
            finally
            {
                target.Stop();
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_RemoteForwards_OnAnAllocatedPort_ThroughRealOpenSshServer

        /// <summary>
        /// <c>ssh -R 0:host:port</c> from our client against the reference server: sshd chooses the port,
        /// our client learns which, and a connection made on sshd's side comes out at a target on ours. Its
        /// <c>forwarded-tcpip</c> channel has to name the forward exactly as asked for, or our client refuses
        /// it. Cancelling sends <c>cancel-tcpip-forward</c>, and sshd stops listening.
        /// </summary>
        /// <remarks>
        /// The connection on sshd's side is made by a command run over the same SSH connection, so it is
        /// made where sshd listens whatever the WSL networking mode.
        /// </remarks>
        [TestCase("localhost")]
        [TestCase("127.0.0.1")]
        [CancelAfter(120000)]
        public async Task OurClient_RemoteForwards_OnAnAllocatedPort_ThroughRealOpenSshServer(String BindHost, CancellationToken CancellationToken)
        {

            // sshd logs the global requests it serves at DEBUG1.
            var daemon = await StartSshdAsync(CancellationToken, ExtraOptions: "-o LogLevel=DEBUG");
            var user   = await WhoAsync(CancellationToken);

            var target = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            target.Start();

            _ = Task.Run(async () => {
                try
                {
                    while (true)
                    {
                        using var connection = await target.AcceptTcpClientAsync(CancellationToken);
                        await connection.GetStream().WriteAsync(System.Text.Encoding.UTF8.GetBytes(Marker), CancellationToken);
                    }
                }
                catch { }
            }, CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var forward = await client.RequestRemoteForward(BindHost,
                                                                     IPPort.Auto,
                                                                     "127.0.0.1",
                                                                     IPPort.Parse(((System.Net.IPEndPoint) target.LocalEndpoint).Port),
                                                                     CancellationToken);

                var connect = $"timeout 10 bash -c 'cat < /dev/tcp/127.0.0.1/{forward.BoundPort}'";

                var through = await client.Execute(connect, CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(forward.BoundPort,      Is.Not.Zero,          "the port sshd chose");
                    Assert.That(through.StandardOutput, Is.EqualTo(Marker),   $"a connection on sshd's side reached our target.\n{through.StandardError}\n{daemon.Server.Output}");
                });

                Assert.That(await forward.CancelAsync(CancellationToken), Is.True, $"sshd cancelled the forward.\n{daemon.Server.Output}");

                var after = await client.Execute(connect, CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(after.ExitCode,         Is.Not.Zero,          $"nothing listens on a cancelled forward.\n{after.StandardOutput}");
                    Assert.That(daemon.Server.Output,   Does.Contain("rtype cancel-tcpip-forward"));
                });

            }
            finally
            {
                target.Stop();
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_AndRealOpenSshServer_TellEachOther_ThatATargetCannotBeReached

        /// <summary>
        /// A tunnel to a port nobody listens on, both ways. With <c>-L</c> sshd refuses the channel with
        /// "connect failed" (RFC 4254 §5.1, reason 2), and our client passes that on - the answer our own
        /// server gives, too. With <c>-R</c> it is our client that refuses, and sshd that logs it and lets go
        /// of whoever connected on its side. The connection survives both.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_AndRealOpenSshServer_TellEachOther_ThatATargetCannotBeReached(CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken);
            var user   = await WhoAsync(CancellationToken);

            // One that was free a moment ago. Port 1, tcpmux, is as closed where sshd runs.
            var target = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            target.Start();
            var closed = IPPort.Parse(((System.Net.IPEndPoint) target.LocalEndpoint).Port);
            target.Stop();

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var refusal = await Assert.ThrowsAsync<SshChannelOpenException>(async () => await client.OpenTCPStream("127.0.0.1", IPPort.Parse(1), CancellationToken));

                Assert.That(refusal!.Reason, Is.EqualTo(SshChannelOpenException.ConnectFailed), $"sshd said: {refusal.Message}\n{daemon.Server.Output}");

                await using var forward = await client.RequestRemoteForward("127.0.0.1", IPPort.Auto, "127.0.0.1", closed, CancellationToken);

                // It connects, for sshd listens, and reads the end of it: "timeout" would end it with 124.
                var asked = await client.Execute($"timeout 10 bash -c 'cat < /dev/tcp/127.0.0.1/{forward.BoundPort}'; echo ended $?", CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(asked.StandardOutput,   Does.StartWith("ended ").And.Not.Contain("124"),          "sshd let go of whoever connected");
                    Assert.That(daemon.Server.Output,   Does.Contain("open failed: connect failed: connect failed"), "sshd logs what our client answered");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_SeesRemoteExitStatus_FromRealOpenSshServer

        /// <summary>
        /// A failing remote command: the exit status has to survive the trip back.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_SeesRemoteExitStatus_FromRealOpenSshServer(CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken);
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var result = await client.Execute("exit 42", CancellationToken);

                Assert.That(result.ExitCode, Is.EqualTo(42),
                            $"OpenSSH's exit-status request must reach our client.\n{daemon.Server.Output}");

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region (private) subsystems of sshd's own

        private const String EchoSubsystem   = "echo@test.open.charging.cloud";
        private const String FailsSubsystem  = "fails@test.open.charging.cloud";

        /// <summary>
        /// Two subsystems behind <c>Subsystem</c> lines of sshd's own, the way a NETCONF or a vendor's
        /// subsystem is configured: one echoes what it is sent, the other writes to stdout and stderr and
        /// ends with an exit status of its own.
        /// </summary>
        private static readonly IReadOnlyDictionary<String, String> SshdSubsystems = new Dictionary<String, String> {
            [EchoSubsystem]   = "exec cat\n",
            [FailsSubsystem]  = "printf 'bye\\n'\nprintf 'oops\\n' >&2\nexit 3\n"
        };

        /// <summary>
        /// Reads a subsystem's channel to its end: stdout, stderr, and the exit status it closed with.
        /// </summary>
        private static async Task<(Byte[] Stdout, Byte[] Stderr, Int32? ExitStatus)> DrainAsync(SshMuxChannel      Channel,
                                                                                                 CancellationToken  CancellationToken)
        {

            var stdout      = new MemoryStream();
            var stderr      = new MemoryStream();
            var stdoutTask  = Channel.Input.CopyToAsync(stdout, CancellationToken);
            var stderrTask  = Channel.Error.CopyToAsync(stderr, CancellationToken);

            Int32? exitStatus = null;
            SshChannelRequest? request;

            while ((request = await Channel.ReadRequestAsync(CancellationToken)) is not null)
            {
                if (request.Value.Type == "exit-status")
                    exitStatus = (Int32) BinaryPrimitives.ReadUInt32BigEndian(request.Value.Data);
                else if (request.Value.WantReply)
                    await Channel.ReplyAsync(false, CancellationToken);
            }

            await Task.WhenAll(stdoutTask, stderrTask);

            return (stdout.ToArray(), stderr.ToArray(), exitStatus);

        }

        private static Task<SSHClient> ConnectAsync(Daemon Daemon, String User, CancellationToken CancellationToken)

            => SSHClient.Connect(
                   "127.0.0.1",
                   IPPort.Parse(Daemon.Port),
                   new SSHClientOptions {
                       Username      = User_Id.Parse(User),
                       Credentials   = [ Daemon.UserKey ],
                       VerifyHostKey = blob => blob.AsSpan().SequenceEqual(Daemon.HostKeyBlob)
                   },
                   CancellationToken
               ).AsTask();

        #endregion

        #region OurClient_SpeaksToASubsystem_OfRealOpenSshServer

        /// <summary>
        /// Our client opens a subsystem that sshd serves from a <c>Subsystem</c> line of its own - the
        /// counterpart to <c>ssh -s</c> against our server - and sends it a megabyte while reading back what
        /// it echoes, so the window has to be granted and used in both directions at once. Our EOF ends the
        /// subsystem, and sshd's exit status 0 arrives before the channel closes.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_SpeaksToASubsystem_OfRealOpenSshServer(CancellationToken CancellationToken)
        {

            var daemon  = await StartSshdAsync(CancellationToken, Subsystems: SshdSubsystems);
            var user    = await WhoAsync(CancellationToken);
            var payload = RandomNumberGenerator.GetBytes(1024 * 1024);

            try
            {

                await using var client = await ConnectAsync(daemon, user, CancellationToken);

                var channel = await client.OpenSubsystem(EchoSubsystem, CancellationToken);

                var drain   = DrainAsync(channel, CancellationToken);

                for (var offset = 0; offset < payload.Length; offset += 32 * 1024)
                    await channel.SendDataAsync(payload.AsMemory(offset, Math.Min(32 * 1024, payload.Length - offset)), CancellationToken);

                await channel.SendEofAsync(CancellationToken);

                var (stdout, stderr, exitStatus) = await drain;

                TestContext.Out.WriteLine($"sshd's {EchoSubsystem} echoed {stdout.Length} bytes, exit status {exitStatus}");

                Assert.Multiple(() => {
                    Assert.That(stdout,      Is.EqualTo(payload), $"every byte, in order, both ways.\n{daemon.Server.Output}");
                    Assert.That(stderr,      Is.Empty);
                    Assert.That(exitStatus,  Is.EqualTo(0),       "the subsystem's exit status reaches our client");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_SeesASubsystemsExitStatus_FromRealOpenSshServer

        /// <summary>
        /// A subsystem of sshd's that fails: what it wrote to stdout arrives, and its exit status 3 reaches
        /// our client as it is.
        ///
        /// <para>
        /// What it wrote to stderr does not arrive, and must not be expected to: sshd forwards a command's
        /// stderr as extended data, but not a subsystem's - a subsystem speaks a protocol on stdout, and its
        /// stderr goes nowhere, not even into sshd's log. OpenSSH's own <c>ssh -s</c> sees exactly the same
        /// (checked against 10.0p2), so an empty stderr here is sshd's behaviour, not a loss on our side.
        /// </para>
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_SeesASubsystemsExitStatus_FromRealOpenSshServer(CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken, Subsystems: SshdSubsystems);
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await ConnectAsync(daemon, user, CancellationToken);

                var channel = await client.OpenSubsystem(FailsSubsystem, CancellationToken);
                await channel.SendEofAsync(CancellationToken);

                var (stdout, stderr, exitStatus) = await DrainAsync(channel, CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(Encoding.UTF8.GetString(stdout),  Is.EqualTo("bye\n"),  $"its stdout.\n{daemon.Server.Output}");
                    Assert.That(stderr,                           Is.Empty,             "sshd keeps a subsystem's stderr to itself");
                    Assert.That(exitStatus,                       Is.EqualTo(3),        "its own exit status");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_IsRefused_ASubsystemRealOpenSshServerDoesNotServe

        /// <summary>
        /// A subsystem sshd has no <c>Subsystem</c> line for is refused - our client says so with
        /// <see cref="SshSubsystemRefusedException"/> - and the connection stays usable: one it does serve
        /// opens on it afterwards, as does a command.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_IsRefused_ASubsystemRealOpenSshServerDoesNotServe(CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken, Subsystems: SshdSubsystems);
            var user   = await WhoAsync(CancellationToken);

            try
            {

                await using var client = await ConnectAsync(daemon, user, CancellationToken);

                var refused = await Assert.ThrowsAsync<SshSubsystemRefusedException>(
                                        async () => await client.OpenSubsystem("unknown@test.open.charging.cloud", CancellationToken));

                var channel = await client.OpenSubsystem(EchoSubsystem, CancellationToken);
                await channel.SendDataAsync("still here\n"u8.ToArray(), CancellationToken);
                await channel.SendEofAsync(CancellationToken);

                var (stdout, _, exitStatus) = await DrainAsync(channel, CancellationToken);
                var result                  = await client.Execute($"echo {Marker}", CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(refused?.Message,                 Does.Contain("unknown@test.open.charging.cloud"));
                    Assert.That(Encoding.UTF8.GetString(stdout),  Is.EqualTo("still here\n"), $"the connection survives the refusal.\n{daemon.Server.Output}");
                    Assert.That(exitStatus,                       Is.EqualTo(0));
                    Assert.That(result.StandardOutput,            Does.Contain(Marker));
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region (private) a real sshd that takes nothing more

        private const String SinkSubsystem      = "sink@test.open.charging.cloud";
        private const String MessagesSubsystem  = "messages@test.open.charging.cloud";

        /// <summary>
        /// One subsystem that takes whatever it is sent, and one that is the server of Hermod's message
        /// protocol as far as its WELCOME, and takes whatever comes after it. The shell of the latter stays,
        /// and with it its stdout: where that is closed, sshd says EOF, and the message connection is over.
        /// </summary>
        private static IReadOnlyDictionary<String, String> TakingSubsystems
        {
            get
            {

                const String welcome = "{\"maxMessageSize\":67108864}";

                return new Dictionary<String, String> {
                           [SinkSubsystem]      = "exec cat > /dev/null\n",
                           [MessagesSubsystem]  = $"printf '\\000\\000\\000\\{Convert.ToString(1 + welcome.Length, 8).PadLeft(3, '0')}\\002%s' '{welcome}'\ncat > /dev/null\nexit 0\n"
                       };

            }
        }

        /// <summary>
        /// Stop (<c>SIGSTOP</c>) the process of sshd that serves this connection: the connection stays up,
        /// the kernel takes what its buffers hold, and nothing is read any more - a peer that hangs, or a
        /// machine that was suspended.
        /// </summary>
        /// <returns>Its process id, for <see cref="KillAsync"/>.</returns>
        private static async Task<Int32> FreezeAsync(SSHClient Client, CancellationToken CancellationToken)
        {

            // A command's shell is a child of the very process that serves its connection.
            var pid                = Int32.Parse((await Client.Execute("echo $PPID", CancellationToken)).StandardOutput.Trim());
            var (exitCode, _, err) = await WslInterop.RunAsync(["-e", "bash", "-c", $"grep -q '^sshd' /proc/{pid}/comm && kill -STOP {pid}"], CancellationToken);

            Assert.That(exitCode, Is.Zero, $"process {pid} is no sshd, or could not be stopped: {err}");

            return pid;

        }

        /// <summary>
        /// A stopped process outlives the daemon that started it, and its connection: end it.
        /// </summary>
        private static async Task KillAsync(Int32? Pid)
        {
            if (Pid is Int32 pid)
                await WslInterop.RunAsync(["-e", "bash", "-c", $"grep -q '^sshd' /proc/{pid}/comm && kill -KILL {pid}"], CancellationToken.None);
        }

        #endregion

        #region OurClient_IsDisposedOf_ThoughRealOpenSshServerTakesNothingMore

        /// <summary>
        /// sshd stops in the middle of an upload, with the connection up: what our client still had to send
        /// gets nowhere. Disposing of the client ends nevertheless, by cutting the connection off.
        ///
        /// <para>
        /// The second case is the one that waited for ever (Hermod#591): the sends are cancelled once the
        /// client is being disposed of. Nothing is in flight then that would have to be cut off, its
        /// DISCONNECT is not sent any more either, and what the cancelled send left in the pipe was written
        /// without a limit. Cancelled before, the DISCONNECT is stuck in its place, and was cut off always.
        /// </para>
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        [TestCase(false, TestName = "OurClient_IsDisposedOf_ThoughRealOpenSshServerTakesNothingMore(sends in flight)")]
        [TestCase(true,  TestName = "OurClient_IsDisposedOf_ThoughRealOpenSshServerTakesNothingMore(sends cancelled meanwhile)")]
        public async Task OurClient_IsDisposedOf_ThoughRealOpenSshServerTakesNothingMore(Boolean Cancelled, CancellationToken CancellationToken)
        {

            // Within each channel's window of 2 MiB, and together more than the buffers of a connection hold:
            // it is the connection that is full, not a window.
            const Int32 channels  = 16;
            const Int32 size      = 1536 * 1024;

            var    daemon = await StartSshdAsync(CancellationToken, ExtraOptions: $"-o MaxSessions={channels + 4}", Subsystems: TakingSubsystems);
            var    user   = await WhoAsync(CancellationToken);
            Int32? frozen = null;

            try
            {

                var client  = await ConnectAsync(daemon, user, CancellationToken);
                var sinks   = new List<SshMuxChannel>();

                for (var i = 0; i < channels; i++)
                    sinks.Add(await client.OpenSubsystem(SinkSubsystem, CancellationToken));

                frozen      = await FreezeAsync(client, CancellationToken);

                using var cut  = new CancellationTokenSource();
                var sends      = sinks.Select(sink => sink.SendDataAsync(new Byte[size], cut.Token).AsTask()).ToArray();
                var all        = Task.WhenAll(sends);

                Assert.That(await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(3), CancellationToken)), Is.Not.SameAs(all),
                            "sshd is stopped, and yet everything got away: this tests nothing");

                var watch      = Stopwatch.StartNew();
                var disposing  = client.DisposeAsync().AsTask();

                // After the two seconds its DISCONNECT has, within the two seconds the send in flight has.
                if (Cancelled)
                    cut.CancelAfter(TimeSpan.FromSeconds(3));

                Assert.That(await Task.WhenAny(disposing, Task.Delay(TimeSpan.FromSeconds(20), CancellationToken)), Is.SameAs(disposing),
                            "disposing of the client did not end within 20 s");

                await disposing;

                TestContext.Out.WriteLine($"disposed of after {watch.Elapsed.TotalSeconds:0.0} s, {sends.Count(send => send.IsCompletedSuccessfully)} of {channels} sends had got away");

                Assert.That(await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(10), CancellationToken)), Is.SameAs(all), "a send outlived its connection");
                Assert.That(all.IsCompletedSuccessfully,                                                     Is.False,        "a send that got nowhere was reported as sent");

            }
            finally
            {
                await KillAsync(frozen);
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurMessageConnection_Closes_ThoughRealOpenSshServerTakesNothingMore

        /// <summary>
        /// A message connection over a subsystem of sshd's, which stops in the middle of a message: the
        /// CLOSE would wait behind that message. It is given up after
        /// <see cref="SshMessageClientOptions.CloseTimeout"/> without any progress, the message is reported
        /// as not sent, and the SSH connection, which is the caller's, can be disposed of (Hermod#591).
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurMessageConnection_Closes_ThoughRealOpenSshServerTakesNothingMore(CancellationToken CancellationToken)
        {

            var    daemon = await StartSshdAsync(CancellationToken, Subsystems: TakingSubsystems);
            var    user   = await WhoAsync(CancellationToken);
            Int32? frozen = null;

            try
            {

                var ssh         = await ConnectAsync(daemon, user, CancellationToken);

                var client      = new SshMessageClient(new SshMessageClientOptions {
                                      Host          = "127.0.0.1",
                                      Connection    = ct => ValueTask.FromResult(ssh),
                                      Subsystem     = MessagesSubsystem,
                                      CloseTimeout  = TimeSpan.FromSeconds(2)
                                  });

                var connection  = await client.ConnectAsync(CancellationToken);

                Assert.That(await connection.SendTextMessage("taken", CancellationToken), Is.EqualTo(SentStatus.Success), $"{connection.CloseInfo}");

                frozen          = await FreezeAsync(ssh, CancellationToken);

                // More than the channel's window of 2 MiB.
                var sending     = connection.SendBinaryMessage(new Byte[8 * 1024 * 1024], CancellationToken);

                Assert.That(await Task.WhenAny(sending, Task.Delay(TimeSpan.FromSeconds(2), CancellationToken)), Is.Not.SameAs(sending),
                            $"sshd is stopped, and yet the send ended ({(sending.IsCompletedSuccessfully ? sending.Result : sending.Status)}, {connection.CloseInfo}): this tests nothing");

                var watch       = Stopwatch.StartNew();
                var closing     = client.Close();

                Assert.That(await Task.WhenAny(closing, Task.Delay(TimeSpan.FromSeconds(20), CancellationToken)), Is.SameAs(closing),
                            "the close did not end within 20 s");

                await closing;

                TestContext.Out.WriteLine($"closed after {watch.Elapsed.TotalSeconds:0.0} s");

                Assert.That(await sending.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken), Is.EqualTo(SentStatus.FatalError));

                var disposing   = ssh.DisposeAsync().AsTask();

                Assert.That(await Task.WhenAny(disposing, Task.Delay(TimeSpan.FromSeconds(20), CancellationToken)), Is.SameAs(disposing),
                            "disposing of the SSH connection did not end within 20 s");

                await disposing;

            }
            finally
            {
                await KillAsync(frozen);
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurSftpClient_TransfersFiles_WithRealSftpServer

        /// <summary>
        /// Our SFTP <b>client</b> against OpenSSH's <c>sftp-server</c> — the mirror of the existing test
        /// where their <c>sftp</c> CLI drives our subsystem. Until now our client had only ever spoken to
        /// our own SFTP server, so nothing proved our INIT/OPEN/WRITE/READ/CLOSE sequence against the
        /// reference implementation.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurSftpClient_TransfersFiles_WithRealSftpServer(CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken, WithSftp: true);
            var user   = await WhoAsync(CancellationToken);

            var payload = RandomNumberGenerator.GetBytes(40_000);   // multi-chunk
            var remote  = $"{daemon.WslRoot}/payload.bin";

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var sftp = await client.OpenSFTPClient(CancellationToken);

                await sftp.UploadAsync(remote, payload, CancellationToken);
                var downloaded = await sftp.DownloadAsync(remote, CancellationToken);
                var listing    = await sftp.ListDirectoryAsync(daemon.WslRoot, CancellationToken);

                TestContext.Out.WriteLine($"our SFTP client listed {listing.Count} entries on OpenSSH's sftp-server");

                Assert.Multiple(() => {
                    Assert.That(downloaded, Is.EqualTo(payload),
                                $"the round-trip through OpenSSH's sftp-server must be byte-for-byte.\n{daemon.Server.Output}");
                    Assert.That(listing.Select(entry => entry.Name), Does.Contain("payload.bin"));
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurSftpClient_MakesSymlinksAndTruncates_WithRealSftpServer

        /// <summary>
        /// Our client's SYMLINK, READLINK, LSTAT and truncation through an open stream against OpenSSH's
        /// <c>sftp-server</c>, checked from the shell on its side: <c>readlink</c> shows the link was made
        /// with the arguments in OpenSSH's order, and <c>stat</c> that the file was cut to length.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurSftpClient_MakesSymlinksAndTruncates_WithRealSftpServer(CancellationToken CancellationToken)
        {

            var daemon  = await StartSshdAsync(CancellationToken, WithSftp: true);
            var user    = await WhoAsync(CancellationToken);

            var payload = RandomNumberGenerator.GetBytes(10_000);
            var data    = $"{daemon.WslRoot}/data.bin";
            var link    = $"{daemon.WslRoot}/link.bin";

            try
            {

                await using var client = await SSHClient.Connect(
                                             "127.0.0.1",
                                             IPPort.Parse(daemon.Port),
                                             new SSHClientOptions {
                                                 Username      = User_Id.Parse(user),
                                                 Credentials   = [ daemon.UserKey ],
                                                 VerifyHostKey = blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob)
                                             },
                                             CancellationToken);

                var sftp = await client.OpenSFTPClient(CancellationToken);

                await sftp.UploadAsync(data, payload, CancellationToken);
                await sftp.CreateSymbolicLinkAsync(link, "data.bin", CancellationToken);

                var readLink  = await sftp.ReadLinkAsync(link, CancellationToken);
                var lstat     = await sftp.LStatAsync(link, CancellationToken);
                var stat      = await sftp.StatAsync(link, CancellationToken);
                var through   = await sftp.DownloadAsync(link, CancellationToken);
                var realLink  = await sftp.RealPathAsync(link, CancellationToken);
                var realData  = await sftp.RealPathAsync(data, CancellationToken);
                var onTheirs  = await client.Execute($"readlink {link}", CancellationToken);

                await using (var stream = await sftp.OpenFileStreamAsync(data, SftpOpenFlags.Read | SftpOpenFlags.Write, CancellationToken))
                    await stream.SetLengthAsync(1_000, CancellationToken);

                var size = await client.Execute($"stat -c %s {data}", CancellationToken);

                await sftp.RemoveAsync(link, CancellationToken);

                var left = await client.Execute($"ls {daemon.WslRoot}", CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(onTheirs.StandardOutput.Trim(), Is.EqualTo("data.bin"), $"the link sshd made, as its shell sees it.\n{daemon.Server.Output}");
                    Assert.That(readLink,                       Is.EqualTo("data.bin"));
                    Assert.That(lstat.IsSymbolicLink,           Is.True,  "LSTAT shows the link");
                    Assert.That(stat.IsSymbolicLink,            Is.False, "STAT shows the file");
                    Assert.That(stat.Size,                      Is.EqualTo(payload.Length));
                    Assert.That(through,                        Is.EqualTo(payload), "a download through the link");
                    Assert.That(realLink,                       Is.EqualTo(realData), "REALPATH resolves the link");
                    Assert.That(size.StandardOutput.Trim(),     Is.EqualTo("1000"),  "SetLength cut the file on sshd's side");
                    Assert.That(left.StandardOutput,            Does.Contain("data.bin").And.Not.Contain("link.bin"), "REMOVE took the link, not the file");
                });

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_CompletesTransport_WithRealOpenSshServer

        /// <summary>
        /// The key-exchange matrix in the client role: our client offers exactly one method and OpenSSH
        /// must agree on it. The server-side matrix has covered these for a long time; this is the first
        /// time our <i>client</i>'s exchange-hash computation and host-key signature verification are
        /// judged by the reference implementation, one method at a time.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        [TestCase("curve25519-sha256")]
        [TestCase("ecdh-sha2-nistp256")]
        [TestCase("ecdh-sha2-nistp521")]
        // Deliberately no diffie-hellman-group14/16: OpenSSH 10.0 dropped finite-field DH from the
        // *server* defaults (it remains a client default), so those cases would be testing sshd's
        // configuration rather than our interoperability. The server-role matrix still covers them,
        // because there we are the ones offering.
        [TestCase("mlkem768x25519-sha256")]
        [TestCase("sntrup761x25519-sha512@openssh.com")]
        public async Task OurClient_CompletesTransport_WithRealOpenSshServer(String KeyExchange, CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken);

            try
            {

                // What this sshd offers, read off its own KEXINIT rather than inferred from its version:
                // the nightly runs this against releases that predate ML-KEM (anything before 9.9) and
                // strict KEX (before 9.6), and a version number is no guide to the second - Ubuntu's 8.9p1
                // offers strict KEX, backported, while the same release built from source does not.
                var offered = await ReadServerKexInitAsync(daemon, CancellationToken);

                if (!offered.KexAlgorithms.Contains(KeyExchange))
                    Assert.Ignore($"This sshd does not offer {KeyExchange}; it offers {String.Join(", ", offered.KexAlgorithms)}.");

                var strictOffered = offered.KexAlgorithms.Contains(SshAlgorithmNames.Kex.StrictKexServer);

                var pipe = await SshTcp.ConnectAsync(new IPSocket(IPv4Address.Localhost, IPPort.Parse(daemon.Port)), CancellationToken);

                using var transport = await SshTransport.ClientHandshakeAsync(
                                          pipe,
                                          VerifyHostKey: blob => blob.AsSpan().SequenceEqual(daemon.HostKeyBlob),
                                          KeyExchanges:  [ KeyExchange ],
                                          CancellationToken: CancellationToken);

                var algorithms = transport.Algorithms;

                TestContext.Out.WriteLine($"sshd agreed on {algorithms.KeyExchange} / {algorithms.CipherServerToClient} / {algorithms.HostKey}, strict KEX {(strictOffered ? "offered" : "not offered")}");

                Assert.Multiple(() => {
                    Assert.That(algorithms.KeyExchange, Is.EqualTo(KeyExchange),
                                $"our client must complete {KeyExchange} with a real sshd.\n{daemon.Server.Output}");
                    // Both ways round: with a server that offers it, the Terrapin countermeasure must be in
                    // force; with one that does not, our client must neither demand it nor apply it on its
                    // own - one side resetting its sequence numbers alone breaks the very next packet,
                    // which the completed handshake above would not have survived.
                    Assert.That(algorithms.StrictKex, Is.EqualTo(strictOffered),
                                strictOffered
                                    ? "this sshd offers strict KEX, so the Terrapin countermeasure must be in force"
                                    : "this sshd does not offer strict KEX, so neither side may apply it");
                });

                await pipe.Output.CompleteAsync();
                await pipe.Input. CompleteAsync();

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_VerifiesAnRsaHostCertificate_FromRealOpenSshServer

        /// <summary>
        /// sshd with an RSA host key and a <c>HostCertificate</c> for it, and our client asking for the
        /// certificate under one SHA-2 algorithm: the exchange must agree on it, sshd must sign with that
        /// hash, and our client - which now binds the signature to the negotiated algorithm - must accept
        /// what it signed.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        [TestCase(SshAlgorithmNames.HostKey.RsaSha2_512Cert)]
        [TestCase(SshAlgorithmNames.HostKey.RsaSha2_256Cert)]
        public async Task OurClient_VerifiesAnRsaHostCertificate_FromRealOpenSshServer(String Algorithm, CancellationToken CancellationToken)
        {

            var daemon = await StartSshdAsync(CancellationToken, HostKeyType: "rsa", WithHostCertificate: true);
            var user   = await WhoAsync(CancellationToken);

            try
            {

                var pipe = await SshTcp.ConnectAsync(new IPSocket(IPv4Address.Localhost, IPPort.Parse(daemon.Port)), CancellationToken);

                using var transport = await SshTransport.ClientHandshakeAsync(
                                          pipe,
                                          VerifyHostKey:      blob => blob.AsSpan().SequenceEqual(daemon.HostCertificateBlob),
                                          HostKeyAlgorithms:  [ Algorithm ],
                                          CancellationToken:  CancellationToken);

                var authenticated = await UserAuthentication.ClientAuthenticateAsync(transport, User_Id.Parse(user), [ daemon.UserKey ], CancellationToken: CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(transport.Algorithms.HostKey, Is.EqualTo(Algorithm), $"sshd log:\n{daemon.Server.Output}");
                    Assert.That(transport.ServerHostKey,      Is.EqualTo(daemon.HostCertificateBlob), "the certificate is the host key");
                    Assert.That(authenticated,                Is.True, $"sshd log:\n{daemon.Server.Output}");
                });

                await pipe.Output.CompleteAsync();
                await pipe.Input. CompleteAsync();

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

        #region OurClient_RejectsAWrongOpenSshHostKey

        /// <summary>
        /// Our client must fail closed against the reference implementation too — the same promise the
        /// Dropbear and TinySSH tests make, checked against the server everyone else is measured by.
        /// </summary>
        [Test]
        [CancelAfter(120000)]
        public async Task OurClient_RejectsAWrongOpenSshHostKey(CancellationToken CancellationToken)
        {

            var daemon       = await StartSshdAsync(CancellationToken);
            var user         = await WhoAsync(CancellationToken);
            var somebodyElse = SshHostKey.GenerateEd25519();

            try
            {

                Assert.That(async () => await SSHClient.Connect(
                                            "127.0.0.1",
                                            IPPort.Parse(daemon.Port),
                                            new SSHClientOptions {
                                                Username      = User_Id.Parse(user),
                                                Credentials   = [ daemon.UserKey ],
                                                VerifyHostKey = blob => blob.AsSpan().SequenceEqual(somebodyElse.PublicKeyBlob)
                                            },
                                            CancellationToken),
                            Throws.TypeOf<SshHostKeyRejectedException>(),
                            "our client must refuse a host key that is not the one it pinned");

            }
            finally
            {
                await StopAsync(daemon);
            }

        }

        #endregion

    }

}
