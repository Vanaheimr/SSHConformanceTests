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

using System.Diagnostics;
using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// What OpenSSH's own <c>sftp</c> and <c>scp</c> do on our server is in its audit, and what the audit
    /// cannot take is refused in words they understand.
    ///
    /// <para>
    /// The library's own suite shows this with our client, which asks for what our server expects to be
    /// asked. What a real client asks for on a plain <c>put</c>, <c>rename</c> or <c>rm</c> - which
    /// requests, in which order, with which extensions - only it can say, and that is what an operator
    /// finds in the log.
    /// </para>
    /// </summary>
    [TestFixture]
    [Category("Interop")]
    [Category("Interop.OpenSSH")]
    public class OpenSshSftpAuditInteropTests
    {

        #region (private) helpers

        private static String? FindOnPathOrSystem(String Tool)
        {
            foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
                foreach (var name in new[] { Tool, Tool + ".exe" })
                    try { var c = Path.Combine(dir.Trim(), name); if (File.Exists(c)) return c; } catch { }
            var system = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "OpenSSH", Tool + ".exe");
            return File.Exists(system) ? system : null;
        }

        /// <summary>
        /// A server of ours over a directory of its own, with an audit sink that can be told to fail, and
        /// the OpenSSH tools to reach it with.
        /// </summary>
        private sealed class Fixture : IAsyncDisposable
        {

            private readonly CollectingAuditSink  audit    = new ();
            private readonly SshServer            server;
            private readonly String               keyPath;

            public String                        WorkDir  { get; }
            public String                        Root     { get; }
            public Func<SshAuditEvent, Boolean>  FailOn   { get; set; } = _ => false;

            public IReadOnlyList<SshAuditEvent>  Events
                => audit.Events;

            /// <summary>
            /// What was asked for over SFTP - with a question mark - and how it ended, in order.
            /// </summary>
            public String[] Sftp
                => [ .. audit.Events.Select(auditEvent => auditEvent switch {
                            SftpRequestedEvent asked  => $"{asked.Operation} {asked.Path}{To(asked.TargetPath)}?",
                            SftpOperationEvent ended  => $"{ended.Operation} {ended.Path}{To(ended.TargetPath)}: {ended.Result}{Bytes(ended)}",
                            _                         => null
                        }).OfType<String>() ];

            private static String To(String? TargetPath)
                => TargetPath is null ? "" : $" -> {TargetPath}";

            private static String Bytes(SftpOperationEvent Ended)
                => Ended.Operation == "close" ? $", {Ended.BytesRead} read, {Ended.BytesWritten} written" : "";

            private Fixture(String WorkDir, Byte[] PublicKeyBlob)
            {

                this.WorkDir  = WorkDir;
                this.Root     = Path.Combine(WorkDir, "root");
                this.keyPath  = Path.Combine(WorkDir, "id");

                Directory.CreateDirectory(Root);

                server = new SshServer(new SshServerOptions {
                             HostKeys        = [ SshHostKey.GenerateEd25519() ],
                             Authenticator   = SshUserAuthenticator.ForAuthorizedKeys(PublicKeyBlob),
                             SftpFileSystem  = new LocalSftpFileSystem(Root),
                             AuditSink       = new DelegateAuditSink((auditEvent, ct) => FailOn(auditEvent)
                                                                                             ? throw new IOException("the disk is full")
                                                                                             : audit.WriteAsync(auditEvent, ct))
                         });

            }

            public static async Task<Fixture> StartAsync(CancellationToken CancellationToken)
            {

                if (FindOnPathOrSystem("ssh-keygen") is not String keygen)
                {
                    Assert.Ignore("No 'ssh-keygen' found.");
                    throw new UnreachableException();
                }

                var workDir = Path.Combine(Path.GetTempPath(), "hermod_sftpa_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(workDir);

                try
                {

                    await File.WriteAllTextAsync(Path.Combine(workDir, "empty_conf"), "", CancellationToken);

                    using (var process = Process.Start(new ProcessStartInfo(keygen) { ArgumentList = { "-t", "ed25519", "-f", Path.Combine(workDir, "id"), "-N", "", "-q" }, UseShellExecute = false, CreateNoWindow = true })!)
                        await process.WaitForExitAsync(CancellationToken);

                    var publicLine  = (await File.ReadAllTextAsync(Path.Combine(workDir, "id.pub"), CancellationToken)).Split(' ');
                    var fixture     = new Fixture(workDir, Convert.FromBase64String(publicLine[1]));

                    await fixture.server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

                    return fixture;

                }
                catch
                {
                    try { Directory.Delete(workDir, recursive: true); } catch { }
                    throw;
                }

            }

            /// <summary>
            /// Run <c>sftp</c> or <c>scp</c> in the work directory, so that a local file is a plain name on
            /// every system, and wait for its end.
            /// </summary>
            public async Task<(Int32 ExitCode, String Stderr)> RunAsync(String             Tool,
                                                                        CancellationToken  CancellationToken,
                                                                        params String[]    Arguments)
            {

                if (FindOnPathOrSystem(Tool) is not String path)
                {
                    Assert.Ignore($"No '{Tool}' found.");
                    throw new UnreachableException();
                }

                using var process = new Process {
                                        StartInfo = new ProcessStartInfo(path) {
                                                        WorkingDirectory        = WorkDir,
                                                        RedirectStandardInput   = true,
                                                        RedirectStandardOutput  = true,
                                                        RedirectStandardError   = true,
                                                        UseShellExecute         = false,
                                                        CreateNoWindow          = true
                                                    }
                                    };

                foreach (var argument in new[] {
                             "-F", "empty_conf", "-P", server.LocalEndPoint.Port.ToString(),
                             "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=known_hosts",
                             "-i", keyPath, "-o", "IdentitiesOnly=yes",
                             "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no",
                             "-o", "BatchMode=yes", "-o", "ConnectTimeout=10" }.Concat(Arguments))
                    process.StartInfo.ArgumentList.Add(argument);

                process.Start();
                process.StandardInput.Close();

                var stdout  = process.StandardOutput.ReadToEndAsync(CancellationToken.None);
                var stderr  = process.StandardError. ReadToEndAsync(CancellationToken.None);

                try
                {
                    await process.WaitForExitAsync(CancellationToken).WaitAsync(TimeSpan.FromSeconds(25), CancellationToken);
                }
                catch (Exception e) when (e is TimeoutException or OperationCanceledException)
                {
                    try { process.Kill(true); } catch { }
                    Assert.Fail($"{Tool} did not finish in time.\nstderr:\n{await stderr}\naudit:\n{String.Join('\n', Sftp)}");
                }

                await stdout;

                return (process.ExitCode, await stderr);

            }

            /// <summary>
            /// Run <c>sftp</c> over a batch of commands.
            /// </summary>
            public async Task<(Int32 ExitCode, String Stderr)> SftpAsync(CancellationToken CancellationToken, params String[] Commands)
            {
                await File.WriteAllTextAsync(Path.Combine(WorkDir, "batch"), String.Join('\n', Commands) + "\n", CancellationToken);
                return await RunAsync("sftp", CancellationToken, "-b", "batch", "hermoduser@127.0.0.1");
            }

            public async ValueTask DisposeAsync()
            {
                await server.DisposeAsync();
                try { Directory.Delete(WorkDir, recursive: true); } catch { }
            }

        }

        #endregion


        #region RealSftpClient_LeavesItsTrace_InTheAudit

        [Test]
        [CancelAfter(60000)]
        public async Task RealSftpClient_LeavesItsTrace_InTheAudit(CancellationToken CancellationToken)
        {

            await using var fixture = await Fixture.StartAsync(CancellationToken);

            var payload = RandomNumberGenerator.GetBytes(100_000);
            await File.WriteAllBytesAsync(Path.Combine(fixture.WorkDir, "src.bin"), payload, CancellationToken);

            var (exitCode, stderr) = await fixture.SftpAsync(CancellationToken,
                                                             "mkdir /logs",
                                                             "put src.bin /logs/a.bin",
                                                             "rename /logs/a.bin /logs/b.bin",
                                                             "get /logs/b.bin dst.bin",
                                                             "-rm /logs/nowhere",
                                                             "rm /logs/b.bin",
                                                             "rmdir /logs");

            Assert.Multiple(() => {

                Assert.That(exitCode,                                                          Is.Zero, $"sftp should succeed. stderr:\n{stderr}");
                Assert.That(File.ReadAllBytes(Path.Combine(fixture.WorkDir, "dst.bin")),       Is.EqualTo(payload));

                Assert.That(fixture.Sftp, Is.EqualTo(new[] {
                                              "mkdir /logs?",                                "mkdir /logs: Ok",
                                              "open /logs/a.bin?",                           "open /logs/a.bin: Ok",
                                              "close /logs/a.bin: Ok, 0 read, 100000 written",
                                              "posix-rename /logs/a.bin -> /logs/b.bin?",    "posix-rename /logs/a.bin -> /logs/b.bin: Ok",
                                              "open /logs/b.bin?",                           "open /logs/b.bin: Ok",
                                              "close /logs/b.bin: Ok, 100000 read, 0 written",
                                              "remove /logs/nowhere?",                       "remove /logs/nowhere: NoSuchFile",
                                              "remove /logs/b.bin?",                         "remove /logs/b.bin: Ok",
                                              "rmdir /logs?",                                "rmdir /logs: Ok"
                                          }));

            });

        }

        #endregion

        #region RealSftpClient_IsRefused_WhatCannotBeRecorded

        /// <summary>
        /// The client is told in the words it has for it, and the file is still there.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task RealSftpClient_IsRefused_WhatCannotBeRecorded(CancellationToken CancellationToken)
        {

            await using var fixture = await Fixture.StartAsync(CancellationToken);

            await File.WriteAllTextAsync(Path.Combine(fixture.Root, "kept.txt"), "kept", CancellationToken);

            fixture.FailOn = auditEvent => auditEvent is SftpRequestedEvent;

            var (exitCode, stderr) = await fixture.SftpAsync(CancellationToken, "rm /kept.txt");

            Assert.Multiple(() => {
                Assert.That(exitCode,                                                      Is.EqualTo(1), $"a batch ends with the first command that fails. stderr:\n{stderr}");
                Assert.That(stderr,                                                        Does.Contain("ermission denied").Or.Contain("not permitted"));
                Assert.That(File.Exists(Path.Combine(fixture.Root, "kept.txt")),           Is.True);
                Assert.That(fixture.Events.OfType<PolicyDeniedEvent>().Single().Target,    Is.EqualTo("/kept.txt"));
            });

        }

        #endregion

        #region RealScp_CopiesBothWays_AndIsAudited

        /// <summary>
        /// <c>scp</c> over SFTP, its default since OpenSSH 9.0 (<c>-s</c> asks an older one for it). Its exit
        /// code is the one of the <c>ssh</c> it runs, and so our server's exit-status: without one, every
        /// copy counted as failed.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task RealScp_CopiesBothWays_AndIsAudited(CancellationToken CancellationToken)
        {

            await using var fixture = await Fixture.StartAsync(CancellationToken);

            var payload = RandomNumberGenerator.GetBytes(100_000);
            await File.WriteAllBytesAsync(Path.Combine(fixture.WorkDir, "src.bin"), payload, CancellationToken);

            var upload    = await fixture.RunAsync("scp", CancellationToken, "-s", "src.bin", "hermoduser@127.0.0.1:/a.bin");
            var download  = await fixture.RunAsync("scp", CancellationToken, "-s", "hermoduser@127.0.0.1:/a.bin", "dst.bin");
            var missing   = await fixture.RunAsync("scp", CancellationToken, "-s", "hermoduser@127.0.0.1:/nowhere", "nowhere.bin");

            Assert.Multiple(() => {

                Assert.That(upload.  ExitCode,                                              Is.Zero,     upload.  Stderr);
                Assert.That(download.ExitCode,                                              Is.Zero,     download.Stderr);
                Assert.That(missing. ExitCode,                                              Is.Not.Zero, "what was not copied is not a success");
                Assert.That(File.ReadAllBytes(Path.Combine(fixture.Root,    "a.bin")),      Is.EqualTo(payload));
                Assert.That(File.ReadAllBytes(Path.Combine(fixture.WorkDir, "dst.bin")),    Is.EqualTo(payload));

                Assert.That(fixture.Sftp.Where(entry => entry.StartsWith("close ")), Is.EqualTo(new[] {
                                "close /a.bin: Ok, 0 read, 100000 written",
                                "close /a.bin: Ok, 100000 read, 0 written"
                            }));

            });

        }

        #endregion

    }

}
