using System.Diagnostics;
using System.Formats.Tar;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    // Tests consume both outputs of the real installer, but never start a system service.
    static void CheckWirePair(CoreKit kit, string verifier)
    {
        foreach (var (awg, awg20, title) in new[]
            {
                (false, false, "WireGuard"),
                (true, false, "AmneziaWG 3.1"),
                (true, true, "AmneziaWG 2.0 format on 3.1")
            })
            foreach (bool psk in new[] { true, false })
                Check($"In-memory {title} two-way packet transport, PSK={psk}", () =>
                {
                    var engine = awg ? Engine.AmneziaWG : Engine.WireGuard;
                    var plan = ProvisionPlan.Prepare(new Server { Address = "203.0.113.1", Name = "Test VPS" },
                        new DeployChoice { Engine = engine, Awg20 = awg20, Name = "Synthetic service", UsePsk = psk, Keepalive = psk ? 25 : 0 });
                    var config = JsonNode.Parse(XrayConfig.Build(plan.Profile, new(), new()))!;
                    var client = config["outbounds"]!.AsArray().Single(n => n!["tag"]!.ToString() == "vpn")!["settings"];
                    var bytes = plan.Package(kit, new HostReport());
                    try
                    {
                        string? server = null;
                        using (var reader = new TarReader(new MemoryStream(bytes)))
                        {
                            while (reader.GetNextEntry() is { } file)
                            {
                                if (file.Name != "config")
                                    continue;
                                using var data = new StreamReader(file.DataStream!, Encoding.UTF8);
                                server = data.ReadToEnd();
                                break;
                            }
                        }
                        Expect(server != null);
                        if (awg20)
                        {
                            var settings = WireConfig.Parse(plan.Profile.Payload).AmneziaOptions();
                            var common = server!.Split('\n').Where(line => line.Length > 0 &&
                                line.Split('=', 2)[0] is not ("private_key" or "listen_port" or "public_key" or "preshared_key" or "allowed_ip"));
                            Expect(common.SequenceEqual(settings));
                            Expect(client!["amnezia"]!.AsArray().Select(s => s!.GetValue<string>()).SequenceEqual(settings));
                        }
                        var input = JsonSerializer.SerializeToUtf8Bytes(new
                        {
                            Awg = awg,
                            Server = server,
                            Client = client
                        });
                        try
                        {
                            using var proc = Process.Start(new ProcessStartInfo(verifier)
                            {
                                CreateNoWindow = true,
                                UseShellExecute = false,
                                RedirectStandardInput = true,
                                RedirectStandardOutput = true,
                                RedirectStandardError = true
                            })!;
                            _ = proc.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
                            _ = proc.StandardError.BaseStream.CopyToAsync(Stream.Null);
                            proc.StandardInput.BaseStream.Write(input);
                            proc.StandardInput.Close();
                            if (!proc.WaitForExit(20000))
                            {
                                proc.Kill();
                                throw new TimeoutException();
                            }
                            if (proc.ExitCode != 0)
                                throw new ClientException("In-memory test stage " + proc.ExitCode);
                        }
                        finally { CryptographicOperations.ZeroMemory(input); }
                    }
                    finally { CryptographicOperations.ZeroMemory(bytes); }
                });
    }
}
