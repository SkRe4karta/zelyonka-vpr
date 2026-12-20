using System.Net;
using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;
using Renci.SshNet.Common;
using ConnectionInfo = Renci.SshNet.ConnectionInfo;

namespace Zelyonka.Lab;

internal static class StandKey
{
    private static string Pin(byte[] key) => "SHA256:" + Convert.ToBase64String(SHA256.HashData(key)).TrimEnd('=');

    internal static async Task Record(IPAddress address, string pin, string output, CancellationToken ct)
    {
        using var auth = new NoneAuthenticationMethod("lab");
        var info = new ConnectionInfo(address.ToString(), 22, "lab", auth) { Timeout = TimeSpan.FromSeconds(12) };
        using var client = new SshClient(info);
        string? known = null;
        client.HostKeyReceived += (_, e) =>
        {
            e.CanTrust = false;
            if (Pin(e.HostKey) == pin && e.HostKeyName is "ssh-ed25519" or "ecdsa-sha2-nistp256" or "rsa-sha2-512" or "rsa-sha2-256")
            {
                string name = e.HostKeyName.StartsWith("rsa-", StringComparison.Ordinal) ? "ssh-rsa" : e.HostKeyName;
                known = address + " " + name + " " + Convert.ToBase64String(e.HostKey) + "\n";
            }
        };
        try { await client.ConnectAsync(ct); }
        catch (Exception e) when (e is SshException or IOException) { }
        ct.ThrowIfCancellationRequested();
        if (known == null) throw new ClientException("Ключ SSH не подтверждён.");
        if (File.Exists(output) && File.ReadAllText(output) == known) return;
        using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        file.Write(Encoding.ASCII.GetBytes(known));
    }
}
