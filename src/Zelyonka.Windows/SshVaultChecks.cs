using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Zelyonka.Windows;

// Invoked only by the offline interface audit in its own temporary directory.
internal static class SshVaultChecks
{
    internal static void Run(string work)
    {
        static void Expect(bool condition)
        {
            if (!condition) throw new InvalidOperationException("SSH vault check failed");
        }
        static void Reject(Action action)
        {
            try { action(); }
            catch (ClientException) { return; }
            throw new InvalidOperationException("SSH vault accepted a mismatched credential");
        }
        var vault = new SshVault(new ProfileVault(work));
        var host = new Server
        {
            Name = "Test", Address = "203.0.113.1", Login = LoginKind.Password,
            Fingerprint = "SHA256:" + new string('A', 43)
        };
        var data = new ClientState { Servers = [host] };
        var path = vault.Location(host);
        const string example = "synthetic-only-🔐-пример";
        string source = Path.Combine(work, Guid.NewGuid().ToString("N") + ".fixture");
        Directory.CreateDirectory(work);
        Expect(!vault.Has(host));
        try
        {
            byte[] encrypted = vault.Capture(host, example);
            Expect(!vault.Has(host));
            vault.Update(host, encrypted, () => { });
            Expect(vault.Has(host) && File.ReadAllBytes(path).AsSpan().IndexOf(Encoding.UTF8.GetBytes(example)) < 0);
            Expect(!JsonSerializer.Serialize(data).Contains("synthetic-only") &&
                JsonSerializer.Serialize(vault.Saved(host)) == "{}");
            Expect(vault.Read(host, File.ReadAllBytes(path)).Password == example);
            var moved = data.Copy(host);
            moved.Address = "203.0.113.2";
            Expect(vault.Read(moved, encrypted).Password == example);
            foreach (Action<Server> change in new Action<Server>[] {
                s => s.Id = Guid.NewGuid(), s => s.Fingerprint = "SHA256:" + new string('B', 43),
                s => s.Username = "another", s => s.Login = LoginKind.Key
            })
            {
                var other = data.Copy(host);
                change(other);
                Reject(() => vault.Read(other, encrypted));
            }
            Reject(() => new SshVault(new ProfileVault(Path.Combine(work, "other"))).Read(host, encrypted));
            var bad = encrypted.ToArray();
            bad[^1] ^= 1;
            Reject(() => vault.Read(host, bad));
            var replacement = vault.Capture(host, "replacement");
            Reject(() => vault.Update(host, replacement, () => throw new ClientException("aborted")));
            Expect(vault.Read(host, File.ReadAllBytes(path)).Password == example);
            vault.Update(host, replacement, () => { });
            Expect(vault.Read(host, File.ReadAllBytes(path)).Password == "replacement");
            host.Login = LoginKind.Key;
            host.KeyPath = source;
            var fixture = "synthetic-key-bytes-for-roundtrip-only"u8.ToArray();
            File.WriteAllBytes(source, fixture);
            var protectedKey = vault.Capture(host, example);
            host.KeyPath = "";
            vault.Update(host, protectedKey, () => { });
            File.Delete(source);
            Expect(File.ReadAllBytes(path).AsSpan().IndexOf(fixture) < 0);
            var (passphrase, key) = vault.Read(host, File.ReadAllBytes(path));
            try { Expect(passphrase == example && key != null && key.SequenceEqual(fixture)); }
            finally { if (key != null) CryptographicOperations.ZeroMemory(key); }
            vault.Update(host, null, () => { });
            Expect(!vault.Has(host));
        }
        finally
        {
            if (File.Exists(source)) File.Delete(source);
            if (vault.Has(host)) vault.Forget(host);
        }
    }
}
