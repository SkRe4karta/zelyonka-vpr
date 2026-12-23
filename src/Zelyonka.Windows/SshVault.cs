using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Zelyonka.Windows;

// Separate from state.vprdata, its previous version, exports and the broker.
// The user's key file is never edited. Remembering a key stores a protected
// copy, so changing or removing the source file cannot change the SSH identity.
internal sealed class SshVault(ProfileVault store)
{
    private const int MaxKey = 1024 * 1024;
    private const int MaxSecret = 16384;
    private const int MaxBlob = MaxKey + MaxSecret + 16384;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal string Location(Server host) => Path.Combine(Path.GetDirectoryName(store.Location)!,
        "ssh-" + host.Id.ToString("N") + ".dpapi");

    internal bool Has(Server host) => File.Exists(Location(host));

    private byte[] Binding(Server host)
    {
        if (host.Id == Guid.Empty || host.Username.Length == 0 || !Enum.IsDefined(host.Login) ||
            !host.Fingerprint.StartsWith("SHA256:", StringComparison.Ordinal) || host.Fingerprint.Length != 50)
            throw new ClientException("Сначала сверьте отпечаток ключа хоста.");
        // An address change is permitted after checking the very same host
        // key. A different user, host key, login method or vault is not.
        return SHA256.HashData(Utf8.GetBytes(string.Join('\0', "zelenoglasska/ssh/v1",
            Path.GetFullPath(store.Location).ToUpperInvariant(), host.Id.ToString("N"), host.Username,
            host.Login.ToString(), host.Fingerprint)));
    }

    internal byte[] Capture(Server host, string password)
    {
        RemoteHost.ValidateServer(host);
        var binding = Binding(host);
        int length = Utf8.GetByteCount(password);
        if (length > MaxSecret || host.Login == LoginKind.Password && length == 0)
            throw new ClientException("Проверьте пароль SSH.");
        if (host.Login == LoginKind.Key &&
            (File.GetAttributes(host.KeyPath) & FileAttributes.ReparsePoint) != 0)
            throw new ClientException("Выберите локальный файл закрытого ключа SSH.");
        using var key = host.Login == LoginKind.Key ? File.OpenRead(host.KeyPath) : null;
        if (key is { Length: 0 or > MaxKey })
            throw new ClientException("Выберите локальный файл закрытого ключа SSH размером до 1 МБ.");
        var plain = new byte[4 + length + (int)(key?.Length ?? 0)];
        try
        {
            BinaryPrimitives.WriteInt32LittleEndian(plain, length);
            Utf8.GetBytes(password, plain.AsSpan(4, length));
            key?.ReadExactly(plain.AsSpan(4 + length));
            return ProtectedData.Protect(plain, binding, DataProtectionScope.CurrentUser);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static ClientException Missing() =>
        new("Не удалось открыть сохранённые данные SSH. Замените их в профиле VPS.");

    internal (string Password, byte[]? PrivateKey) Read(Server host, byte[] encrypted)
    {
        if (encrypted.Length is 0 or > MaxBlob) throw Missing();
        byte[] plain;
        try { plain = ProtectedData.Unprotect(encrypted, Binding(host), DataProtectionScope.CurrentUser); }
        catch (CryptographicException) { throw Missing(); }
        try
        {
            if (plain.Length < 4) throw Missing();
            int count = BinaryPrimitives.ReadInt32LittleEndian(plain);
            if (count is < 0 or > MaxSecret || count > plain.Length - 4) throw Missing();
            var key = plain.AsSpan(4 + count);
            if (host.Login == LoginKind.Password ? count == 0 || !key.IsEmpty : key.Length is 0 or > MaxKey)
                throw Missing();
            return (Utf8.GetString(plain, 4, count), key.IsEmpty ? null : key.ToArray());
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private byte[] Load(Server host)
    {
        string path = Location(host);
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw Missing();
        using var file = File.OpenRead(path);
        if (file.Length is 0 or > MaxBlob) throw Missing();
        var encrypted = new byte[file.Length];
        file.ReadExactly(encrypted);
        return encrypted;
    }

    internal SshCredential ForSession(byte[] encrypted) => new(host => Read(host, encrypted));
    internal SshCredential Saved(Server host) => ForSession(Load(host));

    // Saving follows successful authentication. If the profile commit fails,
    // put back the previous encrypted bytes without asking for the old secret.
    internal void Update(Server host, byte[]? encrypted, Action commit)
    {
        var path = Location(host);
        byte[]? previous = Has(host) ? Load(host) : null;
        if (encrypted != null)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            ProfileVault.Atomic(path, encrypted);
        }
        else if (previous != null) File.Delete(path);
        try { commit(); }
        catch
        {
            if (previous != null) ProfileVault.Atomic(path, previous);
            else if (encrypted != null) File.Delete(path);
            throw;
        }
    }

    internal void Forget(Server host) => File.Delete(Location(host));
}
