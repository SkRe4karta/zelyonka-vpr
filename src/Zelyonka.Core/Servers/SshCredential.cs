namespace Zelyonka.Core;

// Never attach this object to Server, ClientState or the VPN broker request.
// Each SSH connection asks for a fresh buffer and erases it after parsing.
public sealed class SshCredential(Func<Server, (string Password, byte[]? PrivateKey)> resolve)
{
    internal (string Password, byte[]? PrivateKey) Open(Server server) => resolve(server);

    // Existing single-use callers can still use a password or a passphrase
    // alongside the explicitly selected local key file.
    public static implicit operator SshCredential(string secret) => new(_ => (secret, null));
}
