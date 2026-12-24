using System.Formats.Tar;
using System.Security.Cryptography;
using System.Text;

namespace Zelyonka.Core;

// One archive per SSH operation. The caller clears the returned array after
// upload. Dispose also clears individual configuration buffers on failure.
internal sealed class DeployArchive : IDisposable
{
    private readonly List<(string Name, Stream Data, byte[]? Text)> entries = [];

    internal void AddText(string name, string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text.Replace("\r\n", "\n"));
        entries.Add((name, new MemoryStream(bytes, writable: false), bytes));
    }

    internal void AddImage(CoreKit kit, string file) =>
        entries.Add(("engine", kit.OpenVerified(file), null));

    internal byte[] Build()
    {
        // Ustar uses one header and padded data per regular file, followed
        // by two zero blocks. Avoid growing and copying the entire Linux image.
        const int block = 512;
        long blocks = 2 + entries.Sum(e => 1 + (e.Data.Length + block - 1) / block);
        var payload = new byte[checked((int)(blocks * block))];
        try
        {
            using var output = new MemoryStream(payload);
            output.SetLength(0);
            using (var tar = new TarWriter(output, TarEntryFormat.Ustar, leaveOpen: true))
            {
                foreach (var (name, data, _) in entries)
                {
                    data.Position = 0;
                    tar.WriteEntry(new UstarTarEntry(TarEntryType.RegularFile, name) { DataStream = data });
                }
            }
            if (output.Length != payload.Length)
                throw new InvalidDataException("Неверная длина архива установки.");
            return payload;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(payload);
            throw;
        }
    }

    public void Dispose()
    {
        foreach (var (_, data, text) in entries)
        {
            if (text != null) CryptographicOperations.ZeroMemory(text);
            data.Dispose();
        }
    }
}
