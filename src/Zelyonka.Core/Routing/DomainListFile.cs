using System.Text;

namespace Zelyonka.Core;

public static class DomainListFile
{
    private const int Limit = 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static List<string> Read(Stream stream)
    {
        if (stream.CanSeek && stream.Length > Limit)
            throw new ClientException("Список доменов больше 1 МБ.");
        var buffer = new byte[Limit + 1];
        int length = stream.ReadAtLeast(buffer, buffer.Length, false);
        if (length > Limit) throw new ClientException("Список доменов больше 1 МБ.");
        string text;
        try { text = Utf8.GetString(buffer, 0, length).TrimStart('\uFEFF'); }
        catch (DecoderFallbackException) { throw new ClientException("Сохраните список в кодировке UTF-8."); }
        var entries = new List<string>();
        int lineNo = 0;
        foreach (string raw in text.Split('\n'))
        {
            lineNo++;
            var line = raw.Split('#', 2)[0].Trim();
            if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal)) continue;
            try
            {
                if (line.StartsWith("domain:", StringComparison.OrdinalIgnoreCase)) line = line[7..];
                entries.AddRange(RoutingPolicy.NormalizeList(Validate.List(line), false));
            }
            catch (ClientException) { throw new ClientException($"Проверьте доменное имя в строке {lineNo}."); }
        }
        var result = RoutingPolicy.NormalizeList(entries, false);
        if (result.Count == 0) throw new ClientException("В файле нет доменов.");
        return result;
    }

    public static byte[] Export(IEnumerable<string> source)
    {
        var list = RoutingPolicy.NormalizeList(source, false);
        if (list.Count == 0) throw new ClientException("Список доменов пуст.");
        return Utf8.GetBytes(string.Join("\r\n", list) + "\r\n");
    }
}
