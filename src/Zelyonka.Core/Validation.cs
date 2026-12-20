using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Zelyonka.Core;

public static class Validate
{
    public static string Text(string? s, string field, int max = 128)
    {
        s = s?.Trim() ?? "";
        if (s.Length == 0 || s.Length > max || s.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format))
            throw new ClientException($"Проверьте поле «{field}» (от 1 до {max} символов).");
        return s;
    }

    public static string Host(string? raw)
    {
        var host = Text(raw, "Адрес", 255);
        if (host.StartsWith('[') && host.EndsWith(']'))
            host = host[1..^1];
        if (host.Contains('%'))
            throw new ClientException("Укажите адрес без зоны интерфейса.");
        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork && host != ip.ToString())
                throw new ClientException("Укажите полный IPv4-адрес.");
            return ip.ToString();
        }
        try
        {
            host = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(host.TrimEnd('.')).ToLowerInvariant();
        }
        catch (ArgumentException) { throw new ClientException("Некорректное доменное имя."); }
        if (host.Length > 253 || host.Split('.').Any(x => x.Length is 0 or > 63 || x.StartsWith('-') || x.EndsWith('-') ||
            x.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')) || host.All(c => char.IsDigit(c) || c == '.'))
            throw new ClientException("Укажите IP или доменное имя без схемы и порта.");
        return host;
    }

    public static int Number(string? value, string name, int min, int max) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= min && n <= max
            ? n : throw new ClientException($"{name} — целое число от {min} до {max}.");
    public static int Port(string? value) => Number(value, "Порт", 1, 65535);
    public static string Endpoint(string host, int port) =>
        Host(host) is var h && h.Contains(':') ? $"[{h}]:{Port(port.ToString())}" : $"{h}:{Port(port.ToString())}";

    public static (string Host, int Port) ParseEndpoint(string value)
    {
        int i = value.LastIndexOf(':');
        if (i < 1 || (value[..i].Contains(':') && !value[..i].EndsWith(']')))
            throw new ClientException("Укажите адрес и порт. IPv6 заключите в квадратные скобки.");
        return (Host(value[..i]), Port(value[(i + 1)..]));
    }
    public static string[] List(string raw) => raw.Split([',', '\n', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    public static string[] Dns(string raw)
    {
        var ips = List(raw).Select(x => IPAddress.TryParse(x, out var ip) && !x.Contains('%') && Host(x) == ip.ToString() ?
            ip.ToString() : throw new ClientException("Введите DNS в виде IP-адресов через запятую.")).Distinct().ToArray();
        if (ips.Length is 0 or > 8)
            throw new ClientException("Выберите от одного до восьми DNS-серверов.");
        return ips;
    }

    public static string Decode64(string raw, int limit = 2_097_152)
    {
        try
        {
            string s = string.Concat(raw.Where(c => !char.IsWhiteSpace(c))).Replace('-', '+').Replace('_', '/');
            var data = Convert.FromBase64String(s.PadRight((s.Length + 3) / 4 * 4, '='));
            if (data.Length > limit)
                throw new ClientException("Данные превышают допустимый размер.");
            return new UTF8Encoding(false, true).GetString(data);
        }
        catch (Exception ex) when (ex is FormatException or DecoderFallbackException)
        {
            throw new ClientException("Не удалось прочитать Base64 в UTF-8.");
        }
    }

    public static string Key32(string raw)
    {
        Span<byte> bytes = stackalloc byte[32];
        if (raw.Length != 44 || !Convert.TryFromBase64String(raw, bytes, out int n) || n != 32 || !bytes.ContainsAnyExcept((byte)0))
            throw new ClientException("Проверьте формат 32-байтного ключа.");
        return raw;
    }
}
