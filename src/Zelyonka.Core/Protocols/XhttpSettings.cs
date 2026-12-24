using System.Globalization;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public static partial class XrayImport
{
    // The core replaces the outer settings with "extra" except for the three
    // endpoint fields. Expand that shape before revalidating and storing it.
    private static void ReadXhttp(JsonObject source, JsonObject target)
    {
        if (Str(source, "mode") is not ("" or "auto" or "packet-up" or "stream-up" or "stream-one"))
            throw new ClientException("Неподдерживаемый режим XHTTP.");

        var outer = new[] { "host", "path", "mode", "extra" };
        if (source["extra"] != null)
        {
            if (source.Any(k => !outer.Contains(k.Key) && k.Value is not null))
                throw new ClientException("Параметры XHTTP заданы и снаружи, и в extra.");
            source = Map(source, "extra");
        }
        else
        {
            source = new JsonObject(source.Where(k => !outer.Contains(k.Key))
                .Select(k => KeyValuePair.Create(k.Key, k.Value?.DeepClone())));
        }

        Only(source, "headers", "noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes",
            "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "xmux");
        if (Map(source, "headers").Count != 0)
            throw new ClientException("Для XHTTP с дополнительными заголовками нужна отдельная проверка.");
        foreach (var name in new[] { "noGRPCHeader", "noSSEHeader" })
        {
            if (source[name] == null)
                continue;
            if (source[name] is not JsonValue v || !v.TryGetValue<bool>(out var value))
                throw new ClientException("Проверьте флаги XHTTP.");
            target[name] = value;
        }

        Bound(source, target, "scMaxEachPostBytes", 16 * 1024 * 1024);
        Bound(source, target, "scMinPostsIntervalMs", 60_000);
        Bound(source, target, "scMaxBufferedPosts", 256, false);
        Bound(source, target, "scStreamUpServerSecs", 86_400);
        if (source["xmux"] == null)
            return;

        var mux = Map(source, "xmux");
        Only(mux, "maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod");
        var limits = new JsonObject();
        int concurrency = Bound(mux, limits, "maxConcurrency", 256);
        int connections = Bound(mux, limits, "maxConnections", 64);
        if (concurrency > 0 && connections > 0)
            throw new ClientException("В XMUX выберите либо число подключений, либо параллелизм.");
        Bound(mux, limits, "cMaxReuseTimes", 1_000_000);
        Bound(mux, limits, "hMaxRequestTimes", 1_000_000);
        Bound(mux, limits, "hMaxReusableSecs", 604_800);
        Bound(mux, limits, "hKeepAlivePeriod", 86_400, false);
        if (limits.Count != 0)
            target["xmux"] = limits;
    }

    private static int Bound(JsonObject source, JsonObject dest, string name, int maximum, bool range = true)
    {
        if (source[name] == null)
            return 0;
        var error = new ClientException($"Проверьте числовой параметр XHTTP {name}. Максимум — {maximum}.");
        if (source[name] is not JsonValue v)
            throw error;
        var parts = v.ToString().Split('-', 2);
        int Number(string s)
        {
            if (s.Length > 10 || !int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n > maximum)
                throw error;
            return n;
        }
        int low = Number(parts[0]);
        if (parts.Length == 1)
        {
            dest[name] = low;
            return low;
        }
        int high = Number(parts[1]);
        if (!range || high < low || low == 0 && high != 0)
            throw error;
        dest[name] = low == high ? JsonValue.Create(low) : JsonValue.Create($"{low}-{high}");
        return high;
    }
}
