using System.Net;
using System.Net.Sockets;
using Zelyonka.Windows;

namespace Zelyonka.Lab;

internal static class LabTests
{
    // Whitelist the diagnostic vocabulary. Never echo a URL, provider name,
    // free-form exception, or a label supplied by a subscription.
    private static string Warning(string text)
    {
        string[] known =
        [
            "Ссылка отключает проверку сертификата.", "У VLESS отсутствует защита соединения.",
            "Неподдерживаемый метод Shadowsocks.", "Неподдерживаемый транспорт Xray.",
            "Не удалось перенести особые условия проверки TLS.", "Неизвестный формат ссылки.",
            "Нужна отдельная проверка расширенных параметров транспорта.", "Неверные параметры REALITY.",
            "Неизвестный flow VLESS.", "Vision требует совместимого транспорта.",
            "Проверьте совместимость транспорта и защиты.", "Проверьте формат и обязательные поля.",
            "Подписка требует изменения доверия TLS. Импорт узла остановлен.",
            "Hysteria 2 отключает проверку сертификата TLS.", "Транспорт Hysteria 2 с obfs не поддерживается.",
            "Hysteria 2 требует закрепления сертификата.", "Hysteria 2 требует смены портов.",
            "У ссылки Hysteria 2 есть несовместимые параметры.",
            "Hysteria 2 задаёт отпечаток клиента TLS.", "У Hysteria 2 задана скорость канала.",
            "Hysteria 2 меняет параметры проверки TLS.", "У Hysteria 2 другой транспорт или режим защиты.",
            "Поддерживаются VLESS, VMess, Trojan, Shadowsocks и Hysteria 2.",
            "Повтор параметра ссылки.", "Некорректный ID узла.", "Устаревший alterId VMess."
        ];
        string? reason = known.FirstOrDefault(x => text.EndsWith(x, StringComparison.Ordinal));
        if (reason != null) return reason;
        if (text.Contains("TLS", StringComparison.Ordinal)) return "Некорректные настройки TLS.";
        if (text.Contains("XHTTP", StringComparison.OrdinalIgnoreCase)) return "Проверьте параметры XHTTP.";
        if (text.Contains("адрес", StringComparison.OrdinalIgnoreCase)) return "Недопустимый адрес узла.";
        if (text.Contains("порт", StringComparison.OrdinalIgnoreCase)) return "Проверьте порт и транспорт.";
        return "Проверьте формат и совместимость параметров в клиенте.";
    }

    internal static string Explain(Exception e) => e.GetBaseException() switch
    {
        SocketException error => "Ошибка соединения SSH · " + error.SocketErrorCode,
        _ => Feedback.Explain(e)
    };

    internal static Task<string> PublicKey(IPAddress host, CancellationToken ct) =>
        RemoteHost.ProbeAsync(new() { Address = host.ToString(), Name = "Lab" }, 14, ct);

    internal static async Task<string> SubscriptionCheck(CoreKit kit, string value, bool demo, CancellationToken ct)
    {
        var feed = new Subscription { Name = "Тест", Url = value, AutoUpdate = false };
        ImportResult nodes;
        var state = new ClientState();
        try
        {
            nodes = demo
                ? XrayImport.Parse("vless://11111111-2222-4333-8444-555555555555@example.org:443?security=tls&type=tcp#Demo")
                : await Subscriptions.FetchAsync(feed, 25, ct);
            Subscriptions.Merge(state, feed, nodes);
        }
        catch (Exception ex)
        {
            RefreshHistory.Failure(feed, false, ex);
            throw new ClientException(feed.History[0].Status switch
            {
                RefreshStatus.Denied => "Провайдер отклонил запрос.",
                RefreshStatus.Limited => "Провайдер ограничил частоту запросов.",
                RefreshStatus.Gone => "Срок действия ссылки истёк.",
                RefreshStatus.Timeout => "Истекло время загрузки.",
                RefreshStatus.Network => "Ошибка сети или сертификата HTTPS.",
                _ => "Не удалось импортировать подписку. Проверьте ссылку и формат."
            });
        }
        var profiles = state.Profiles.Where(p => p.Engine == Engine.Xray).ToList();
        const int limit = 64;
        int valid = 0, tested = 0;
        using (kit.OpenVerified(CoreKit.Xray)) { }
        foreach (var profile in profiles.Take(limit))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var config = XrayConfig.Build(profile, state.Settings, state.Rules);
                await kit.ValidateAsync(Engine.Xray, config, ct);
                valid++;
            }
            catch (ClientException) { }
            tested++;
        }
        var list = profiles.GroupBy(p => p.Protocol.ToLowerInvariant() switch
        {
            "vless" => "VLESS", "vmess" => "VMess", "trojan" => "Trojan", "shadowsocks" => "Shadowsocks",
            "hysteria" or "hysteria2" => "Hysteria", _ => "Другие"
        }).Select(g => $"{g.Key} × {g.Count()}");
        string result = $"Импортировано {profiles.Count} · {string.Join(", ", list)}\n" +
            $"Проверка ядром Xray · {valid} из {tested} успешно\n" +
            $"Пропущено при импорте · {nodes.RejectedNodes}   Предупреждений · {nodes.Warnings.Count}\n" +
            $"Наборов правил · {nodes.Proposals.Count}   Применено · 0";
        foreach (string warning in nodes.Warnings.Select(Warning).Distinct().Take(5))
            result += "\n" + warning;
        if (tested == 0 || valid != tested || tested != profiles.Count || nodes.RejectedNodes > 0)
            throw new ClientException(result + (tested < profiles.Count ? "\nЛимит стенда · 64 профиля." : ""));
        return result;
    }
}
