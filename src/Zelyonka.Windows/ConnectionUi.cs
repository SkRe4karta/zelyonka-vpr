using System.Net.NetworkInformation;
using Forms = System.Windows.Forms;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private TextBlock? counters;
    private void Power(int index, Profile? p)
    {
        if (p == null)
        {
            AddProfile(index);
            return;
        }
        if (demo)
        {
            CheckProfile(p);
            return;
        }
        if (session.Busy)
        {
            if (p.Id != session.ProfileId)
            {
                JumpToActive();
                Toast("Остановите текущее подключение перед сменой профиля.");
            }
            else
                Disconnect();
            return;
        }
        if (p.PendingInstall || p.PendingMeeting != null)
        {
            Toast("Откройте настройки профиля и проверьте статус службы на VPS.", true);
            return;
        }
        var copy = Data.Copy(p);
        var settings = Data.Copy(Pref);
        if (p.Access != AccessMode.LocalProxy || !settings.ProxyAuthentication)
            settings.ProxyPassword = "";
        var policy = Data.Copy(Data.Policy(p));
        string coverage = p.Access switch
        {
            AccessMode.Adapter => "Windows запросит права для адаптера, маршрутов и DNS. Изменения действуют на весь компьютер, включая другие сеансы. Возможны перерывы в работе сети и удалённого доступа.",
            AccessMode.SystemProxy => $"Windows будет использовать прокси 127.0.0.1:{settings.LocalPort}. Только для приложений с поддержкой системного прокси.",
            _ => $"Для доступа через прокси настройте приложение на 127.0.0.1:{settings.LocalPort}. Остальная система выходит напрямую."
        };
        bool protectedAdapter = p.Access == AccessMode.Adapter && policy.OnFailure != FailPolicy.Off;
        if (p.Access != AccessMode.Adapter)
            coverage += p.Access == AccessMode.LocalProxy && settings.ProxyAuthentication ?
                " Включён вход по логину и паролю." : " Порт доступен всем локальным процессам без пароля.";
        if (p.Engine != Engine.OlcRtc && (p.Tab == 1 || !System.Net.IPAddress.TryParse(p.Host, out _)))
            coverage += " Доменные имена самих серверов Windows разрешит до запуска туннеля.";
        var directCount = policy.Effective().Count(r => r.Action == PathChoice.Direct);
        string fail = protectedAdapter ? Protection[(int)policy.OnFailure] + ". При остановке ядра блокировка сохраняется, пока работает помощник. Для снятия нажмите «Отключить»." :
            "Общесистемная защита при обрыве выключена.";
        if (settings.AllowLan)
            fail += " Разрешён доступ к локальной сети.";
        if (p.Managed && p.ServiceLastChecked.HasValue && !p.ServiceRunning)
            fail += " При последней проверке служба VPS была остановлена. Запуск доступен в профиле.";
        if (RoutePreview.CoverageWarning(p, settings) is { } warning)
            fail += "\n" + warning;
        string rules = Modes[(int)policy.Mode] + ". Прямых правил — " + directCount + ".";
        string validation = ExitCheck.NeedsProbe(p)
            ? "До включения защиты сеть работает как обычно. При подключении и восстановлении клиент проверит HTTPS через Телемост по адресу 1.1.1.1 (Cloudflare). Без ответа подключение не запустится."
            : "Статус показывает работу ядра. Доступ в интернет и внешний IP автоматически не проверяются.";
        if (protectedAdapter && GuestChannel.UseRecoveryDns(p, settings))
            validation += " При восстановлении гость разрешает служебные имена Яндекса через DNS over HTTPS на 1.1.1.1.";
        var text = Friendly(p) + " · " + p.TypeLabel + "\n\n" + coverage + "\n\n" + rules + "\n" + fail + "\n\n" + validation;
        Confirm("Запустить подключение?", text, "Запустить", () =>
        {
            if (Previewing)
                throw new ClientException("Сетевые функции в просмотре отключены.");
            var bridge = p.Engine == Engine.OlcRtc ? LocalBridge.Ephemeral(settings.LocalPort == 19117 ? 19118 : 19117) : null;
            _ = XrayConfig.Build(copy, settings, policy, bridge, kit.Location(CoreKit.MeetingFile(copy)));
            session.Start(copy, settings, policy, GuestChannel.Resolve(Data, copy));
        });
    }
    private void Disconnect()
    {
        session.Stop();
    }
    private void SessionChanged()
    {
        if (lifetime.IsCancellationRequested)
            return;
        var state = session.Status;
        var status = state.Caption;
        Log(status + (state.Error != null ? " · " + state.Error : ""));
        if (pages.Count == 0 && tab < 3)
            RenderBody();
        if (tray != null)
            tray.Text = "zelyonka vpr · " + status;
        if (state.Stage == ConnectionStage.Running && Pref.MinimizeOnConnect)
            WindowState = WindowState.Minimized;
        if (state.Error is { } problem)
        {
            Toast(problem, true);
            if (Pref.ShowNotifications && tray != null)
                tray.ShowBalloonTip(4000, "zelyonka vpr", problem, Forms.ToolTipIcon.Warning);
        }
        if (state.Stage == ConnectionStage.Failed && !IsVisible)
            Reveal();
    }
    private void Tick()
    {
        MaybeUpdate();
        var state = session.Status;
        if (state.Stage != ConnectionStage.Running || state.Since is not { } since || counters == null || !counters.IsVisible)
            return;
        var elapsed = DateTimeOffset.UtcNow - since;
        if (elapsed < TimeSpan.Zero)
            elapsed = TimeSpan.Zero;
        string time = $"{(int)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}";
        string text = time;
        try
        {
            if (state.Access == AccessMode.Adapter && Data.Profiles.FirstOrDefault(x => x.Id == state.ProfileId) is { } p)
            {
                if (TransportHost.FindAdapter(p.TunnelName)?.GetIPStatistics() is { } stats)
                    text += "   ↓ " + SizeText(stats.BytesReceived) + "   ↑ " + SizeText(stats.BytesSent);
            }
            else
                text += "  ·  127.0.0.1:" + state.Port;
        }
        catch (NetworkInformationException) { }
        counters.Text = text;
    }
    private static string SizeText(long n) => n switch
    {
        < 1024 => n + " Б",
        < 1048576 => (n / 1024d).ToString("F1") + " КБ",
        < 1073741824 => (n / 1048576d).ToString("F1") + " МБ",
        _ => (n / 1073741824d).ToString("F2") + " ГБ"
    };
}
