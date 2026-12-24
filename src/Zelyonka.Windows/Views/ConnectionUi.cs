using System.Net.NetworkInformation;
using Forms = System.Windows.Forms;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private TextBlock? counters, receiveRate, sendRate;
    private TraySample? lastSample;
    private DateTimeOffset? sampleSession;

    // Read only the interface owned by this connection. The tray and dashboard
    // use independent sample intervals and share the same reset/rollover rules.
    private static TraySample? ReadAdapterSample(Profile profile)
    {
        try
        {
            var network = TransportHost.FindAdapter(profile.TunnelName);
            if (network?.OperationalStatus == OperationalStatus.Up)
            {
                var bytes = network.GetIPStatistics();
                return new(network.Id, Environment.TickCount64, bytes.BytesReceived, bytes.BytesSent);
            }
        }
        catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException or InvalidOperationException) { }
        return null;
    }

    private void Power(int index, Profile? p)
    {
        if (stoppingForExit || exiting) return;
        if (p == null)
        {
            AddProfile(index);
            return;
        }
        if (!VisibleProfile(p)) return;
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
        var request = SessionRequest.Capture(Data, p);
        var settings = request.Settings;
        var policy = request.Rules;
        string coverage = p.Access switch
        {
            AccessMode.Adapter => "Windows запросит права для адаптера, маршрутов и DNS. Изменения действуют на весь компьютер, включая другие сеансы. Возможны перерывы в работе сети и удалённого доступа.",
            AccessMode.SystemProxy => $"Windows будет использовать прокси 127.0.0.1:{settings.LocalPort}. Только для приложений с поддержкой системного прокси.",
            _ => $"Для доступа через прокси настройте приложение на 127.0.0.1:{settings.LocalPort}. Остальная система выходит напрямую."
        };
        bool protectedAdapter = p.Access == AccessMode.Adapter && policy.OnFailure != FailPolicy.Off;
        if (p.Engine != Engine.OlcRtc)
        {
            coverage = ConnectionLabel(p) + ". " + coverage;
            if (p.WireTcpFallback)
                coverage += " Совместимость с Chrome временно блокирует UDP/443 для приложений.";
        }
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
        string rules = (policy.HasLists ? policy.ListSummary : Modes[(int)policy.Mode]) + ". Прямых правил — " + directCount + ".";
        string validation = ExitCheck.NeedsProbe(p)
            ? "До включения защиты сеть работает как обычно. При подключении и восстановлении клиент проверит HTTPS через Телемост по адресу 1.1.1.1 (Cloudflare). Без ответа подключение не запустится."
            : "Статус показывает работу ядра. Доступ в интернет и внешний IP автоматически не проверяются.";
        if (ExitCheck.NeedsTunnelProbe(p, policy))
            validation += " После запуска адаптера клиент повторит проверку и сверит внешний IPv4.";
        if (protectedAdapter && GuestChannel.UseRecoveryDns(p, settings))
            validation += " При восстановлении гость разрешает служебные имена Яндекса через DNS over HTTPS на 1.1.1.1.";
        void StartConnection(bool remember)
        {
            if (Previewing)
                throw new ClientException("Сетевые функции в просмотре отключены.");
            request.ValidateConfiguration(kit);
            if (remember) Commit(s => s.Settings.SkipConnectPrompt = true);
            session.Start(request);
            if (Pref.SkipConnectPrompt) Toast(ConnectionLabel(p) + "  ·  " + rules);
        }
        if (Pref.SkipConnectPrompt)
        {
            Safe(() => StartConnection(false));
            return;
        }
        var skip = Switch("Больше не спрашивать при подключении", false);
        var details = Detail(coverage + "\n\n" + fail + (ExitCheck.NeedsProbe(p) ? "" : "\n\n" + validation));
        details.ShowIf(false);
        var more = Btn(Txt("Подробности подключения", 13, "Accent", true),
            () => details.ShowIf(details.Visibility != Visibility.Visible), "bare");
        PopUp(V(Txt("Запустить подключение?", 18, "Ink", true), Gap(9),
            Txt(Friendly(p) + "  ·  " + p.TypeLabel, 14, "Ink", true, true), Gap(5), Detail(rules),
            Gap(6), Detail(p.Access == AccessMode.Adapter ?
                "Windows запросит права на изменение маршрутов и DNS для всего компьютера. Возможны перерывы связи." : coverage),
            ExitCheck.NeedsProbe(p) ? Detail(validation).MarginOf(0, 7, 0, 0) : null,
            more, details, Gap(11), skip, Gap(16), Pair(ActionButton("Отмена", Dismiss, style: "soft"),
                ActionButton("Запустить", () => { Dismiss(); Safe(() => StartConnection(skip.IsChecked == true)); }))));
    }
    private void Disconnect()
    {
        session.Stop();
    }
    private Button? sessionNotice;
    private (string Title, string Detail)? sessionProblem;
    internal static string? SessionNoticeTitle(SessionStatus state) => state.Stage switch
    {
        ConnectionStage.Failed => "Ошибка подключения",
        ConnectionStage.Repair when state.Error != null => "Проблема соединения",
        _ => null
    };

    private void UpdateSessionNotice()
    {
        if (sessionNotice == null) return;
        sessionNotice.ShowIf(sessionProblem != null);
        if (sessionProblem is { } problem)
            sessionNotice.Tip(problem.Title + " · Подробнее");
    }

    // Keep an actionable error in the header across navigation and theme changes,
    // even when startup is hidden and the user disabled desktop notifications.
    internal void ReportConnectionProblem(string? title, string? detail)
    {
        sessionProblem = title == null ? null : (title, detail ?? title);
        UpdateSessionNotice();
        if (sessionProblem is not { } problem) return;
        if (IsVisible) Toast(problem.Detail, true);
        if (tray == null) return;
        tray.Text = Title + " · " + problem.Title;
        if (Pref.ShowNotifications)
            tray.ShowBalloonTip(4000, Title, problem.Title + ". Подробности в окне приложения.", Forms.ToolTipIcon.Warning);
    }

    internal void ShowSessionProblem()
    {
        if (sessionProblem is not { } problem) return;
        PopUp(V(Heading(problem.Title, 19), Gap(12), Detail(problem.Detail), Gap(18),
            ActionButton("Закрыть", Dismiss, style: "soft")));
    }
    private void SessionChanged()
    {
        if (lifetime.IsCancellationRequested)
            return;
        SchedulePulse();
        var state = session.Status;
        var issue = SessionNoticeTitle(state);
        var status = issue ?? state.Caption;
        // Keep the readable failure in the current session, not in the activity history.
        Log(status + (state.FilterError == null ? "" : $" · WFP 0x{state.FilterError.Code:X8}"));
        if (pages.Count == 0 && tab < 3)
            RenderBody();
        ReportConnectionProblem(issue, state.Error);
        if (tray != null && issue == null)
            tray.Text = Title + " · " + status;
        if (state.Stage == ConnectionStage.Running && Pref.MinimizeOnConnect)
            WindowState = WindowState.Minimized;
    }
    // The flyout runs its own timer only while open. No adapter sampling or
    // per-second polling is needed when the dashboard cannot be seen.
    private void SchedulePulse()
    {
        bool live = counters != null && IsVisible && WindowState != WindowState.Minimized &&
            session.Status.Stage == ConnectionStage.Running;
        int seconds = live ? 1 : Data.Subscriptions.Any(source => source.AutoUpdate) ? 15 : 60;
        var interval = TimeSpan.FromSeconds(seconds);
        if (pulse.Interval != interval) pulse.Interval = interval;
    }

    private void Tick()
    {
        SchedulePulse();
        RemoveExpiredProbes(Environment.TickCount64);
        MaybeUpdate();
        MaybeCheckRelease();
        var state = session.Status;
        if (!IsVisible || WindowState == WindowState.Minimized || state.Stage != ConnectionStage.Running ||
            state.Since is not { } since || counters == null || !counters.IsVisible)
            return;
        var elapsed = DateTimeOffset.UtcNow - since;
        if (elapsed < TimeSpan.Zero)
            elapsed = TimeSpan.Zero;
        string time = $"{(int)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}";
        counters.Text = time;
        if (state.Access != AccessMode.Adapter || receiveRate == null || sendRate == null ||
            session.RunningRequest?.Profile is not { } profile || profile.Id != state.ProfileId) return;
        var sample = ReadAdapterSample(profile);
        var rate = sample?.Rate(sampleSession == since ? lastSample : null);
        sampleSession = since;
        lastSample = sample;
        receiveRate.Text = rate == null ? "—" : SizeText(rate.Value.Down) + "/с";
        sendRate.Text = rate == null ? "—" : SizeText(rate.Value.Up) + "/с";
        receiveRate.ToolTip = sample == null ? "Нет данных" : "Получено · " + SizeText(sample.Received);
        sendRate.ToolTip = sample == null ? "Нет данных" : "Отправлено · " + SizeText(sample.Sent);
    }
    private static string SizeText(long n) => n switch
    {
        < 1024 => n + " Б",
        < 1048576 => (n / 1024d).ToString("F1") + " КБ",
        < 1073741824 => (n / 1048576d).ToString("F1") + " МБ",
        _ => (n / 1073741824d).ToString("F2") + " ГБ"
    };
}
