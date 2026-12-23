namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static string ConnectionLabel(Profile p) => p.Access switch
    {
        AccessMode.SystemProxy => "Прокси Windows",
        AccessMode.LocalProxy => "Локальный SOCKS5 + HTTP",
        _ => p.Driver switch
        {
            TunDriver.SingBox => "sing-box TUN",
            TunDriver.Tun2Proxy => "tun2proxy",
            _ => "Xray TUN"
        }
    };

    private void PickTunnel(Profile source)
    {
        if (source.Engine == Engine.OlcRtc) return;
        var draft = Data.Copy(source);
        var proxy = V();
        var tunnel = V();
        var local = Switch("Использовать локальный DNS", draft.LocalResolver);
        var fallback = Switch("Совместимость с Chrome", draft.WireWebCompatibility);
        var rules = Data.Policy(source);
        var hint = Detail("");
        var dnsHint = Detail("");
        var network = V(local, Gap(4), dnsHint);
        if (source.Tab == 1)
            network.AddViews(Gap(12), fallback, Gap(4),
                Detail("Блокирует UDP/443 для приложений, чтобы браузеры перешли на HTTPS по TCP. Остальные UDP-порты остаются доступны."));
        void Apply()
        {
            if (local.IsEnabled) draft.LocalResolver = local.IsChecked == true;
            if (source.Tab == 1) draft.WireWebCompatibility = fallback.IsChecked == true;
            AlternateTun.Check(draft, Pref, rules);
            if (draft.Access == AccessMode.Adapter) DnsPlan.Check(draft, Pref);
            Commit(state =>
            {
                var target = state.Profiles.Single(p => p.Id == source.Id);
                target.Driver = draft.Driver;
                target.Access = draft.Access;
                target.LocalResolver = draft.LocalResolver;
                target.WireWebCompatibility = draft.WireWebCompatibility;
            });
            Dismiss();
            RenderBody();
            if (source.Id == session.ProfileId && session.RunningRequest?.PendingChanges(Data) == true)
                Toast("Новый режим вступит в силу после переподключения.");
        }
        var accept = ActionButton("Применить", () => Safe(Apply));
        void RenderChoices()
        {
            proxy.Children.Clear();
            tunnel.Children.Clear();
            void Option(StackPanel panel, AccessMode access, TunDriver driver, string label, string glyph)
            {
                bool selected = draft.Access == access && (access != AccessMode.Adapter || draft.Driver == driver);
                var btn = Btn(Between(Txt(label, 13.5, selected ? "Accent" : "Ink", selected),
                    selected ? Icon("check", 16, "Accent") : Gap(16), Icon(glyph, 16, "Muted").MarginOf(0, 0, 10, 0)),
                    () =>
                    {
                        draft.Access = access;
                        if (access == AccessMode.Adapter) draft.Driver = driver;
                        RenderChoices();
                    }, selected ? "selected" : "bare");
                btn.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                btn.Padding = new Thickness(10, 7, 10, 7);
                System.Windows.Automation.AutomationProperties.SetName(btn, label);
                panel.AddViews(btn);
            }
            Option(proxy, AccessMode.SystemProxy, TunDriver.Xray, "Прокси Windows", "globe");
            Option(proxy, AccessMode.LocalProxy, TunDriver.Xray, "Локальный SOCKS5 + HTTP", "link");
            Option(tunnel, AccessMode.Adapter, TunDriver.Xray, "Xray TUN", "xray");
            Option(tunnel, AccessMode.Adapter, TunDriver.SingBox, "sing-box", "routes");
            Option(tunnel, AccessMode.Adapter, TunDriver.Tun2Proxy, "tun2proxy", "wg");
            network.ShowIf(draft.Access == AccessMode.Adapter);
            bool automatic = !string.IsNullOrWhiteSpace(Pref.GlobalDns) || !string.IsNullOrWhiteSpace(draft.DnsHttps) || !string.IsNullOrWhiteSpace(draft.SplitDns) ||
                draft.Access == AccessMode.Adapter && source.Tab == 1 && fallback.IsChecked == true &&
                draft.QueryStrategy != "UseIPv6" && WireConfig.Parse(draft.Payload).Allowed.All(net =>
                    net.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
            if (local.IsEnabled) draft.LocalResolver = local.IsChecked == true;
            local.IsEnabled = !automatic;
            local.IsChecked = automatic || draft.LocalResolver;
            dnsHint.Text = automatic ? "Встроенный резолвер нужен текущему профилю. DNS остаётся в туннеле." :
                "Обрабатывать DNS внутри клиента через серверы профиля. Запросы остаются в туннеле.";
            fallback.IsEnabled = !draft.BlockQuic;
            if (draft.BlockQuic) fallback.IsChecked = true;
            accept.IsEnabled = true;
            hint.Foreground = Ink("Muted");
            hint.Text = draft.Access switch
            {
                AccessMode.LocalProxy => $"Только для программ с ручной настройкой прокси на 127.0.0.1:{Pref.LocalPort}.",
                AccessMode.SystemProxy => "Для программ, использующих системный прокси Windows.",
                _ when draft.SeparateTun => "Весь трафик через TUN и внутренний SOCKS5. Маршруты по приложениям доступны в Xray TUN.",
                _ => "Встроенный адаптер. Поддерживает правила по программам, адресам и доменам."
            };
            try { AlternateTun.Check(draft, Pref, rules); }
            catch (ClientException e) { hint.Text = e.Message; hint.Foreground = Ink("Warn"); accept.IsEnabled = false; }
        }
        fallback.Click += (_, _) => RenderChoices();
        RenderChoices();
        PopUp(V(Between(Txt("Режим подключения", 18, "Ink", true), IconButton("cross", "Закрыть", Dismiss)),
            Txt(Friendly(source), 12, "Muted"), Gap(12), Detail("ПРОКСИ"), Gap(4), proxy,
            Gap(10), Detail("TUN"), Gap(4), tunnel, Gap(8), hint, Gap(12), Line(), Gap(11), network,
            Gap(14), Pair(ActionButton("Отмена", Dismiss, style: "soft"), accept)), 424);
    }
}
