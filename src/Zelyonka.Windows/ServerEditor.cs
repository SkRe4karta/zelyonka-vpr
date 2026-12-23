using Microsoft.Win32;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private void NewWire(Engine engine) => Keep(() => WireDeployForm(engine));
    private FrameworkElement WireDeployForm(Engine engine, Server? host = null, bool awg20 = false)
    {
        CheckAwgMode(awg20);
        bool awg = engine == Engine.AmneziaWG;
        var format = awg && DeveloperMode ? Select(awg20 ? 1 : 0, "3.1", "2.0 · совместимость") : null;
        bool Compatibility() => format?.SelectedIndex == 1;
        string DefaultName() => !awg ? "WireGuard" : Compatibility() ? "AmneziaWG 2.0" : "AmneziaWG 3.1";
        var name = Box(DefaultName());
        if (format != null)
            format.SelectionChanged += (_, _) =>
            {
                if (name.Text is "AmneziaWG 2.0" or "AmneziaWG 3.1")
                    name.Text = DefaultName();
            };
        int free = Enumerable.Range(77, 160).FirstOrDefault(n => !Data.Profiles.Any(x => x.Network == $"10.{n}.0.0/24"), 77);
        int nextPort = Enumerable.Range(51820, 999).FirstOrDefault(n => !Data.Profiles.Any(x => x.Managed && x.Port == n), 51820);
        var port = Box(nextPort.ToString(), 5);
        var subnet = Box($"10.{free}.0.0/24");
        var mtu = Box((awg ? Pref.DefaultAwgMtu : Pref.DefaultMtu).ToString(), 4);
        var dns = Box(Pref.DefaultDns);
        var keep = Box(Pref.DefaultKeepalive.ToString(), 5);
        var psk = Switch("Использовать отдельный PSK", Pref.DefaultPsk);
        var extra = Box("", 16384, true);
        extra.Height = 147;
        var form = V(format == null ? null : Field("Формат AmneziaWG", format, "Обе версии используют ядро amneziawg-go 3.1."),
            Field("Название профиля", name), Pair(Field("UDP-порт", port), Field("MTU", mtu)),
            Field("Приватная подсеть IPv4", subnet, "Новая сеть /24. Перед установкой проверим пересечения на VPS."),
            Field("DNS для клиента", dns), Advanced(V(Field("PersistentKeepalive, с", keep, "0 — отключить."), psk, Gap(8),
                awg ? Field("Дополнительные поля AmneziaWG", extra,
                    format == null ? "Оставьте пустым для автоматической настройки 3.1 или укажите поля из .conf." :
                        "Оставьте пустым для автоматической настройки. Для 2.0 допустимы Jc, Jmin, Jmax, S1–S4, H1–H4 и необязательные I1–I5.") : null)),
            Gap(12), Note("VPS получит серверную конфигурацию и открытый ключ устройства. Закрытый ключ устройства хранится на этом компьютере под защитой Windows.", "lock", "Accent", "Tint"));
        void Continue()
        {
            CheckAwgMode(Compatibility());
            var choice = new DeployChoice
            {
                Engine = engine,
                Awg20 = Compatibility(),
                Name = Validate.Text(name.Text, "Название"),
                Port = Validate.Port(port.Text),
                Mtu = Validate.Number(mtu.Text, "MTU", 1280, 1500),
                Subnet = subnet.Text.Trim(),
                Dns = dns.Text,
                Keepalive = Validate.Number(keep.Text, "Keepalive", 0, 65535),
                UsePsk = psk.IsChecked == true,
                AwgExtras = extra.Text
            };
            _ = ProvisionPlan.Prepare(new Server { Address = "192.0.2.1" }, choice);
            if (host == null) ChooseServer(choice);
            else Keep(() => HostForm(host, choice));
        }
        return Editor(awg ? "Установить AmneziaWG" : "Установить WireGuard", form, ActionButton(host == null ? "Выбрать VPS" : "Далее  ·  SSH", () => Safe(Continue), "next"),
            "Установка на Linux x86-64 с systemd. Для каждого профиля создаётся отдельная служба.");
    }
    private void ChooseServer(DeployChoice choice)
    {
        if (Data.Servers.Count == 0)
        {
            Keep(() => HostForm(null, choice));
            return;
        }
        Push(() =>
        {
            var list = V();
            foreach (var s in Data.Servers)
                list.AddViews(Row(s.Name, HostSummary(s), () => Keep(() => HostForm(s, choice)), "node", "line"), Gap(8));
            list.AddViews(ActionButton("Другой сервер", () => Keep(() => HostForm(null, choice)), "plus", "soft"), Gap(14),
                Note("Пароль или парольная фраза не сохраняются. Перед записью будут показаны результаты проверки."));
            return Editor("Выбрать VPS", list);
        });
    }
    private string HostSummary(Server item)
    {
        int n = Data.Profiles.Count(p => p.ServerId == item.Id && VisibleProfile(p));
        return (Pref.MaskHosts ? "SSH" : Validate.Endpoint(item.Address, item.Port)) + "  ·  " + (item.Login == LoginKind.Key ? "Ключ" : "Пароль") + "  ·  Профилей " + n;
    }
    private void Manage(Profile p, HostAction action)
    {
        if (!p.Managed || p.ServerId == null)
            throw new ClientException("Служба не привязана к этому профилю.");
        if (action == HostAction.ReplaceMeeting && (p.PendingInstall || p.PendingMeeting != null))
            throw new ClientException("Проверьте статус службы перед сменой встречи.");
        if (action == HostAction.ReplaceMeeting && p.Rtc is { } next)
        {
            var originalRoom = Data.Profiles.Single(item => item.Id == p.Id).Rtc!.Room;
            if (Data.Users.Any(u => u.Parent == p.Id && u.ConflictsWithMeeting(originalRoom, next)))
                throw new ClientException("Сохраните общую встречу и отдельный ключ владельца. Для другой комнаты установите новую службу.");
        }
        var host = Data.Servers.SingleOrDefault(x => x.Id == p.ServerId) ?? throw new ClientException("Не найден выбранный VPS.");
        Keep(() => HostForm(host, null, p, action));
    }
    private FrameworkElement HostForm(Server? current, DeployChoice? deploy = null, Profile? target = null, HostAction action = HostAction.Status)
    {
        bool manage = target != null;
        var original = current == null ? new Server() : Data.Copy(current);
        if (demo && current == null)
            original.Address = "203.0.113.1";
        var label = Box(original.Name);
        var address = Box(original.Address);
        var port = Box(original.Port.ToString(), 5);
        var login = Box(original.Username, 64);
        var method = Select((int)original.Login, "Закрытый ключ SSH", "Пароль");
        var path = Box(original.KeyPath, 1024).ReadOnlyField();
        var secret = Secret();
        var publicAddr = Box(original.EndpointOverride);
        var prompt = Txt("", 13.5, "Ink", true, true);
        var choose = IconButton("folder", "Открыть файл", () =>
        {
            if (Previewing)
            {
                DemoInfo();
                return;
            }
            var file = new OpenFileDialog { Title = "Закрытый ключ SSH", CheckFileExists = true, Filter = "Закрытый ключ|*.*" };
            if (file.ShowDialog(this) == true)
                path.Text = file.FileName;
        }, "Accent");
        var key = Field("Ключ SSH", Between(path, choose.MarginOf(5, 0, 0, 0)), "Путь хранится с профилем. Содержимое ключа на VPS не отправляется.");
        bool auth = !demo && (deploy != null || manage);
        var fields = V(manage ? Card(V(Txt(original.Name, 15, "Ink", true), Gap(5), Detail(target!.Title + "  ·  " + target.TunnelName + ".service"))).MarginOf(0, 0, 0, 14) : null,
            manage ? null : Field("Название VPS", label, "Можно оставить пустым. Тогда будет использовано «Мой VPS»."),
            manage ? null : Columns(Field("IP или домен VPS", address).MarginOf(0, 0, 10, 0), Field("SSH-порт", port), 0, 103),
            Field("Пользователь", login, manage ? null : "Root или пользователь с sudo без запроса дополнительного пароля."),
            demo ? Note("Демо · вводить пароль или выбирать ключ не нужно. Подключения по SSH не будет.", "lock") : Field("Способ входа", method), demo ? null : key,
            auth ? V(prompt, Gap(6), secret, Gap(8), Detail("Используется для этой операции и не сохраняется."), Gap(12)) : null);
        void DrawMethod()
        {
            key.ShowIf(method.SelectedIndex == 0);
            prompt.Text = method.SelectedIndex == 0 ? "Парольная фраза, если есть" : "Пароль SSH";
            secret.Password = "";
        }
        DrawMethod();
        method.SelectionChanged += (_, _) => DrawMethod();
        if (!manage)
            fields.AddViews(Advanced(V(Field("Отдельный адрес VPN", publicAddr, "Пустое поле — использовать адрес VPS. Порт туннеля сохранится при смене IP.")), "Публичный адрес для клиентов"));
        if (current?.Fingerprint.Length > 0)
            fields.AddViews(Gap(10), Field("Сохранённый ключ хоста", Box(current.Fingerprint).ReadOnlyField(),
            "Если ключ изменится, клиент остановит подключение до отправки пароля."));
        if (current != null && deploy == null && !manage)
        {
            var linked = Data.Profiles.Where(p => p.ServerId == current.Id && VisibleProfile(p)).ToArray();
            if (linked.Length > 0)
            {
                fields.AddViews(Caption("Связанные профили"));
                foreach (var p in linked)
                    fields.AddViews(Row(Friendly(p), p.Managed ? p.TunnelName + ".service" : Summary(p), () => EditProfile(p), TabIcons[p.Tab], "line"), Gap(6));
            }
            else if (!Data.Profiles.Any(p => p.ServerId == current.Id))
                fields.AddViews(Gap(10), ActionButton("Удалить запись о VPS", () => Confirm("Удалить запись?", "На сервере ничего не изменится.", "Удалить", () =>
                {
                    Commit(s => s.Servers.RemoveAll(x => x.Id == original.Id));
                    Back();
                }, true), "remove", "danger"));
        }
        if (!demo)
            fields.AddViews(Gap(12), Note(auth ? "До подтверждения установки выполняется проверка без записи файлов. Для входа потребуется доступ к указанному серверу." :
            "При сохранении клиент запросит только открытый ключ SSH. Данные входа для этой проверки не нужны.", "lock"));
        string caption = manage ? action switch
        {
            HostAction.Status => "Проверить службу",
            HostAction.Start => "Запустить службу",
            HostAction.Stop => "Остановить службу",
            HostAction.Restart => "Перезапустить",
            _ => "Изменить встречу"
        } :
            deploy == null ? current == null ? "Добавить VPS" : "Изменить VPS" : "Доступ к VPS";
        var proceed = ActionButton(demo ? deploy != null ? "Посмотреть план" : "О деморежиме" : auth ? manage ? "Продолжить" : "Проверить VPS" : "Сверить отпечаток", () => Safe(Verify), "lock");
        void Verify()
        {
            CheckAwgMode(deploy?.Awg20 == true);
            var host = Data.Copy(original);
            host.Name = string.IsNullOrWhiteSpace(label.Text) ? "Мой VPS" : label.Text;
            host.Address = address.Text;
            host.EndpointOverride = publicAddr.Text;
            host.Port = Validate.Port(port.Text);
            host.Username = login.Text;
            host.Login = (LoginKind)method.SelectedIndex;
            host.KeyPath = host.Login == LoginKind.Key ? path.Text : "";
            if (demo)
            {
                if (deploy == null)
                {
                    DemoInfo();
                    return;
                }
                RemoteHost.ValidateServer(host);
                var plan = ProvisionPlan.Prepare(host, deploy);
                var report = plan.Review("platform=debian 12\npanel=yes\nforward=0\npackages=python3-minimal\nzv=checked");
                PopUp(V(Txt("Пример плана установки", 19, "Ink", true, true), Gap(10),
                    Detail("Вымышленный VPS · SSH и установка отключены.", "Accent"), Gap(12),
                    Detail(report.Summary(plan)), Gap(18), ActionButton("Закрыть", Dismiss)), 515);
                return;
            }
            RemoteHost.ValidateServer(host);
            if (auth && host.Login == LoginKind.Key && host.KeyPath == "")
                throw new ClientException("Сначала выберите ключ SSH.");
            if (auth && host.Login == LoginKind.Password && secret.Password.Length == 0)
                throw new ClientException("Укажите пароль SSH.");
            if (Data.Profiles.Any(p => p.Id == session.ProfileId && p.ServerId == host.Id))
                throw new ClientException("Отключитесь от этого VPS перед изменениями.");
            string password = secret.Password;
            int seconds = Pref.SshTimeout;
            Work("Проверяю ключ хоста SSH…", ct => RemoteHost.ProbeAsync(host, seconds, ct), fingerprint =>
            {
                if (current != null && current.Fingerprint != fingerprint)
                    throw new ClientException("Отпечаток SSH не совпал. Адрес не изменён и пароль не передан.");
                host.Fingerprint = fingerprint;
                host.VerifiedAt = DateTimeOffset.UtcNow;
                string effect = current != null && current.Endpoint != host.Endpoint ?
                    "\n\nБудет обновлён адрес в связанных профилях WireGuard и AmneziaWG. Ключи и порты сохранятся." : "";
                string identity = $"{Validate.Endpoint(host.Address, host.Port)}\n{fingerprint}";
                void Next()
                {
                    if (!manage)
                    {
                        Commit(s =>
                        {
                            var existing = s.Servers.FirstOrDefault(x => x.Id == host.Id);
                            if (existing == null)
                                s.Servers.Add(host);
                            else
                                WireConfig.Rebind(s, existing, host);
                        });
                    }
                    secret.Clear();
                    if (deploy != null)
                    {
                        var plan = ProvisionPlan.Prepare(host, deploy);
                        Work("Проверяю систему, сеть и свободные порты…",
                            ct => RemoteHost.PreflightAsync(host, password, seconds, plan, ct),
                            result => ApproveInstall(host, password, seconds, plan, result));
                    }
                    else if (target != null)
                    {
                        void RunManage()
                        {
                            if (action == HostAction.ReplaceMeeting)
                                Commit(s => ManagedService.Stage(s.Profiles.Single(p => p.Id == target.Id), target));
                            var stored = Data.Copy(Data.Profiles.Single(p => p.Id == target.Id));
                            Work("Обращаюсь к службе на VPS…", ct => RemoteHost.ManageAsync(host, password, seconds, stored, action, ct), report =>
                            {
                                bool changed = false;
                                Commit(s => changed = ManagedService.Reconcile(s.Profiles.Single(p => p.Id == target.Id), report));
                                if (action == HostAction.ReplaceMeeting || changed)
                                    Go(2);
                                else
                                    Back();
                                string result = report.Running ? "Служба запущена на VPS." : "Служба остановлена.";
                                if (stored.PendingMeeting != null)
                                    result += changed ? " Встреча обновлена." : " Сохранена прежняя встреча.";
                                Log(result);
                                Toast(result, !report.Running && action != HostAction.Stop);
                            });
                        }
                        if (action == HostAction.Status)
                            RunManage();
                        else
                            Confirm(caption + "?", action switch
                            {
                                HostAction.ReplaceMeeting => "Будет сохранена предыдущая конфигурация и перезапущена служба. Другие клиенты нужно обновить отдельно.",
                                HostAction.Start => "Служба начнёт работу на VPS. Подключение на этом компьютере запускается отдельно.",
                                HostAction.Stop => "Текущие соединения службы прервутся. Автозапуск при перезагрузке VPS сохранится.",
                                _ => "Текущие соединения этой службы прервутся."
                            }, caption, RunManage, action == HostAction.Stop);
                    }
                    else
                    {
                        OpenSettings(7);
                        Toast(current == null ? "Отпечаток VPS сохранён." : "Проверено. Связанные адреса обновлены.");
                    }
                }
                if (current == null)
                    Confirm("Сверьте отпечаток SSH", "Сравните с ключом в панели хостинга или консоли VPS.\n\n" + identity + "\n\nДоверяйте только при полном совпадении.", "Доверять", Next);
                else if (current.Address != host.Address || current.Endpoint != host.Endpoint || current.Port != host.Port)
                    Confirm("Обновить адрес?", "Прежний ключ SSH совпал.\n\n" + identity + effect, "Обновить", Next);
                else
                    Next();
            });
        }
        return Editor(caption, fields, proceed);
    }
    private void ApproveInstall(Server host, string password, int seconds, ProvisionPlan plan, HostReport report)
    {
        string summary = report.Summary(plan);
        Confirm("Установить " + plan.Profile.TypeLabel + "?", summary, "Установить", () =>
        {
            Commit(state =>
            {
                var server = state.Servers.Single(x => x.Id == host.Id);
                server.LastPlatform = report.Platform;
                var reserved = state.Copy(plan.Profile);
                state.Settings.InitializeNew(reserved);
                state.Add(reserved);
            });
            Log("Начата установка. Локальный профиль зарезервирован.");
            Go(plan.Profile.Tab);
            Work("Устанавливаю службу. Не закрывайте клиент…",
                ct => RemoteHost.InstallAsync(host, password, seconds, plan, report, kit, ct), verified =>
                {
                    Commit(s => ManagedService.Reconcile(s.Profiles.Single(x => x.Id == plan.Profile.Id), verified));
                    var message = verified.Running ? "Служба установлена. Профиль готов к подключению." :
                        "Установка подтверждена, но служба остановилась. Проверьте её в профиле.";
                    Log(message);
                    RenderBody();
                    Toast(message, !verified.Running);
                });
        });
    }
}
