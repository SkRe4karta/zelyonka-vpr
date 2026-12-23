using System.Text;
using Microsoft.Win32;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private FrameworkElement ImportMeeting(string initial = "")
    {
        if (!DeveloperMode) throw new ClientException("olcRTC доступен в режиме разработчика.");
        if (initial.Length > RtcShare.Limit) throw new ClientException("Ограничение импорта olcRTC — 16 КБ.");
        var raw = Box(initial, RtcShare.Limit, true);
        raw.Height = 116;
        var name = Box("", 80);
        void Paste()
        {
            if (Previewing) raw.Text = RtcShare.Link(new RtcOptions { Key = RtcConfig.NewKey(), Room = "demo-room" });
            else PasteImport(raw);
        }
        void Open()
        {
            if (Previewing) { DemoInfo(); return; }
            var dialog = new OpenFileDialog { Filter = "olcRTC|*.yaml;*.yml;*.json;*.txt;*.olcrtc|Все файлы|*.*" };
            if (dialog.ShowDialog(this) != true) return;
            using var stream = File.OpenRead(dialog.FileName);
            if (stream.Length is 0 or > RtcShare.Limit)
                throw new ClientException("Выберите непустой файл до 16 КБ.");
            byte[] data = new byte[stream.Length];
            try
            {
                stream.ReadExactly(data);
                raw.Text = new UTF8Encoding(false, true).GetString(data).TrimStart('\uFEFF');
            }
            finally { Array.Clear(data); }
        }
        void Review(string value)
        {
            var o = RtcShare.Read(value, Pref.RtcDns, Pref.DefaultRtcUdp);
            if (value != raw.Text) raw.Text = value;
            var p = RtcConfig.Create(string.IsNullOrWhiteSpace(name.Text) ? o.ProviderLabel : name.Text, o);
            string service = o.Service == ServiceKind.Jitsi ? o.ProviderLabel + " · " + new Uri(o.Room).Host : o.ProviderLabel;
            Confirm("Добавить профиль olcRTC?", $"{p.Name}\n{service} · {o.Transport}\nБудут использованы локальные настройки DNS и прокси.", "Добавить", () =>
            {
                Pref.InitializeNew(p);
                Commit(state => state.Add(p));
                raw.Clear();
                Go(2);
                Toast("Профиль olcRTC добавлен.");
            });
        }
        return Editor("Импорт olcRTC", V(
            Field("Ссылка или конфигурация", ProtectedImport(raw), "olcrtc://, профиль olcbox, YAML или JSON с личным ключом."),
            Pair(ActionButton(Previewing ? "Вставить пример" : "Вставить", () => Safe(Paste), "clipboard", "soft"),
                ActionButton("Из файла", () => Safe(Open), "file", "soft")),
            Gap(8), ActionButton("Считать QR-код", () => Safe(() => ScanQr(value => Safe(() => Review(value)))), "qr", "line"),
            Gap(12), Field("Название профиля", name, "По умолчанию — название сервиса.")),
            ActionButton("Продолжить", () => Safe(() => Review(raw.Text)), "next"));
    }

    private void ShareMeeting(Profile p, AccessUser? member = null)
    {
        bool owner = member == null && p.Managed;
        string title = member?.Name ?? p.Title;
        var panel = V(Txt(title, 18, "Ink", true, true), Gap(8));
        if (owner && AccessUser.Supports(p) && p.ServerId is Guid host)
            panel.AddViews(Row("Создать участника", "Личный ключ без ограничения срока и трафика", () =>
            {
                Dismiss();
                IssueMeeting(p);
            }, "plus", "line"), Gap(8), ActionButton("Задать имя и лимиты", () =>
            {
                Dismiss();
                OpenMember(host, serviceId: p.Id);
            }, "settings", "soft"), Gap(12));
        string caution = owner ? "Ключ владельца даёт полный доступ без лимитов. Используйте его только на собственных устройствах." :
            member == null ? "Копия содержит ваш ключ. При передаче другие устройства разделят этот доступ." :
            "В конфигурации личный ключ пользователя. Передайте её только получателю по защищённому каналу.";
        panel.AddViews(Note(Previewing ? "В деморежиме экспорт отключён." : caution, "lock"), Gap(12));
        void Export(int format)
        {
            if (Previewing) { DemoInfo(); return; }
            void Proceed()
            {
                // Check the current authorization again on the final action. Never
                // fall back to the owner credential when a user's key is missing.
                var o = member == null ? p.Rtc! : member.ClientMeeting(p);
                if (format == 4)
                    WriteConfig("olcbox-" + (member?.Id ?? p.Id).ToString("N")[..10] + ".json", "olcbox|*.json", RtcShare.OlcboxLocation(o));
                else if (format == 3)
                    ShowQr(title + " · olcRTC", RtcShare.Link(o));
                else if (format == 2)
                    WriteConfig("olcrtc-" + (member?.Id ?? p.Id).ToString("N")[..10] + ".yaml", "olcRTC|*.yaml", RtcShare.Configuration(o));
                else
                    CopyPrivateLink(format == 0 ? RtcShare.Link(o) : RtcShare.Configuration(o),
                        format == 0 ? "Ссылка с ключом скопирована на 60 секунд." : "Конфигурация скопирована на 60 секунд.");
            }
            if (owner) Confirm("Перенести ключ владельца?", caution, "Продолжить", Proceed, true);
            else { Dismiss(); Safe(Proceed); }
        }
        if (owner) panel.AddViews(Txt("Перенос на другое устройство", 14, "Muted", true), Gap(8));
        panel.AddViews(Pair(ActionButton("Ссылка", () => Export(0), "link", "soft"),
                ActionButton("QR-код", () => Export(3), "qr", "soft")), Gap(8),
            Pair(ActionButton("Копировать текст", () => Export(1), "copy", "soft"),
                ActionButton("Сохранить файл", () => Export(2), "file", "soft")));
        if (p.Rtc != null && RtcShare.CanShareOlcbox(p.Rtc))
            panel.AddViews(Gap(8), ActionButton("Сохранить профиль olcbox", () => Export(4), "file", "soft"));
        panel.AddViews(Gap(12), ActionButton("Закрыть", Dismiss, style: "soft"));
        PopUp(panel, 500);
    }
}
