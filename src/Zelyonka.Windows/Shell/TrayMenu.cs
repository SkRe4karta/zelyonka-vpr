using Forms = System.Windows.Forms;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private int trayLastTab;
    private Window? trayWindow;
    private bool TrayEditing => operation != null || pages.Count != 0 || modal.Visibility == Visibility.Visible;

    private sealed record TrayAction(string Title, string Glyph, Action? Execute = null, bool Enabled = true,
        bool Chosen = false, Func<IEnumerable<TrayAction>>? Children = null);

    // Share commands and stale-state guards between the WPF flyout and the
    // system's native, high-contrast menu. No alternate connection path.
    private sealed record TraySnapshot(ClientState Data, SessionStatus Session, bool Developer, bool Editing,
        Profile? Profile, int Tab, TrayAction Power, List<TrayAction> Actions, TrayAction Show, TrayAction Exit)
    {
        public string Status => Session.Display;
    }

    private void AttachTrayMenu(Forms.NotifyIcon icon)
    {
        if (Forms.SystemInformation.HighContrast)
        {
            icon.ContextMenuStrip = BuildTrayMenu();
            return;
        }
        icon.MouseClick += (_, e) =>
        {
            if (e.Button != Forms.MouseButtons.Right || lifetime.IsCancellationRequested) return;
            // NotifyIcon does not supply screen coordinates in MouseEventArgs.
            // Resolve the original notification before deferring to WPF.
            var raw = GetMessagePos();
            var origin = new System.Drawing.Point(unchecked((short)raw), unchecked((short)(raw >> 16)));
            var cursor = Forms.Control.MousePosition;
            var monitor = Forms.Screen.FromPoint(origin);
            var primary = Forms.Screen.PrimaryScreen ?? monitor;
            var point = TrayOrigin(origin, monitor.Bounds, monitor.WorkingArea, cursor,
                Forms.Screen.FromPoint(cursor).Bounds, primary.Bounds, primary.WorkingArea);
            Dispatcher.BeginInvoke(() =>
            {
                if (lifetime.IsCancellationRequested) return;
                try { OpenTrayWindow(point); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    trayWindow?.Close();
                    Reveal();
                    Toast(Feedback.Explain(ex), true);
                }
            });
        };
        icon.Disposed += (_, _) => trayWindow?.Close();
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetMessagePos();

    internal static System.Drawing.Point TrayOrigin(System.Drawing.Point message, System.Drawing.Rectangle monitor,
        System.Drawing.Rectangle work, System.Drawing.Point cursor, System.Drawing.Rectangle cursorBounds,
        System.Drawing.Rectangle primary, System.Drawing.Rectangle area)
    {
        static bool Usable(System.Drawing.Point p, System.Drawing.Rectangle screen) =>
            !p.IsEmpty && p != new System.Drawing.Point(-1, -1) && screen.Contains(p);
        if (Usable(message, monitor) && !work.Contains(message)) return message;
        if (Usable(cursor, cursorBounds)) return cursor;
        if (Usable(message, monitor)) return message;
        // Keyboard activation and a failed cursor lookup may supply (0,0) or
        // (-1,-1). Anchor to the notification end of the taskbar in that case.
        int x = area.Left > primary.Left ? area.Left : area.Right - 8;
        int y = area.Top > primary.Top ? area.Top : area.Bottom;
        return new(x, y);
    }

    private TraySnapshot CaptureTray()
    {
        var snapshot = Data;
        var developerMenu = DeveloperMode;
        var state = session.Status;
        if (tab < ProtocolCount) trayLastTab = tab;
        if (trayLastTab >= ProtocolCount) trayLastTab = 0;
        var selected = state.Busy ? Data.Profiles.FirstOrDefault(p => p.Id == state.ProfileId) : CurrentProfile(trayLastTab);
        int index = selected?.Tab ?? trayLastTab;
        bool canEdit = !TrayEditing && !state.Busy;

        bool canConfigure = !TrayEditing && (!state.Busy || state.Stage == ConnectionStage.Running);
        void Change(Action action, bool reveal = false, bool configure = false)
        {
            if (TrayEditing || session.Busy && !configure || !ReferenceEquals(snapshot, Data) || developerMenu != DeveloperMode ||
                !ReferenceEquals(state, session.Status))
            {
                Reveal();
                Toast("Состояние клиента изменилось. Откройте меню заново.");
                return;
            }
            if (reveal) Reveal();
            action();
        }

        void Choose(Profile p)
        {
            if (p.Archived || !snapshot.Profiles.Contains(p) || !VisibleProfile(p)) return;
            backgroundSync?.Cancel();
            Data.Selected[p.Tab] = p.Id;
            if (p.Tab == 0) filterSource = p.SubscriptionId ?? Guid.Empty;
            if (p.Tab == 1) wireFilter = p.Engine;
            Go(p.Tab);
        }

        bool favoritesFirst = Pref.ShowFavoritesFirst;
        IEnumerable<TrayAction> Servers(IEnumerable<Profile> source)
        {
            var profiles = OrderedProfiles(source, managedFirst: true, favoritesFirst);
            if (profiles.Count == 0)
                return [new("Нет профилей", "info", Enabled: false)];

            const int pageSize = 20;
            IEnumerable<TrayAction> Page(int start) => profiles.Skip(start).Take(pageSize).Select(p => new TrayAction(
                (p.Managed ? "VPS  ·  " : p.Favorite ? "★  " : "") + TrayLabel(Friendly(p), p.TypeLabel),
                TabIcons[p.Tab], () => Change(() => Choose(p)), Chosen: p.Id == selected?.Id));
            if (profiles.Count <= pageSize) return Page(0);

            // Each folder captures an offset, not a copy of the profile group.
            int active = profiles.FindIndex(p => p.Id == selected?.Id);
            return Enumerable.Range(0, (profiles.Count + pageSize - 1) / pageSize).Select(i =>
            {
                int start = i * pageSize;
                int end = Math.Min(start + pageSize, profiles.Count);
                return new TrayAction($"{start + 1}–{end}", "folder",
                    Chosen: active >= start && active < end, Children: () => Page(start));
            });
        }

        var power = state.Busy
            ? new TrayAction(state.Stage == ConnectionStage.Starting ? "Отменить подключение" : "Отключиться", "power",
                () => { if (ReferenceEquals(state, session.Status)) Disconnect(); }, state.Stage != ConnectionStage.Stopping)
            : new TrayAction(selected == null ? AddNames[index] : "Подключиться", selected == null ? "plus" : "power",
                () => Change(() => Power(index, selected), reveal: true), canEdit);

        var actions = new List<TrayAction>
        {
            new("Протокол  ·  " + (selected?.Tab == 1 ? selected.TypeLabel : TabNames[index]), TabIcons[index],
                Enabled: canEdit, Children: () => Enumerable.Range(0, ProtocolCount).Select(i => new TrayAction(TabNames[i],
                    TabIcons[i], () => Change(() => Go(i), reveal: CurrentProfile(i) == null), Chosen: index == i)))
        };
        // Opening the overview needs only an availability check. Materialise
        // the chosen subscription or tunnel type when its submenu opens.
        var all = snapshot.Profiles.Where(p => !p.Archived && p.Tab == index && VisibleProfile(p));
        IEnumerable<Profile> SourceProfiles(Guid? id) => all.Where(p => p.SubscriptionId == id);
        if (index == 0)
        {
            TrayAction Source(string title, Guid? id) => new(title, id == null ? "file" : "link",
                Chosen: selected?.SubscriptionId == id, Children: () => Servers(SourceProfiles(id)));
            IEnumerable<TrayAction> Sources()
            {
                foreach (var source in snapshot.Subscriptions.OrderByDescending(s => s.Favorite))
                    yield return Source((source.Favorite ? "★  " : "") + TrayLabel(source.Name, "Подписка"), source.Id);
                yield return Source("Конфигурации", null);
            }
            actions.Add(new("Подписка Xray", "link", Enabled: canEdit, Children: Sources));
        }

        var current = index == 0 ? SourceProfiles(selected?.SubscriptionId) : all;
        IEnumerable<TrayAction> ServerGroups()
        {
            if (index != 1) return Servers(current);
            return new[] { Engine.AmneziaWG, Engine.WireGuard }.Select(kind => new TrayAction(
                kind == Engine.WireGuard ? "WireGuard" : "AmneziaWG", kind == Engine.WireGuard ? "wg" : "awg",
                Chosen: selected?.Engine == kind, Children: () => Servers(all.Where(p => p.Engine == kind))));
        }
        actions.Add(new("Сменить сервер", "node", Enabled: canEdit && current.Any(), Children: ServerGroups));
        if (selected is { Engine: not Engine.OlcRtc })
            actions.Add(new((state.Busy ? "Следующий режим  ·  " : "Режим  ·  ") + ConnectionLabel(selected), "monitor",
                () => Change(() => PickTunnel(selected), reveal: true, configure: true), canConfigure));

        IEnumerable<TrayAction> Routes()
        {
            yield return new("Общие правила", "routes", () => Change(() => OpenRules(), reveal: true, configure: true),
                Chosen: selected?.CustomRules == null);
            if (selected != null)
                yield return new("Правила профиля", "file", () => Change(() => OpenRules(selected.Id), reveal: true, configure: true),
                    Chosen: selected.CustomRules != null);
        }
        actions.Add(new("Маршрутизация", "routes", Enabled: canConfigure, Children: Routes));
        return new(snapshot, state, developerMenu, TrayEditing, selected, index, power, actions,
            new("Показать окно", "arrow", Reveal), new("Выход", "cross", () =>
            {
                if (TrayEditing || session.Busy) Reveal();
                if (TrayEditing) Toast("Сначала завершите действие в окне клиента.");
                else ClosingViaShortcut();
            }));
    }

    // Subscription and profile titles can originate in remote metadata.
    // Native menu mnemonic escaping happens at the WinForms boundary only.
    private static string TrayLabel(string value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Contains("://", StringComparison.Ordinal)) return fallback;
        var clean = new string(value.Where(c => !char.IsControl(c) &&
            char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format).Take(49).ToArray()).Trim();
        if (clean.Length > 48) clean = clean[..(char.IsHighSurrogate(clean[47]) ? 47 : 48)] + "…";
        return clean.Length == 0 ? fallback : clean;
    }

    private Forms.ContextMenuStrip BuildTrayMenu()
    {
        var menu = new Forms.ContextMenuStrip { ShowItemToolTips = false };
        menu.Opening += (_, e) =>
        {
            if (lifetime.IsCancellationRequested) { e.Cancel = true; return; }
            PopulateTrayMenu(menu);
            e.Cancel = menu.Items.Count == 0;
        };
        return menu;
    }

    private void PopulateTrayMenu(Forms.ContextMenuStrip menu)
    {
        foreach (var old in menu.Items.Cast<Forms.ToolStripItem>().ToArray()) old.Dispose();
        menu.Items.Clear();
        var model = CaptureTray();
        void Add(Forms.ToolStripItemCollection items, TrayAction row)
        {
            var item = new Forms.ToolStripMenuItem(row.Title.Replace("&", "&&"))
                { Enabled = row.Enabled, Checked = row.Chosen };
            if (row.Execute != null)
                item.Click += (_, _) => Dispatcher.BeginInvoke(() =>
                {
                    if (!lifetime.IsCancellationRequested) Safe(row.Execute);
                });
            if (row.Children != null)
            {
                var placeholder = new Forms.ToolStripMenuItem("…") { Enabled = false };
                item.DropDownItems.Add(placeholder);
                item.DropDownOpening += (_, _) =>
                {
                    if (!item.DropDownItems.Contains(placeholder)) return;
                    placeholder.Dispose();
                    foreach (var child in row.Children()) Add(item.DropDownItems, child);
                };
            }
            items.Add(item);
        }

        var title = model.Profile == null ? model.Status : model.Status + "  ·  " +
            TrayLabel(Friendly(model.Profile), model.Profile.TypeLabel);
        Add(menu.Items, new(title, "logo", Reveal));
        menu.Items.Add(new Forms.ToolStripSeparator());
        Add(menu.Items, model.Power);
        menu.Items.Add(new Forms.ToolStripSeparator());
        foreach (var action in model.Actions) Add(menu.Items, action);
        menu.Items.Add(new Forms.ToolStripSeparator());
        Add(menu.Items, model.Show);
        Add(menu.Items, model.Exit);
    }
}
