using Forms = System.Windows.Forms;
using DrawingColor = System.Drawing.Color;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private int trayLastTab = 0;

    private Forms.ContextMenuStrip BuildTrayMenu()
    {
        var menu = new Forms.ContextMenuStrip { ShowItemToolTips = false };
        if (!Forms.SystemInformation.HighContrast)
            menu.Renderer = new TrayRenderer();
        menu.Opening += (_, e) =>
        {
            if (lifetime.IsCancellationRequested) { e.Cancel = true; return; }
            PopulateTrayMenu(menu);
            // WinForms initially sets Cancel on an empty, dynamically populated menu.
            e.Cancel = menu.Items.Count == 0;
        };
        return menu;
    }

    private bool TrayEditing => operation != null || pages.Count != 0 || modal.Visibility == Visibility.Visible;

    private void PopulateTrayMenu(Forms.ContextMenuStrip menu)
    {
        foreach (var old in menu.Items.Cast<Forms.ToolStripItem>().ToArray()) old.Dispose();
        menu.Items.Clear();
        var snapshot = Data;
        var developerMenu = DeveloperMode;
        var state = session.Status;
        if (tab < 3) trayLastTab = tab;
        var selected = state.Busy ? Data.Profiles.FirstOrDefault(p => p.Id == state.ProfileId) : CurrentProfile(trayLastTab);
        int index = selected?.Tab ?? trayLastTab;
        bool canEdit = !TrayEditing && !state.Busy;
        var root = menu.Items;
        var ink = Forms.SystemInformation.HighContrast ? System.Drawing.SystemColors.MenuText : TrayColor("Ink");

        // A refresh, a connection or a pending dialog can outlive an open menu.
        // Never start a different profile or discard edits with a stale command.
        void Change(Action action, bool reveal = false)
        {
            if (TrayEditing || session.Busy || !ReferenceEquals(snapshot, Data) || developerMenu != DeveloperMode)
            {
                Reveal();
                Toast("Состояние клиента изменилось. Откройте меню заново.");
                return;
            }
            if (reveal) Reveal();
            action();
        }

        Forms.ToolStripMenuItem Item(Forms.ToolStripItemCollection items, string title,
            Action? action = null, bool enabled = true, bool chosen = false)
        {
            var item = new Forms.ToolStripMenuItem(title)
            {
                Enabled = enabled, Checked = chosen, ForeColor = ink
            };
            if (action != null)
                item.Click += (_, _) => Dispatcher.BeginInvoke(() =>
                {
                    if (!lifetime.IsCancellationRequested) Safe(action);
                });
            items.Add(item);
            return item;
        }

        void Choose(Profile p)
        {
            if (p.Archived || !Data.Profiles.Contains(p)) return;
            backgroundSync?.Cancel();
            Data.Selected[p.Tab] = p.Id;
            if (p.Tab == 0) filterSource = p.SubscriptionId ?? Guid.Empty;
            if (p.Tab == 1) wireFilter = p.Engine;
            Go(p.Tab);
        }

        void Servers(Forms.ToolStripMenuItem parent, Profile[] profiles)
        {
            if (profiles.Length == 0)
            {
                Item(parent.DropDownItems, "Нет профилей", enabled: false);
                return;
            }
            const int pageSize = 20;
            void Fill(Forms.ToolStripMenuItem target, Profile[] group)
            {
                foreach (var p in group)
                {
                    var prefix = p.Managed ? "VPS  ·  " : p.Favorite ? "★  " : "";
                    var title = prefix + TrayLabel(Friendly(p), p.TypeLabel);
                    Item(target.DropDownItems, title, () => Change(() => Choose(p)), chosen: p.Id == selected?.Id);
                }
            }
            if (profiles.Length <= pageSize) { Fill(parent, profiles); return; }
            // Some feeds contain thousands of nodes. Allocate each page only on first hover.
            int offset = 0;
            foreach (var group in profiles.Chunk(pageSize))
            {
                var page = Item(parent.DropDownItems, $"{offset + 1}–{offset + group.Length}",
                    chosen: group.Any(p => p.Id == selected?.Id));
                offset += group.Length;
                var placeholder = Item(page.DropDownItems, "Серверы", enabled: false);
                page.DropDownOpening += (_, _) =>
                {
                    if (page.DropDownItems.Contains(placeholder))
                    {
                        placeholder.Dispose();
                        Fill(page, group);
                    }
                };
            }
        }

        var status = state.Stage == ConnectionStage.Running ? "Подключено" : state.Caption;
        var headerItem = Item(root, selected == null ? status : status + "  ·  " + TrayLabel(Friendly(selected), selected.TypeLabel), Reveal);
        if (!Forms.SystemInformation.HighContrast)
            headerItem.ForeColor = TrayColor(state.Stage == ConnectionStage.Running ? "Accent" : "Muted");
        root.Add(new Forms.ToolStripSeparator());
        if (state.Busy)
            Item(root, state.Stage == ConnectionStage.Starting ? "Отменить подключение" : "Отключиться",
                () => { if (session.ProfileId == state.ProfileId) Disconnect(); }, state.Stage != ConnectionStage.Stopping);
        else
            Item(root, selected == null ? AddNames[index] : "Подключиться",
                () => Change(() => Power(index, selected), reveal: true), canEdit);
        root.Add(new Forms.ToolStripSeparator());

        var protocol = Item(root, "Протокол  ·  " + (selected?.Tab == 1 ? selected.TypeLabel : TabNames[index]), enabled: canEdit);
        for (int i = 0; i < 3; i++)
        {
            int destination = i;
            Item(protocol.DropDownItems, TabNames[i], () => Change(() => Go(destination),
                reveal: CurrentProfile(destination) == null), chosen: index == destination);
        }

        var all = Data.Profiles.Where(p => !p.Archived && p.Tab == index && VisibleProfile(p))
            .OrderByDescending(p => p.Managed).ThenByDescending(p => Pref.ShowFavoritesFirst && p.Favorite).ToArray();
        if (index == 0)
        {
            var groups = all.ToLookup(p => p.SubscriptionId);
            var subscriptions = Item(root, "Подписка Xray", enabled: canEdit);
            void Source(string text, Guid? id)
            {
                var source = Item(subscriptions.DropDownItems, text, chosen: selected?.SubscriptionId == id);
                Servers(source, groups[id].ToArray());
            }
            Source("Конфигурации", null);
            foreach (var source in Data.Subscriptions.OrderByDescending(s => s.Favorite))
                Source((source.Favorite ? "★  " : "") + TrayLabel(source.Name, "Подписка"), source.Id);
            all = groups[selected?.SubscriptionId].ToArray();
        }

        var servers = Item(root, "Сменить сервер", enabled: canEdit && all.Length != 0);
        if (index == 1)
        {
            foreach (var kind in new[] { Engine.WireGuard, Engine.AmneziaWG })
            {
                var section = Item(servers.DropDownItems, kind == Engine.WireGuard ? "WireGuard" : "AmneziaWG 3.1",
                    chosen: selected?.Engine == kind);
                Servers(section, all.Where(p => p.Engine == kind).ToArray());
            }
        }
        else Servers(servers, all);

        if (selected is { Engine: not Engine.OlcRtc })
            Item(root, "Режим  ·  " + ConnectionLabel(selected), () => Change(() => PickTunnel(selected), reveal: true), canEdit);
        var routes = Item(root, "Маршрутизация", enabled: canEdit);
        Item(routes.DropDownItems, "Общие правила", () => Change(() => OpenRules(), reveal: true),
            chosen: selected?.CustomRules == null);
        if (selected != null)
            Item(routes.DropDownItems, "Правила профиля", () => Change(() => OpenRules(selected.Id), reveal: true),
                chosen: selected.CustomRules != null);
        root.Add(new Forms.ToolStripSeparator());
        Item(root, "Показать окно", Reveal);
        Item(root, "Выход", () =>
        {
            if (TrayEditing || session.Busy) Reveal();
            if (TrayEditing) Toast("Сначала завершите действие в окне клиента.");
            else ClosingViaShortcut();
        });
    }

    // Subscription and profile titles can originate in remote metadata.
    // Avoid displaying full URLs, shortcuts created by '&', or bidi control characters.
    private static string TrayLabel(string value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Contains("://", StringComparison.Ordinal)) return fallback;
        var clean = new string(value.Where(c => !char.IsControl(c) &&
            char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format).Take(49).ToArray()).Trim();
        if (clean.Length > 48) clean = clean[..(char.IsHighSurrogate(clean[47]) ? 47 : 48)] + "…";
        return clean.Length == 0 ? fallback : clean.Replace("&", "&&");
    }

    private static DrawingColor TrayColor(string key)
    {
        var c = Ink(key).Color;
        return DrawingColor.FromArgb(c.R, c.G, c.B);
    }

    private sealed class TrayPalette : Forms.ProfessionalColorTable
    {
        public override DrawingColor ToolStripDropDownBackground => TrayColor("Surface");
        public override DrawingColor MenuBorder => TrayColor("Line");
        public override DrawingColor ImageMarginGradientBegin => TrayColor("Surface");
        public override DrawingColor ImageMarginGradientMiddle => TrayColor("Surface");
        public override DrawingColor ImageMarginGradientEnd => TrayColor("Surface");
        public override DrawingColor MenuItemSelected => TrayColor("Tint");
        public override DrawingColor MenuItemBorder => TrayColor("Ring");
        public override DrawingColor CheckBackground => TrayColor("Tint");
        public override DrawingColor CheckSelectedBackground => TrayColor("Tint");
        public override DrawingColor SeparatorDark => TrayColor("Line");
        public override DrawingColor SeparatorLight => TrayColor("Surface");
    }

    private sealed class TrayRenderer : Forms.ToolStripProfessionalRenderer
    {
        public TrayRenderer() : base(new TrayPalette()) => RoundedEdges = false;

        protected override void OnRenderArrow(Forms.ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = TrayColor(e.Item?.Enabled == true ? "Ink" : "Hint");
            base.OnRenderArrow(e);
        }
    }
}
