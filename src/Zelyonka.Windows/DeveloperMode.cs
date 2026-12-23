namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    // Local to this window. Enabling the tools must never turn a demo into a live session.
    private bool developer;
    private bool DeveloperMode => demo || developer;
    private int versionTaps;
    private long lastVersionTap;

    // Keep the persisted tab and settings IDs stable when the experimental tab disappears.
    private bool VisibleProfile(Profile p) => DeveloperMode || p.Engine != Engine.OlcRtc;
    private bool VisibleTab(int index) => index is 0 or 1 or 3 || index == 2 && DeveloperMode;
    private bool VisibleSection(int index) => index != 0 || DeveloperMode;
    private int ProtocolCount => DeveloperMode ? 3 : 2;
    private int ShortcutTab(int position) => position == 2 && !DeveloperMode ? 3 : position;

    private Profile? CurrentProfile(int index)
    {
        if (!VisibleTab(index)) return null;
        var saved = Data.Pick(index);
        return saved != null && VisibleProfile(saved) ? saved : null;
    }

    private void VersionTap()
    {
        if (!DeveloperMode)
        {
            long now = Environment.TickCount64;
            if (now - lastVersionTap > 2500) versionTaps = 0;
            lastVersionTap = now;
            if (++versionTaps < 5) return;
            versionTaps = 0;
            developer = true;
            Render();
        }
        DeveloperPanel();
    }

    private void DeveloperPanel()
    {
        if (demo) { DemoInfo(); return; }
        if (!developer) return;
        PopUp(V(Txt("skre4karta", 21, "Accent", true), Gap(6),
            Txt("Режим разработчика", 16, "Ink", true), Gap(10),
            Detail("Открыт раздел olcRTC / WebRTC. Здесь используются сохранённые профили и реальная сеть. После выхода из режима или перезапуска раздел снова скроется."),
            Gap(15), ActionButton("Продолжить", Dismiss), Gap(8),
            ActionButton("Открыть офлайн-демо", () => { Dismiss(); DemoInfo(); }, style: "soft"),
            Gap(6), Detail("Отдельное окно с примерами без подключения к сети и входа в аккаунт."),
            Gap(15), ActionButton("Выйти из режима разработчика", () =>
            {
                if (session.Busy && Data.Profiles.Any(p => p.Id == session.ProfileId && p.Engine == Engine.OlcRtc))
                {
                    Dismiss();
                    Toast("Сначала отключите olcRTC.", true);
                    return;
                }
                developer = false;
                if (trayLastTab == 2) trayLastTab = 0;
                settingsQuery = "";
                OpenSettings(9);
            }, style: "soft")));
    }
}
