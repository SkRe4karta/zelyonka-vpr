namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    // Local to this window. Enabling the tools must never turn a demo into a live session.
    private bool developer;
    private bool DeveloperMode => demo || developer;
    private int versionTaps;
    private long lastVersionTap;

    // Only the experimental paired WireGuard guest needs developer tools.
    private bool VisibleProfile(Profile p) => DeveloperMode || p.Rtc?.Guest != true;
    private static bool VisibleTab(int index) => index is >= 0 and <= 3;
    private static bool VisibleSection(int index) => (uint)index < Sections.Length;
    private const int ProtocolCount = 3;
    private static int ShortcutTab(int position) => position;

    private Profile? CurrentProfile(int index)
    {
        if (!VisibleTab(index)) return null;
        var saved = Data.Pick(index);
        if (saved == null || VisibleProfile(saved)) return saved;
        return Data.Profiles.Where(p => p.Tab == index && !p.Archived && VisibleProfile(p))
            .OrderByDescending(p => p.Favorite).FirstOrDefault();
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
            Detail("Доступны создание встреч через Яндекс ID, связка Телемоста с WireGuard и AmneziaWG 2.0. Для проверки интерфейса без подключения откройте офлайн-демо."),
            Gap(15), ActionButton("Продолжить", Dismiss), Gap(8),
            ActionButton("Открыть офлайн-демо", () => { Dismiss(); DemoInfo(); }, style: "soft"),
            Gap(6), Detail("Отдельное окно с примерами без подключения к сети и входа в аккаунт."),
            Gap(15), ActionButton("Выйти из режима разработчика", () =>
            {
                if (session.Busy && Data.Profiles.Any(p => p.Id == session.ProfileId && p.Rtc?.Guest == true))
                {
                    Dismiss();
                    Toast("Сначала отключите Телемост с WireGuard.", true);
                    return;
                }
                developer = false;
                settingsQuery = "";
                OpenSettings(9);
            }, style: "soft")));
    }
}
