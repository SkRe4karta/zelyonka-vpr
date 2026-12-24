namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private FrameworkElement? Awg20InstallRow() => !DeveloperMode ? null :
        Ui.Row("AmneziaWG 2.0", "Совместимый формат · ядро 3.1",
            () => Keep(() => WireDeployForm(Engine.AmneziaWG, awg20: true)), "awg", "line").MarginOf(0, 8, 0, 0);

    private void CheckAwgMode(bool awg20)
    {
        if (awg20 && !DeveloperMode)
            throw new ClientException("Для установки в формате AmneziaWG 2.0 включите режим разработчика.");
    }
}
