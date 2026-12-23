using System.Runtime.InteropServices;
using System.Windows.Interop;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private readonly System.Windows.Threading.DispatcherTimer sharedLinkTimer = new() { Interval = TimeSpan.FromSeconds(60) };
    private uint sharedLinkSequence;
    private void CopySubscription(string value) =>
        CopyPrivateLink(Subscriptions.CheckUrl(value).OriginalString, "Ссылка HTTPS скопирована на 60 секунд. Она даёт доступ к подписке.");

    private void CopyPrivateLink(string url, string notice)
    {
        if (Previewing) { Toast("Буфер обмена отключён в деморежиме."); return; }
        var data = new DataObject();
        data.SetText(url, TextDataFormat.UnicodeText);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
        data.SetData("CanIncludeInClipboardHistory", new MemoryStream(new byte[4]));
        data.SetData("CanUploadToCloudClipboard", new MemoryStream(new byte[4]));
        Clipboard.SetDataObject(data, true);
        sharedLinkTimer.Stop();
        sharedLinkTimer.Tick -= ClearLinkTick;
        uint sequence = GetClipboardSequenceNumber();
        sharedLinkSequence = sequence != 0 && Clipboard.GetText() == url ? sequence : 0;
        if (sharedLinkSequence == 0) { Toast("Буфер обмена изменился. Проверьте копирование.", true); return; }
        sharedLinkTimer.Tick += ClearLinkTick;
        sharedLinkTimer.Start();
        Toast(notice);
    }

    private void ClearLinkTick(object? sender, EventArgs args) => ClearSharedLink();
    private void ClearSharedLink()
    {
        sharedLinkTimer.Stop();
        sharedLinkTimer.Tick -= ClearLinkTick;
        if (sharedLinkSequence == 0) return;
        if (GetClipboardSequenceNumber() == sharedLinkSequence && OpenClipboard(new WindowInteropHelper(this).Handle))
        {
            try { if (GetClipboardSequenceNumber() == sharedLinkSequence) EmptyClipboard(); }
            finally { CloseClipboard(); }
        }
        sharedLinkSequence = 0;
    }

    // Mask on blur, including after a file or the paste button fills the field.
    // The full text is kept only in the editor until the import is confirmed.
    private FrameworkElement ProtectedImport(TextBox raw)
    {
        raw.IsUndoEnabled = false;
        if (!Pref.MaskImports)
            return raw;
        var reveal = Btn("Показать", null, "text");
        reveal.MinHeight = 28;
        reveal.Padding = new Thickness(9, 3, 9, 3);
        var covered = new Border
        {
            Background = Ink("Soft"),
            BorderBrush = Ink("Line"),
            CornerRadius = new CornerRadius(10),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(10, 1, 3, 1),
            Child = Between(H(Icon("lock", 15, "Muted"), Gap(6), Detail("Скрыто")), reveal)
        };
        void Update()
        {
            bool hidden = !raw.IsKeyboardFocusWithin && raw.Text.Length != 0;
            raw.Visibility = hidden ? Visibility.Hidden : Visibility.Visible;
            covered.ShowIf(hidden);
        }
        reveal.Click += (_, _) =>
        {
            raw.Visibility = Visibility.Visible;
            covered.ShowIf(false);
            if (!raw.Focus())
                Update();
            else
                raw.CaretIndex = raw.Text.Length;
        };
        raw.LostKeyboardFocus += (_, _) => Update();
        raw.TextChanged += (_, _) => Update();
        Update();
        return new Grid().AddViews(raw, covered);
    }

    private void PasteImport(TextBox raw)
    {
        if (Previewing)
        {
            if (demo)
                raw.Text = raw.MaxLength == XrayImport.Limit ? Preview.ExampleUri : Preview.ExampleWire();
            return;
        }
        uint before = GetClipboardSequenceNumber();
        string value = Clipboard.GetText().Trim();
        if (value.Length == 0)
            throw new ClientException("Скопируйте ссылку или текст конфигурации.");
        if (value.Length > raw.MaxLength)
            throw new ClientException("Размер текста превышает ограничение импорта.");
        raw.Text = value;
        raw.CaretIndex = value.Length;
        if (!Pref.ClearPastedSecrets)
            return;
        // Hold the clipboard while comparing the sequence. A copy made after
        // GetText must never be cleared, even if its text is identical.
        bool cleared = false;
        if (before != 0 && OpenClipboard(new WindowInteropHelper(this).Handle))
        {
            try
            {
                cleared = GetClipboardSequenceNumber() == before && EmptyClipboard();
            }
            finally { CloseClipboard(); }
        }
        if (!cleared)
            Toast("Текст вставлен. Буфер изменился или занят, очистка пропущена.", true);
    }

    [DllImport("user32.dll")] private static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] private static extern bool OpenClipboard(nint owner);
    [DllImport("user32.dll")] private static extern bool CloseClipboard();
    [DllImport("user32.dll")] private static extern bool EmptyClipboard();
}
