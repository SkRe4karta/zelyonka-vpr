using System.Runtime.InteropServices;
using System.Windows.Media.Imaging;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private void ShowQr(string title, string payload)
    {
        var image = new Image { Source = QrCodec.Render(payload), Width = 308, MaxWidth = 308, Stretch = Stretch.Uniform };
        RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.NearestNeighbor);
        PopUp(V(Txt(title, 17, "Ink", true, true), Gap(12), image.Centered(), Gap(12),
            Detail("Код содержит данные доступа. Показывайте его только получателю."), Gap(14),
            ActionButton("Закрыть", Dismiss, style: "soft")));
    }

    private void ScanQr(Action<string> accept)
    {
        if (Previewing) { DemoInfo(); return; }
        void Read(Func<string> decode)
        {
            Work("Распознаём QR-код…", ct =>
            {
                string text;
                try { text = decode(); }
                catch (Exception ex) when (ex is not ClientException and not OutOfMemoryException)
                {
                    throw new ClientException("Не удалось прочитать изображение. Выберите другой файл или область.");
                }
                ct.ThrowIfCancellationRequested();
                return Task.FromResult(text);
            }, text => Safe(() => accept(text)), local: true);
        }
        void FromImage()
        {
            Dismiss();
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Изображение с QR-кодом",
                Filter = "PNG, JPEG, BMP|*.png;*.jpg;*.jpeg;*.bmp",
                CheckFileExists = true
            };
            if (dialog.ShowDialog(this) != true) return;
            var file = dialog.FileName;
            Read(() =>
            {
                using var input = File.OpenRead(file);
                return QrCodec.Read(input);
            });
        }
        void FromClipboard()
        {
            Dismiss();
            var image = Clipboard.GetImage() ?? throw new ClientException("Скопируйте изображение с QR-кодом.");
            QrCodec.CheckSize(image.PixelWidth, image.PixelHeight);
            image.Freeze();
            Read(() => QrCodec.Decode(image));
        }
        void FromScreen()
        {
            Dismiss();
            byte[]? pixels = null;
            Drawing.Rectangle area;
            Hide();
            try
            {
                area = SelectQrRegion();
                if (area.IsEmpty) return;
                QrCodec.CheckSize(area.Width, area.Height);
                using var picture = new Drawing.Bitmap(area.Width, area.Height, Drawing.Imaging.PixelFormat.Format32bppArgb);
                using (var graphics = Drawing.Graphics.FromImage(picture))
                    graphics.CopyFromScreen(area.Location, Drawing.Point.Empty, area.Size, Drawing.CopyPixelOperation.SourceCopy);
                var bits = picture.LockBits(new Drawing.Rectangle(Drawing.Point.Empty, area.Size),
                    Drawing.Imaging.ImageLockMode.ReadOnly, Drawing.Imaging.PixelFormat.Format32bppArgb);
                try
                {
                    pixels = new byte[area.Width * area.Height * 4];
                    Marshal.Copy(bits.Scan0, pixels, 0, pixels.Length);
                }
                finally { picture.UnlockBits(bits); }
            }
            finally { if (!lifetime.IsCancellationRequested) Reveal(); }
            if (pixels != null) Read(() =>
            {
                try { return QrCodec.Decode(pixels, area.Width, area.Height); }
                finally { Array.Clear(pixels); }
            });
        }
        PopUp(V(Caption("Сканировать QR-код"),
            Row("Область экрана", "Выделите код мышью. Esc — отмена.", () => Safe(FromScreen), "monitor", "line"), Gap(7),
            Row("Камера", "Выбрать устройство и включить сканирование", () => Safe(() => { Dismiss(); ScanCamera(accept); }), "qr", "line"), Gap(7),
            Row("Из буфера обмена", "Снимок экрана или картинка", () => Safe(FromClipboard), "clipboard", "line"), Gap(7),
            Row("Из изображения", "PNG, JPEG или BMP", () => Safe(FromImage), "file", "line"), Gap(12),
            Detail("Распознавание на устройстве. Проверьте конфигурацию перед добавлением."), Gap(12),
            ActionButton("Отмена", Dismiss, style: "soft")));
    }

    // Only the explicit selection is copied, after the overlay closes. No screenshots on disk.
    private static Drawing.Rectangle SelectQrRegion()
    {
        using var cover = new Forms.Form
        {
            FormBorderStyle = Forms.FormBorderStyle.None, ShowInTaskbar = false, TopMost = true,
            StartPosition = Forms.FormStartPosition.Manual, BackColor = Drawing.Color.Black, Opacity = .38,
            Cursor = Forms.Cursors.Cross, KeyPreview = true, AutoScaleMode = Forms.AutoScaleMode.None
        };
        Drawing.Point? anchor = null;
        Drawing.Rectangle selection = default;
        cover.Shown += (_, _) => cover.Bounds = Forms.SystemInformation.VirtualScreen;
        cover.KeyDown += (_, e) => { if (e.KeyCode == Forms.Keys.Escape) cover.Close(); };
        cover.MouseDown += (_, e) =>
        {
            if (e.Button == Forms.MouseButtons.Right) { cover.Close(); return; }
            if (e.Button == Forms.MouseButtons.Left) { anchor = e.Location; cover.Capture = true; }
        };
        void UpdateSelection(Drawing.Point p)
        {
            if (anchor is not { } a) return;
            selection = Drawing.Rectangle.FromLTRB(Math.Min(a.X, p.X), Math.Min(a.Y, p.Y), Math.Max(a.X, p.X), Math.Max(a.Y, p.Y));
            cover.Invalidate();
        }
        cover.Paint += (_, e) =>
        {
            if (selection.Width > 0 && selection.Height > 0)
                e.Graphics.FillRectangle(Drawing.Brushes.MediumSpringGreen, selection);
        };
        cover.MouseMove += (_, e) => UpdateSelection(e.Location);
        cover.MouseUp += (_, e) =>
        {
            if (anchor == null || e.Button != Forms.MouseButtons.Left) return;
            UpdateSelection(e.Location);
            cover.Capture = false;
            selection = cover.RectangleToScreen(selection);
            cover.DialogResult = Forms.DialogResult.OK;
        };
        return cover.ShowDialog() == Forms.DialogResult.OK ? selection : Drawing.Rectangle.Empty;
    }
}
