using System.Windows.Automation;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using FlashCap;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private sealed record QrCameraInput(CaptureDeviceDescriptor Device, VideoCharacteristics Format);

    private void ScanCamera(Action<string> accept)
    {
        if (Previewing) { DemoInfo(); return; }
        _ = ScanAsync();

        async Task ScanAsync()
        {
            using var closed = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            var token = closed.Token;
            var selected = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var picker = Select(0, "Поиск камер…");
            AutomationProperties.SetName(picker, "Камера для QR-кода");
            picker.IsEnabled = false;
            var video = new Image { Stretch = Stretch.Uniform };
            var waiting = Detail("Камера выключена").Centered();
            var view = new Grid { Height = 225 };
            view.AddViews(video, waiting);
            var status = Detail("Обработка на этом устройстве. Без звука и записи.");
            var start = ActionButton("Включить камеру", () => selected.TrySetResult(picker.SelectedIndex));
            start.IsEnabled = false;
            var panel = V(Caption("QR-код с камеры"), picker, Gap(10), Card(view, "Soft", 10, 0), Gap(9),
                status, Gap(14), Pair(ActionButton("Отмена", () => { Stop(); Dismiss(); }, style: "soft"), start));
            PopUp(panel, 482);
            var owner = modal.Child;
            bool IsCurrent() => !token.IsCancellationRequested && ReferenceEquals(modal.Child, owner) &&
                IsVisible && WindowState != WindowState.Minimized;
            void Stop()
            {
                closed.Cancel();
                video.Source = null;
            }
            void OnUnload(object sender, RoutedEventArgs args) => Stop();
            void VisibilityChanged(object sender, DependencyPropertyChangedEventArgs args)
            {
                if (!panel.IsVisible) Stop();
            }
            void Minimized(object? sender, EventArgs args)
            {
                if (WindowState == WindowState.Minimized) Stop();
            }
            panel.Unloaded += OnUnload;
            panel.IsVisibleChanged += VisibilityChanged;
            StateChanged += Minimized;

            // Do not retain a queue of frames if the UI is busy.
            int pending = 0;
            void Preview(BitmapSource frame)
            {
                if (token.IsCancellationRequested || Interlocked.Exchange(ref pending, 1) != 0) return;
                _ = Dispatcher.InvokeAsync(() =>
                {
                    Interlocked.Exchange(ref pending, 0);
                    if (!IsCurrent()) return;
                    waiting.ShowIf(false);
                    video.Source = frame;
                }, DispatcherPriority.Background, token);
            }

            string? decoded = null;
            string? problem = null;
            bool capture = false;
            bool present = false;
            try
            {
                using var lookup = CancellationTokenSource.CreateLinkedTokenSource(token);
                lookup.CancelAfter(TimeSpan.FromSeconds(12));
                var lookupToken = lookup.Token;
                var inputs = await Task.Run(() => FindQrCameras(lookupToken), lookupToken).WaitAsync(lookupToken);
                if (!IsCurrent()) return;
                if (inputs.Length == 0)
                    throw new ClientException("Камера не найдена. Проверьте подключение и разрешения Windows.");
                picker.ItemsSource = inputs.Select((input, i) => $"{i + 1} · {input.Device.Name}").ToArray();
                picker.SelectedIndex = 0;
                picker.IsEnabled = inputs.Length > 1;
                start.IsEnabled = true;

                // Enumeration alone must never start a video stream.
                int index = await selected.Task.WaitAsync(token);
                if (!IsCurrent()) return;
                capture = true;
                start.IsEnabled = picker.IsEnabled = false;
                start.Content = "Сканирование…";
                waiting.Text = "Включаем камеру…";
                status.Text = "Покажите QR-код целиком. Камера выключится через минуту.";
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(TimeSpan.FromMinutes(1));
                var scanToken = limit.Token;
                decoded = await Task.Run(() => CaptureQr(inputs[index], Preview, scanToken), scanToken).WaitAsync(scanToken);
            }
            catch (OperationCanceledException)
            {
                problem = capture ? "За минуту QR-код не распознан. Попробуйте ещё раз." :
                    "Поиск камер занял слишком много времени.";
            }
            catch (ClientException ex) { problem = ex.Message; }
            catch (Exception)
            {
                problem = "Не удалось открыть камеру. Проверьте доступ в Windows или закройте другие программы с видео.";
            }
            finally
            {
                present = IsCurrent();
                panel.Unloaded -= OnUnload;
                panel.IsVisibleChanged -= VisibilityChanged;
                StateChanged -= Minimized;
                Stop();
                if (ReferenceEquals(modal.Child, owner)) Dismiss();
            }
            if (!present) return;
            if (decoded != null) Safe(() => accept(decoded));
            else if (problem != null) Toast(problem, true);
        }
    }

    private static async Task<QrCameraInput[]> FindQrCameras(CancellationToken token)
    {
        var devices = await new CaptureDevices().GetDescriptorsAsync(token);
        var inputs = new List<QrCameraInput>();
        foreach (var device in devices)
        {
            token.ThrowIfCancellationRequested();
            // The legacy default VFW alias can open a different camera from
            // the one the user selected. Only offer individually named devices.
            if (device.DeviceType == DeviceTypes.VideoForWindows) continue;
            var format = device.Characteristics
                .Where(c => c.PixelFormat != FlashCap.PixelFormats.Unknown &&
                    c.Width is >= 160 and <= 2560 && c.Height is >= 120 and <= 1920)
                .OrderBy(c => Math.Abs(c.Width - 1280) + Math.Abs(c.Height - 720))
                .ThenByDescending(c => c.PixelFormat == FlashCap.PixelFormats.JPEG)
                .FirstOrDefault();
            if (format != null) inputs.Add(new(device, format));
        }
        return inputs.ToArray();
    }

    private static async Task<string> CaptureQr(QrCameraInput camera, Action<BitmapSource> preview, CancellationToken token)
    {
        var result = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        // FlashCap's single queued frame processor serializes these callbacks.
        long nextImage = 0, nextDecode = 0;
        int invalidFrames = 0;
        void FrameReceived(PixelBufferScope scope)
        {
            long now = Environment.TickCount64;
            if (token.IsCancellationRequested || result.Task.IsCompleted || now < nextImage) return;
            nextImage = now + 90;
            byte[]? bytes = null;
            try
            {
                bytes = scope.Buffer.CopyImage();
                if (bytes.Length is 0 or > 16 * 1024 * 1024) throw new InvalidDataException();
                using var stream = new MemoryStream(bytes, writable: false);
                var frame = new BitmapImage();
                frame.BeginInit();
                frame.CacheOption = BitmapCacheOption.OnLoad;
                frame.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
                frame.StreamSource = stream;
                frame.EndInit();
                frame.Freeze();
                if (token.IsCancellationRequested) return;
                QrCodec.CheckSize(frame.PixelWidth, frame.PixelHeight);
                invalidFrames = 0;
                preview(frame);
                if (now < nextDecode) return;
                nextDecode = now + 270;
                try { result.TrySetResult(QrCodec.Decode(frame)); }
                catch (ClientException) { /* No readable QR code in this frame. */ }
            }
            catch (Exception)
            {
                if (++invalidFrames >= 5)
                    result.TrySetException(new ClientException("Камера не передаёт изображение. Выберите другую камеру."));
            }
            finally
            {
                if (bytes != null) Array.Clear(bytes);
            }
        }

        // All device work, including shutdown, runs independently of the UI
        // dispatcher. Do not pass an already cancelled token to StopAsync.
        token.ThrowIfCancellationRequested();
        await using var device = await camera.Device.OpenAsync(camera.Format, FrameReceived, token);
        token.ThrowIfCancellationRequested();
        try
        {
            await device.StartAsync(token);
            return await result.Task.WaitAsync(token);
        }
        finally { await device.StopAsync(); }
    }
}
