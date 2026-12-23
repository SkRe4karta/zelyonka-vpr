using System.Windows.Media.Imaging;
using System.Security.Cryptography;

namespace Zelyonka.Windows;

internal static class Preview
{
    internal static void Run(string folder, bool audit)
    {
        Directory.CreateDirectory(folder);
        if (audit)
        {
            Audit(folder);
            return;
        }
        WriteIcon(folder);
        void Capture(string name, bool wide, Theme theme, int tab, bool sample = true, Action<MainWindow>? navigate = null, int? width = null, int? height = null)
        {
            var state = Sample(sample);
            state.Settings = new Preferences { Expanded = wide, Theme = theme, LastTab = tab, Advanced = true };
            var win = new MainWindow(state, null, sample && name is not ("telemost" or "meeting" or "developer" or "server" or "add-vps" or "service" or "import"));
            if (width.HasValue)
                win.Width = width.Value;
            if (height.HasValue)
                win.Height = height.Value;
            navigate?.Invoke(win);
            var view = (FrameworkElement)win.Content;
            var size = new Size(win.Width, win.Height);
            view.Measure(size);
            view.Arrange(new Rect(size));
            view.UpdateLayout();
            var surface = new DrawingVisual();
            using (var g = surface.RenderOpen())
                g.DrawRectangle(Ink("Surface"), null, new Rect(size));
            var image = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32);
            image.Render(surface);
            image.Render(view);
            var file = new PngBitmapEncoder();
            file.Frames.Add(BitmapFrame.Create(image));
            using var stream = File.Create(Path.Combine(folder, name + ".png"));
            file.Save(stream);
        }
        Capture("start", false, Theme.Light, 0, false);
        Capture("narrow", false, Theme.Dark, 0, false, width: 408, height: 536);
        Capture("empty", true, Theme.Dark, 0, false);
        Capture("empty-compact", false, Theme.Dark, 2, false);
        Capture("rtc", true, Theme.Dark, 2);
        Capture("small", false, Theme.Light, 2);
        Capture("wg", true, Theme.Light, 1);
        Capture("xray", true, Theme.Light, 0);
        Capture("settings", true, Theme.Dark, 3);
        Capture("table-active-min", false, Theme.Dark, 0, navigate: w => w.PreviewActiveTable(), width: 408, height: 536);
        Capture("table-active-mid", true, Theme.Light, 0, navigate: w => w.PreviewActiveTable(), width: 700, height: 536);
        Capture("table-min", false, Theme.Dark, 0, navigate: w => w.PreviewServers("FI", table: true), width: 408, height: 536);
        Capture("panorama-min", false, Theme.Dark, 0, navigate: w => w.PreviewServers("FI"), width: 408, height: 536);
        Capture("table-mid", true, Theme.Dark, 0, navigate: w => w.PreviewServers("FI", table: true), width: 700, height: 536);
        Capture("cabinet-min", false, Theme.Dark, 3, navigate: w => w.OpenDemoCabinet(), width: 408, height: 536);
        Capture("cabinet-large", true, Theme.Light, 3, navigate: w => w.OpenDemoCabinet(), width: 1600, height: 900);
        Capture("member-min", false, Theme.Light, 3, navigate: w =>
        {
            w.OpenDemoCabinet();
            w.OpenMember(w.Data.Servers[0].Id);
        }, width: 408, height: 536);
        Capture("options", false, Theme.Light, 3);
        foreach (var scene in MainWindow.Scenes())
            Capture(scene.Name, scene.Wide, scene.Dark ? Theme.Dark : Theme.Light, scene.Tab, true, scene.Show);
    }
    internal static MainWindow Demo()
    {
        var state = Sample(true);
        state.Settings = new Preferences { Expanded = true, Theme = Theme.Dark, LastTab = 2, Advanced = true, TrayOnClose = false };
        var window = new MainWindow(state, null, true);
        window.PreviewSubscription();
        return window;
    }

    internal const string ExampleUri = "vless://12345678-9abc-4def-b123-123456789abc@sample.example.org:443?security=tls&type=ws#Stockholm";
    internal static string ExampleWire()
    {
        string Key() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        return $"[Interface]\nAddress = 10.77.0.2/32\nPrivateKey = {Key()}\n[Peer]\nPublicKey = {Key()}\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0";
    }
    internal static ClientState Sample(bool fill)
    {
        var s = new ClientState();
        if (!fill)
            return s;
        var server = new Server { Name = "VPS", Address = "203.0.113.1", Username = "root" };
        s.Servers.Add(server);
        foreach (var (country, city, service) in new[] { ("FI", "Хельсинки", ServiceKind.Telemost), ("DE", "Франкфурт", ServiceKind.Jitsi), ("NL", "Амстердам", ServiceKind.WbStream) })
        {
            var rtc = new RtcOptions { Service = service, Room = service == ServiceKind.Jitsi ? "https://jitsi.example.org/training" : "12345678901234", Key = RtcConfig.NewKey() };
            var profile = RtcConfig.Create(rtc.ProviderLabel, rtc);
            profile.City = city;
            profile.Region = country;
            profile.ServerId = server.Id;
            s.Profiles.Add(profile);
            var x = XrayImport.Parse("vless://12345678-9abc-4def-b123-123456789abc@node.example.org:443?security=tls&type=ws#demo").Profiles[0];
            x.Name = city;
            x.Region = country;
            x.Favorite = country == "FI";
            s.Profiles.Add(x);
            var wg = WireConfig.Parse(ExampleWire())
                .CreateProfile(city, country != "DE");
            wg.Region = country;
            wg.ServerId = server.Id;
            wg.UseServerAddress = true;
            if (wg.Engine == Engine.WireGuard)
            {
                wg.Managed = true;
                wg.ServiceRunning = true;
                wg.ServiceDigest = new string('a', 64);
            }
            s.Profiles.Add(wg);
        }
        s.Rules.Mode = TrafficMode.Except;
        s.Rules.Items.AddRange([
            new(){Kind=RuleKind.DomainTree,Value="example.org",Action=PathChoice.Direct},
            new(){Kind=RuleKind.Network,Value="192.0.2.0/24",Action=PathChoice.Block},
            new(){Kind=RuleKind.Application,Value=@"C:\Program Files\Example\Browser.exe",Action=PathChoice.Tunnel}
        ]);
        return s;
    }

    private static void Audit(string folder)
    {
        if (!WfpGuard.LayoutValid)
            throw new InvalidOperationException("WFP structure sizes");
        WfpGuard.AuditBindings(new CoreKit(Path.Combine(AppContext.BaseDirectory, "cores")));
        using (var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
        {
            listener.Start(1);
            int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            if (!ListenerOwner.IsReady(port, Environment.ProcessId))
                throw new InvalidOperationException("Owned listener missing");
            try
            {
                ListenerOwner.IsReady(port, -1);
                throw new InvalidOperationException("Foreign listener accepted");
            }
            catch (ClientException ex) when (!ex.CanRetry) { }
            using (var limit = new CancellationTokenSource(240))
            {
                try
                {
                    ListenerOwner.WaitForRelease(port, 0, limit.Token).GetAwaiter().GetResult();
                    throw new InvalidOperationException("Busy port accepted during shutdown");
                }
                catch (OperationCanceledException) when (limit.IsCancellationRequested) { }
            }
            listener.Stop();
            using var released = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            ListenerOwner.WaitForRelease(0, port, released.Token).GetAwaiter().GetResult();
            if (ListenerOwner.IsReady(port, Environment.ProcessId))
                throw new InvalidOperationException("Stopped listener accepted");
        }
        static void Send(MeetingSignals observer, string text) => observer.ObserveAsync(
            new MemoryStream(System.Text.Encoding.UTF8.GetBytes(text))).GetAwaiter().GetResult();
        var refusal = new MeetingSignals();
        Send(refusal, "connection refused");
        if (refusal.Phase != MeetingPhase.Joining)
            throw new InvalidOperationException("Network error misclassified");
        Send(refusal, new string('x', 4090) + "refused: reason=link_unknown");
        if (refusal.Phase != MeetingPhase.Refused)
            throw new InvalidOperationException("Missing refusal");
        var link = new MeetingSignals();
        Send(link, "session test opened (device=temp)\nclient reconnect reason=network - tearing down smux session");
        if (link.Phase != MeetingPhase.Recovering)
            throw new InvalidOperationException("Missing link recovery");
        Send(link, "session test reopened (device=temp)");
        if (link.Phase != MeetingPhase.Open)
            throw new InvalidOperationException("Missing session reopen");
        Send(link, "Client link reported conference end: conference ended\nclient reconnect attempt=1");
        if (link.Phase != MeetingPhase.Ended)
            throw new InvalidOperationException("Meeting end must stop retries");
        var certificate = new MeetingSignals();
        Send(certificate, "guest certificate error\nguest disconnected");
        foreach (var pair in new[] { ("peer timeout", MeetingPhase.PeerTimeout), ("websocket error", MeetingPhase.Socket),
            ("connection error", MeetingPhase.Transport), ("disconnected", MeetingPhase.Disconnected) })
        {
            var guest = new MeetingSignals();
            Send(guest, "guest authenticated peer\nguest ");
            Send(guest, pair.Item1 + "\nguest disconnected");
            if (guest.Phase != pair.Item2) throw new InvalidOperationException("Missing guest failure cause");
            try { guest.RequireLive(); throw new InvalidOperationException("Missing guest error"); }
            catch (ClientException ex) when (ex.CanRetry) { }
        }
        foreach (var observer in new[] { link, refusal, certificate })
        {
            try
            {
                observer.RequireLive();
                throw new InvalidOperationException("Terminal signal ignored");
            }
            catch (ClientException ex) when (!ex.CanRetry) { }
        }
        foreach (var marker in new[] { "remote closed", "remote error", "unexpected eof", "write failed",
            "read failed", "timeout", "reset", "aborted" })
        {
            var guest = new MeetingSignals();
            Send(guest, "guest state confirmed\nguest control " + marker + "\nguest disconnected");
            try { guest.RequireLive(); throw new InvalidOperationException("Missing signal from guest control"); }
            catch (ClientException ex) when (ex.CanRetry && MeetingSignals.ControlCounter(ex.Message) != null) { }
        }
        var reconnect = new MeetingSignals();
        Send(reconnect, "guest authenticated peer\nguest rejoining reset\nguest media ready");
        if (reconnect.Phase != MeetingPhase.Recovering) throw new InvalidOperationException("Guest resumed before peer proof");
        Send(reconnect, "guest resumed");
        if (reconnect.Phase != MeetingPhase.Open) throw new InvalidOperationException("Missing authenticated rejoin");
        Send(reconnect, "guest admission refused\nguest resumed");
        if (reconnect.Phase != MeetingPhase.Refused) throw new InvalidOperationException("Guest ignored admission refusal");
        var work = Path.Combine(folder, Guid.NewGuid().ToString("N"));
        foreach (var payload in new[] { ExampleUri, ExampleWire(), RtcShare.Link(new RtcOptions { Key = RtcConfig.NewKey(), Room = "12345678901234" }),
            "https://example.org/a?x=qr", XrayImport.Parse(ExampleUri).Profiles.Single().Payload, "Проверка UTF-8" })
        {
            var rendered = QrCodec.Render(payload);
            if (QrCodec.Decode(rendered) != payload.Trim()) throw new InvalidOperationException("QR round trip");
            using var png = new MemoryStream();
            var encoder = new System.Windows.Media.Imaging.PngBitmapEncoder();
            encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(rendered));
            encoder.Save(png);
            png.Position = 0;
            if (QrCodec.Read(png) != payload.Trim()) throw new InvalidOperationException("QR PNG import");
        }
        var store = new ProfileVault(work);
        SshVaultChecks.Run(work);
        MainWindow.AuditVpsAccess(work);
        var sample = Sample(true);
        var sub = new Subscription { Name = "test", Url = "https://invalid.example/docs/REDACT_ME" };
        sample.Subscriptions.Add(sub);
        store.Save(sample);
        if (System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(store.Location)).Contains("REDACT_ME"))
            throw new InvalidOperationException();
        sample.Settings.LocalPort = 18290;
        sample.Settings.LastTab = 2;
        sample.Settings.Expanded = true;
        sample.Selected[2] = sample.Profiles.Last(p => p.Tab == 2).Id;
        store.Save(sample);
        if (store.Load().Settings.LocalPort != 18290 || ProfileVault.Read(store.Backup).Settings.LocalPort == 18290)
            throw new InvalidOperationException();
        var tampered = File.ReadAllBytes(store.Location);
        tampered[^1] ^= 1;
        try
        {
            ProfileVault.Decrypt<ClientState>(tampered);
            throw new InvalidOperationException();
        }
        catch (CryptographicException) { }
        var invalid = sample.Copy(sample);
        invalid.Settings.DefaultAccess = (AccessMode)44;
        var malformed = Path.Combine(work, "broken.vpr");
        ProfileVault.Atomic(malformed, ProfileVault.Protect(invalid));
        try
        {
            ProfileVault.Read(malformed);
            throw new InvalidOperationException("Bad settings accepted");
        }
        catch (ClientException) { }
        var restored = store.Load();
        if (restored.Settings.LocalPort != 18290 || restored.Pick(2)?.Id != sample.Selected[2])
            throw new InvalidOperationException("Failed restore damaged live data");
        var originalBackup = File.ReadAllBytes(store.Backup);
        store.Save(sample);
        if (!File.ReadAllBytes(store.Backup).SequenceEqual(originalBackup))
            throw new InvalidOperationException("No-op rotated backup");
        var other = new ProfileVault(work);
        var concurrent = other.Load();
        other.Save(concurrent);
        if (!File.ReadAllBytes(store.Backup).SequenceEqual(originalBackup))
            throw new InvalidOperationException("Reopening unchanged settings rotated backup");
        concurrent.Settings.LocalPort = 18291;
        other.Save(concurrent);
        try
        {
            store.Save(sample);
            throw new InvalidOperationException("Overwrote newer snapshot");
        }
        catch (ClientException) { }
        if (store.Load().Settings.LocalPort != 18291 || ProfileVault.Read(store.Backup).Settings.LocalPort != 18290)
            throw new InvalidOperationException("Concurrent update was lost");
        File.Delete(malformed);
        File.Delete(store.Location);
        File.Delete(store.Backup);
        Directory.Delete(work, false);
        var target = sample.Pick(1)!;
        var result = Task.Run(() => SessionController.Exchange(new SessionRequest(target, sample.Settings, sample.Rules, true),
            _ => { }, CancellationToken.None)).GetAwaiter().GetResult();
        if (result.Stage != ConnectionStage.Checked)
            throw new InvalidOperationException("Audit helper failed: " + result.Problem);
        Task.Run(AuditRepair).GetAwaiter().GetResult();
        var ui = MainWindow.AuditInterface(restored);
        File.WriteAllText(Path.Combine(folder, "audit.log"), "PASS CurrentUser DPAPI, backup rotation, integrity, WFP native layouts, named pipe IPC, broker validation-only mode\n" +
            "PASS Unchanged settings preserve backup and a stale writer cannot overwrite profiles\n" +
            "PASS WFP detach and process-start failures retain active protection until cancellation\n" +
            "PASS Proxy retries refuse external changes to the server, flags or exclusions\n" +
            "PASS Native WFP application identifiers for all four Windows engines and loopback interface LUID\n" +
            "PASS Port ownership and rejection of foreign listeners\nPASS Meeting reconnect, refusal and conference end handling\n" +
            "PASS UI VPS automatic SSH sign-in, replacement cancellation and missing-login setup\n" +
            string.Join("\n", ui.Select(msg => "PASS UI " + msg)));
    }
    private static async Task AuditRepair()
    {
        foreach (var error in new Exception[] { new WfpException(new WfpProblem(5, WfpStep.Detach, 0)),
            new System.ComponentModel.Win32Exception(2) })
        {
            using var cancel = new CancellationTokenSource();
            SessionReply? reply = null;
            Task Report(ConnectionStage stage, string caption, string? problem, WfpProblem? filter, ulong dns)
            {
                reply = new SessionReply(stage, caption, problem, filter, dns);
                return Task.CompletedTask;
            }
            var active = Broker.WatchProtection(() => Task.FromException(error), () => 17, Report, cancel.Token);
            if (active.IsCompleted || reply is not { Stage: ConnectionStage.Repair, DnsBlockV4: 17 } ||
                reply.FilterError != (error as WfpException)?.Problem)
                throw new InvalidOperationException("Protection returned without a stop request.");
            cancel.Cancel();
            try { await active.WaitAsync(TimeSpan.FromSeconds(2)); }
            catch (OperationCanceledException) when (active.IsCanceled) { }
            if (!active.IsCanceled) throw new InvalidOperationException("Protection did not release.");
            try
            {
                await Broker.WatchProtection(() => Task.FromException(error), () => null, Report,
                    CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2));
                throw new InvalidOperationException("Failure without protection was lost.");
            }
            catch (Exception ex) when (ReferenceEquals(ex, error)) { }
        }
        var baseline = new SystemProxy.Snapshot(1, "", "");
        SystemProxy.RequireUnchanged(null, baseline);
        SystemProxy.RequireUnchanged(baseline, baseline with { });
        foreach (var changed in new[] { baseline with { Flags = 3 }, baseline with { Bypass = "localhost" },
            baseline with { Server = "127.0.0.1:12345" } })
        {
            try { SystemProxy.RequireUnchanged(baseline, changed); }
            catch (ClientException e) when (!e.CanRetry) { continue; }
            throw new InvalidOperationException("Unexpected proxy edit accepted.");
        }
    }

    private static void WriteIcon(string folder)
    {
        var all = new List<(int Size, byte[] Bytes)>();
        foreach (int size in new[] { 16, 24, 32, 48, 64, 128, 256 })
        {
            var drawing = new DrawingVisual();
            using (var dc = drawing.RenderOpen())
            {
                double d = size;
                dc.DrawRoundedRectangle(Paint("#10251F"), null, new Rect(0, 0, d, d), d * .235, d * .235);
                dc.PushTransform(new TranslateTransform(d * .13, d * .13));
                dc.PushTransform(new ScaleTransform(d * .74 / 24, d * .74 / 24));
                dc.DrawGeometry(Paint("#64F1B5"), null, Geometry.Parse("M3,2 H23 L18.8,7.4 H1 Z M9.3,9 H16 L6,22 H0 Z M13,16.7 H24 L22,22 H8.7 Z"));
                dc.Pop();
                dc.Pop();
            }
            var image = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
            image.Render(drawing);
            var file = new PngBitmapEncoder();
            file.Frames.Add(BitmapFrame.Create(image));
            using var ms = new MemoryStream();
            file.Save(ms);
            all.Add((size, ms.ToArray()));
        }
        using var ico = new BinaryWriter(File.Create(Path.Combine(folder, "zelyonka.ico")));
        ico.Write((short)0);
        ico.Write((short)1);
        ico.Write((short)all.Count);
        int start = 6 + 16 * all.Count;
        foreach (var (dim, bytes) in all)
        {
            ico.Write((byte)dim);
            ico.Write((byte)dim);
            ico.Write((short)0);
            ico.Write((short)1);
            ico.Write((short)32);
            ico.Write(bytes.Length);
            ico.Write(start);
            start += bytes.Length;
        }
        foreach (var pair in all)
            ico.Write(pair.Bytes);
    }
}
