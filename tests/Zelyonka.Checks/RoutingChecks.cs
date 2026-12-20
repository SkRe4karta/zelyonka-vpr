using System.Net;
using Zelyonka.Core;

static partial class Checks
{
    static void CheckRoutePreview()
    {
        Check("AllowedIPs coverage detects split defaults and address holes in IPv4 and IPv6", () =>
        {
            foreach (var (value, a, b, c) in new[]{("0.0.0.0/0","0.0.0.0/1","128.0.0.0/1","128.0.0.0/2"),
                ("::/0","::/1","8000::/1","8000::/2")})
            {
                var full = IPNetwork.Parse(value);
                var first = IPNetwork.Parse(a);
                Expect(RoutePreview.Covers([full], full));
                Expect(RoutePreview.Covers([first, IPNetwork.Parse(b)], full));
                Expect(!RoutePreview.Covers([first, IPNetwork.Parse(c)], full));
                Expect(RoutePreview.Covers([full], first));
            }
            var p = WireConfig.Parse(WireText()).CreateProfile("demo");
            Expect(RoutePreview.CoverageWarning(p, new Preferences()) == null);
        });
        Check("Simulator reflects LAN, QUIC, UDP, DNS and proxy limitations", () =>
        {
            var settings = new Preferences { AllowLan = true };
            var p = XrayImport.Parse(Vless).Profiles[0];
            var policy = new RoutingPolicy();
            var sample = new Traffic(null, null, IPAddress.Parse("10.13.4.1"), "udp", 443);
            PathChoice Simulate(Traffic flow, PreviewStage stage = PreviewStage.Connected) =>
                RoutePreview.Evaluate(settings, policy, p, flow, stage).Route;
            Expect(Simulate(sample) == PathChoice.Direct);
            p.BlockQuic = true;
            Expect(Simulate(sample) == PathChoice.Block);
            p.BlockQuic = false;
            p.NodeTcpOnly = true;
            Expect(Simulate(sample with
            {
                Ip = IPAddress.Parse("192.0.2.1")
            }) == PathChoice.Block);
            Expect(Simulate(sample with
            {
                Port = 53
            }) == PathChoice.Tunnel);
            settings.UseIPv6 = false;
            Expect(Simulate(sample with
            {
                Ip = IPAddress.Parse("fd00::7")
            }) == PathChoice.Block);
            p.Access = AccessMode.LocalProxy;
            Expect(Simulate(sample, PreviewStage.Restarting) == PathChoice.Block);
        });
        Check("Changing a pinned VPS address affects only the matching WireGuard peers", () =>
        {
            var state = new ClientState();
            var first = new Server { Address = "198.51.100.1", Name = "Example", Fingerprint = "SHA256:synthetic123456" };
            var valid = state.Copy(first);
            valid.EndpointOverride = "203.0.113.8";
            state.Servers.Add(first);
            var p = WireConfig.Parse(WireText() + "\n[Peer]\nPublicKey=" + NewKey() + "\nEndpoint=198.51.100.1:33333\nAllowedIPs=10.14.0.0/24").CreateProfile("demo");
            var untouched = state.Copy(p);
            untouched.Id = Guid.NewGuid();
            state.Add(p);
            state.Add(untouched);
            WireConfig.BindImported(p, first);
            WireConfig.Rebind(state, first, valid);
            var after = WireConfig.Parse(p.Payload);
            Expect(p.Host == "203.0.113.1" && after.Peers[0]["Endpoint"] == "203.0.113.1:51820");
            Expect(after.Peers[1]["Endpoint"] == "203.0.113.8:33333");
            Expect(untouched.Payload.Contains("198.51.100.1:33333"));
            Expect(!p.Managed && p.UseServerAddress);
            WireConfig.BindImported(p, null);
            Expect(p.ServerId == null && !p.UseServerAddress);
            Reject(() => WireConfig.BindImported(p, first));
        });
        Check("Stale peer linkage cannot partially update a VPS", () =>
        {
            var state = new ClientState();
            var server = new Server { Address = "203.0.113.1", Name = "Example", Fingerprint = "SHA256:synthetic123456" };
            state.Servers.Add(server);
            Profile Add()
            {
                var p = WireConfig.Parse(WireText()).CreateProfile("demo");
                WireConfig.BindImported(p, server);
                state.Add(p);
                return p;
            }
            var first = Add();
            var stale = Add();
            string saved = first.Payload;
            stale.Payload = stale.Payload.Replace("203.0.113.1", "192.0.2.3");
            var updated = state.Copy(server);
            updated.Address = "203.0.113.2";
            Reject(() => WireConfig.Rebind(state, server, updated));
            Expect(first.Payload == saved && state.Servers.Single().Address == "203.0.113.1");
            first.Managed = true;
            Reject(() => WireConfig.BindImported(first, null));
        });
        Check("VPS preflight keeps port suggestions numeric and identifies shared services", () =>
        {
            Expect(RemoteHost.SuggestPort("platform=debian 13\nsuggest=51822").Contains("51822"));
            foreach (var line in new[] { "suggest=123", "suggest=65536", "suggest=1234&&bad", "suggest=one" })
                Expect(!RemoteHost.SuggestPort(line).Any(char.IsDigit));
            var plan = ProvisionPlan.Prepare(new Server { Address = "203.0.113.1" }, new DeployChoice { Engine = Engine.WireGuard, Name = "demo" });
            var report = plan.Review("platform=debian 13\nforward=0\npackages=\ndocker=yes\npanel=yes\nfilter=drop\nfirewall=ufw\nzv=checked");
            Expect(report.Warnings.Length == 4 && !report.Forwarding);
        });
    }
}
