using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    const string MixedYaml = """
        mixed-port: 19999
        proxies:
          - name: "Riga #1"
            type: vless
            server: "vpn.example.org"
            port: 443
            uuid: "12345678-9abc-4def-b123-123456789abc"
            tls: true
            servername: support.example.org
            client-fingerprint: chrome
            network: ws
            udp: true
            ws-opts:
              path: /path
              headers:
                Host: origin.example.org
          - { name: Example, type: trojan, server: alt.example.org, port: 443, password: demo, sni: origin.example.org, network: grpc, grpc-opts: {grpc-service-name: demo123} }
          - { name: Example 2, type: ss, server: ss.example.org, port: 8388, password: demo, cipher: aes-128-gcm }
        proxy-groups:
          - name: fallback
            type: select
            proxies: ['Riga #1',Example]
        rules:
          - MATCH,DIRECT
        """;
    const string MixedSing = """
        {"log":{"level":"debug"},"outbounds":[
          {"type":"selector","tag":"best","outbounds":["tunnel"]},
          {"type":"vless","tag":"tunnel","server":"example.org","server_port":443,
            "uuid":"12345678-9abc-4def-b123-123456789abc","packet_encoding":"xudp",
            "tls":{"enabled":true,"server_name":"edge.example.org","utls":{"enabled":true,"fingerprint":"chrome"}},
            "transport":{"type":"ws","path":"/test","headers":{"Host":["edge.example.org"]}}},
          {"type":"vmess","server":"alt.example.org","server_port":443,"security":"auto",
            "uuid":"12345678-9abc-4def-b123-123456789abc","alter_id":0,
            "transport":{"type":"grpc","service_name":"test"},"tls":{"enabled":true}},
          {"type":"trojan","server":"tr.example.org","server_port":443,"password":"demo","network":"tcp",
            "tls":{"enabled":true},"transport":{"type":"httpupgrade","path":"/demo"}},
          {"type":"shadowsocks","server":"ss.example.org","server_port":8001,"method":"aes-256-gcm","password":"demo"},
          {"type":"direct","tag":"direct"}],
          "route":{"final":"direct"}}
        """;

    static void CheckForeignFormats(string[] args)
    {
        Check("Mihomo block and flow YAML with local policy isolation", () =>
        {
            foreach (var text in new[] { MixedYaml, Base64(MixedYaml) })
            {
                var parsed = XrayImport.Parse(text);
                Expect(parsed.Profiles.Count == 3 && parsed.Proposals.Count == 0 && parsed.Warnings.Count == 1);
                var first = parsed.Profiles[0];
                Expect(first.Name == "Riga #1" && !first.NodeTcpOnly && parsed.Profiles[1].NodeTcpOnly);
                Expect(first.Payload.Contains("origin.example.org") && !first.Payload.Contains("19999"));
                Expect(parsed.Profiles[1].Payload.Contains("demo123"));
            }
        });
        Check("Reject aliases, custom tags, duplicate keys and deep YAML", () =>
        {
            Reject(() => XrayImport.Parse(MixedYaml.Replace("- name:", "- &first name:")));
            Reject(() => XrayImport.Parse(MixedYaml.Replace("- name:", "- !example name:")));
            Reject(() => XrayImport.Parse(MixedYaml.Replace("mixed-port: 19999", "mixed-port: 19999\nmixed-port: 1")));
            Reject(() => XrayImport.Parse(MixedYaml + "\nextra: *missing"));
            Reject(() => XrayImport.Parse(MixedYaml + "\nextra: " + new string('[', 60) + "x" + new string(']', 60)));
        });
        Check("Sing-box transports retain SNI, HTTP Host and TCP-only settings", () =>
        {
            var parsed = XrayImport.Parse(MixedSing);
            Expect(parsed.Profiles.Count == 4 && parsed.Proposals.Count == 0);
            Expect(parsed.Profiles[0].Payload.Contains("edge.example.org") && parsed.Profiles[1].Payload.Contains("serviceName"));
            var p = parsed.Profiles[2];
            Expect(p.NodeTcpOnly && p.Protocol == "trojan");
            var rules = JsonNode.Parse(XrayConfig.Build(p, new Preferences(), new RoutingPolicy()))!["routing"]!["rules"]!.AsArray();
            Expect(rules.Any(rule => rule!["network"]?.ToString() == "udp" && rule["outboundTag"]?.ToString() == "block"));
        });
        Check("Foreign TLS verification settings, plugins and network constraints fail closed", () =>
        {
            var yaml = XrayImport.Parse(MixedYaml.Replace("tls: true", "tls: true\n    skip-cert-verify: true"));
            Expect(yaml.Profiles.Count == 2 && !yaml.Profiles.Any(n => n.Protocol == "vless"));
            var fake = JsonNode.Parse(MixedSing)!["outbounds"]![1]!;
            foreach (var field in new[] { "certificate_sha256", "certificate_path", "disable_sni", "insecure", "certificate_public_key_sha256" })
            {
                var suspect = fake.DeepClone();
                suspect["tls"]![field] = true;
                Reject(() => XrayImport.Parse(suspect.ToJsonString()));
            }
            foreach (string field in new[] { "plugin", "detour", "bind_interface", "domain_resolver", "plugin_opts" })
            {
                var suspect = fake.DeepClone();
                suspect[field] = "test";
                Reject(() => XrayImport.Parse(suspect.ToJsonString()));
            }
            Reject(() => XrayImport.Parse(Vless.Replace("#", "&pcs=example#")));
            Reject(() => XrayImport.Parse(Vless.Replace("#", "&headerType=http#")));
        });
        Check("Provider updates respect user settings and current node restrictions", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            Subscriptions.Merge(state, source, XrayImport.Parse(MixedYaml));
            var selected = state.Pick(0)!;
            selected.Mux = true;
            var update = Subscriptions.Merge(state, source, XrayImport.Parse(MixedYaml.Replace("udp: true", "udp: false")));
            Expect(update.Updated == 1 && selected.Mux && selected.NodeTcpOnly);
        });
        if (args.Length < 2 || args[0] != "--cores")
            return;
        var kit = new CoreKit(args[1]);
        foreach (var (format, source) in new[] { ("sing-box", MixedSing), ("Mihomo", MixedYaml) })
            foreach (var p in XrayImport.Parse(source).Profiles)
                Check("Core -test converted " + format + " " + p.TypeLabel, () =>
                {
                    var text = XrayConfig.Build(p, new Preferences(), new RoutingPolicy());
                    kit.ValidateAsync(p.Engine, text, CancellationToken.None).GetAwaiter().GetResult();
                });
    }
}
