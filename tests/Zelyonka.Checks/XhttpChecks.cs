using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    const string Extra = """{"noGRPCHeader":true,"scMaxEachPostBytes":1000000,"scMaxBufferedPosts":8,"scMinPostsIntervalMs":"10-25","xmux":{"maxConnections":"2-4","hMaxRequestTimes":"600-900","hKeepAlivePeriod":15}}""";
    static string Xhttp(string extra) => $"vless://{Id}@vpn.example.org:443?security=tls&type=xhttp&path=%2Fservice&mode=auto&extra=" + Uri.EscapeDataString(extra);
    static void CheckXhttp()
    {
        Check("Sanitized XHTTP limits survive link, JSON and runtime", () =>
        {
            var p = XrayImport.Parse(Xhttp(Extra)).Profiles.Single();
            var clean = JsonNode.Parse(p.Payload)!["streamSettings"]!["xhttpSettings"]!;
            Expect(clean["extra"] == null && clean["scMinPostsIntervalMs"]!.ToString() == "10-25");
            Expect(clean["xmux"]!["maxConnections"]!.ToString() == "2-4");
            var second = XrayImport.Parse(p.Payload).Profiles.Single();
            var root = JsonNode.Parse(XrayConfig.Build(second, new(), new()))!;
            var outbound = root["outbounds"]!.AsArray().First(o => o!["tag"]!.ToString() == "vpn");
            Expect(JsonNode.DeepEquals(clean, outbound!["streamSettings"]!["xhttpSettings"]));
            var json = JsonNode.Parse(p.Payload)!;
            json["streamSettings"]!["xhttpSettings"] = new JsonObject { ["extra"] = JsonNode.Parse(Extra), ["mode"] = "auto", ["path"] = "/service", ["host"] = "" };
            Expect(JsonNode.DeepEquals(JsonNode.Parse(p.Payload), JsonNode.Parse(XrayImport.Parse(json.ToJsonString()).Profiles.Single().Payload)));
        });
        Check("Reject nested XHTTP connections, headers and out-of-policy values", () =>
        {
            foreach (var bad in new[]{
                """{"downloadSettings":{"address":"other.example"}}""",
                """{"headers":{"Cookie":"test"}}""",
                """{"scMaxEachPostBytes":2000000000}""",
                """{"scMaxBufferedPosts":"2-10"}""",
                """{"scMinPostsIntervalMs":"5-2"}""",
                """{"xmux":{"maxConnections":2,"maxConcurrency":3}}""",
                """{"xmux":{"maxConnections":"0-9"}}""",
                """{"xmux":{"maxConcurrency":500000}}""",
                """{"xmux":{"hKeepAlivePeriod":-2}}""",
                """{"xmux":{"maxConcurrency":1,"maxConcurrency":4}}""",
                """{"extra":{"scMaxEachPostBytes":10}}""",
                """{"noSSEHeader":"sure"}""","[]","null"
            })
                Reject(() => XrayImport.Parse(Xhttp(bad)));
            Reject(() => XrayImport.Parse(Xhttp(Extra).Replace("type=xhttp", "type=ws")));
        });
        Check("Reject UNC, device paths and alternate streams in app rules", () =>
        {
            foreach (var value in new[] { @"\\share\folder\file.exe", "//server/share/test.exe", @"\\?\C:\file.exe", @"C:\a.txt:payload.exe", "app.exe" })
                Reject(() => new RouteRule { Kind = RuleKind.Application, Value = value }.Normalize());
            var rule = new RouteRule { Kind = RuleKind.Application, Value = "c:/Program Files/Example/App.exe" };
            rule.Normalize();
            Expect(rule.Value == @"C:\Program Files\Example\App.exe");
        });
    }
}
