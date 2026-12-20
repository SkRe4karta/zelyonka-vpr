using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Zelyonka.Lab;

if (args is ["record-host", var ip, var fingerprint, var path] && IPAddress.TryParse(ip, out var remote))
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(16));
    try { await StandKey.Record(remote, fingerprint, path, timeout.Token); Console.WriteLine("OK"); }
    catch (Exception ex) { Console.WriteLine(LabTests.Explain(ex)); Environment.ExitCode = 1; }
    return;
}
if (args is ["probe", var address] && IPAddress.TryParse(address, out var host))
{
    try { Console.WriteLine(await LabTests.PublicKey(host, CancellationToken.None)); }
    catch (Exception ex) { Console.WriteLine(LabTests.Explain(ex)); Environment.ExitCode = 1; }
    return;
}
if (args.Length % 2 != 0 || !args.Contains("--kit"))
{
    Console.WriteLine("Lab · probe <ip> | --kit <folder> [--vps IP --pin SHA256:...] [--laptop IP]");
    return;
}
var options = args.Chunk(2).ToDictionary(a => a[0], a => a[1]);
IPAddress? Address(string key) => options.TryGetValue(key, out var raw) ? IPAddress.Parse(raw) : null;
string Pin(string key)
{
    string value = options.GetValueOrDefault(key, "");
    if (value.Length != 0 && !Regex.IsMatch(value, @"\ASHA256:[A-Za-z0-9+/]{43}\z"))
        throw new ArgumentException("Expected SHA256 fingerprint");
    return value;
}
var kit = new CoreKit(Path.Combine(Path.GetFullPath(options["--kit"]), "cores"));
using (kit.OpenVerified(CoreKit.Xray)) { }
var vps = Address("--vps");
var laptop = Address("--laptop");
string pin = Pin("--pin");
var chain = options.GetValueOrDefault("--inet-input", "");
if (chain != "" && !Regex.IsMatch(chain, @"\A[A-Za-z][A-Za-z0-9_]{0,40}/[A-Za-z][A-Za-z0-9_]{0,40}\z"))
    throw new ArgumentException("Expected table/chain");
var deploy = vps == null ? null : new Deployment(vps, pin, kit);
var second = laptop != null && vps != null && options.ContainsKey("--key") ?
    new Laptop(laptop, vps, Pin("--laptop-pin"), options) : null;
bool adapterTests = second != null && options.GetValueOrDefault("--adapter-tests") == "on";
var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { Args = [], EnvironmentName = "Production" });
builder.Logging.ClearProviders();
builder.Configuration.Sources.Clear();
builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    k.Limits.MaxRequestBodySize = 16384;
    k.Listen(IPAddress.Loopback, 0);
});
var app = builder.Build();
var gate = new SemaphoreSlim(1);
string csrf = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
string FileText(string name)
{
    using var reader = new StreamReader(typeof(LabTests).Assembly.GetManifestResourceStream("Zelyonka.Lab.Web." + name)!);
    return reader.ReadToEnd();
}
var html = FileText("index.html").Replace("@CSRF@", csrf)
    .Replace("@VPS@", vps?.ToString() ?? "не задан")
    .Replace("@PIN@", pin == "" ? "Нет закреплённого ключа" : pin)
    .Replace("@CHAIN@", chain)
    .Replace("@INGRESS@", chain.Length == 0 ? "hidden" : "")
    .Replace("@LAPTOP_TESTS@", second == null ? "hidden" : "")
    .Replace("@ADAPTER_TESTS@", adapterTests ? "" : "hidden")
    .Replace("@LAPTOP@", laptop?.ToString() ?? "не задан");
var js = FileText("lab.js");
var css = FileText("lab.css");
app.Use(async (ctx, next) =>
{
    var request = ctx.Request;
    var headers = ctx.Response.Headers;
    headers.CacheControl = "no-store";
    headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
    headers.XContentTypeOptions = "nosniff";
    headers["Referrer-Policy"] = "no-referrer";
    string authority = "127.0.0.1:" + ctx.Connection.LocalPort;
    if (request.Host.Value != authority || request.QueryString.HasValue ||
        (request.Method != "GET" && (request.Method != "POST" || request.Headers.Origin != "http://" + authority ||
        request.Headers["X-Lab"] != csrf || !request.HasJsonContentType())))
    {
        ctx.Response.StatusCode = 403;
        return;
    }
    await next(ctx);
});
app.MapGet("/", () => Results.Text(html, "text/html; charset=utf-8"));
app.MapGet("/lab.js", () => Results.Text(js, "application/javascript; charset=utf-8"));
app.MapGet("/lab.css", () => Results.Text(css, "text/css; charset=utf-8"));
app.MapPost("/run/{task}", async Task<Outcome> (string task, HttpContext ctx) =>
{
    if (!gate.Wait(0)) return new("Дождитесь завершения текущей операции.", Ok: false);
    try
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            task == "install" ? app.Lifetime.ApplicationStopping : ctx.RequestAborted);
        limit.CancelAfter(TimeSpan.FromMinutes(task == "install" ? 14 : 4));
        var ct = limit.Token;
        var input = await ctx.Request.ReadFromJsonAsync<Input>(ct) ?? throw new JsonException();
        return task switch
        {
            "demo" or "xray" => new(await LabTests.SubscriptionCheck(kit, input.Secret, task == "demo", ct)),
            "laptop" when laptop != null => new("Ответ SSH · " + await LabTests.PublicKey(laptop, ct)),
            "live-wg" or "live-awg" or "live-rtc" or "live-xray" or "live-guest" or "live-transfer"
                when adapterTests && input.Confirm && second != null =>
                await second.Test(task, input, ct),
            "pc-login" or "pc-copy" or "pc-audit" or "pc-import" or "pc-sync" or "pc-guest-import" or "pc-wg" or "pc-awg" or "pc-rtc" or "pc-xray" or "pc-guest"
                when second != null => await second.Test(task[3..], input, ct),
            "vps" when vps != null => new("Ответ SSH · " + await LabTests.PublicKey(vps, ct)),
            "review" when deploy != null => await deploy.Review(input, ct),
            "rtc-guest" or "rtc-restore" or "rtc-check" when deploy != null => await deploy.GuestTrial(input, task, ct),
            "install" when deploy != null => await deploy.Install(input, ct),
            "status" when deploy != null => await deploy.Status(input, ct),
            "counters" when deploy != null => await deploy.Counters(input, ct),
            "measure" when deploy != null => await deploy.Measure(input, ct),
            "measure-bridge" when deploy != null && second != null => await deploy.MeasureBridge(second, input, ct),
            "measure-guest" when deploy != null && second != null => await deploy.GuestPath(second, input, ct),
            "peer" when deploy != null => await deploy.Peer(input, ct),
            "filtermap" when deploy != null => await deploy.FilterMap(input, ct),
            "ingress" when deploy != null && chain != "" => await deploy.Ingress(input, chain, ct),
            "rtc-restart" or "rtc-ice" or "rtc-auto" or "rtc-data" or "rtc-sei" or "rtc-light" or "rtc-single" or "rtc-small" or "rtc-vp8" or "rtc-60" or "rtc-video"
                when deploy != null => await deploy.Conference(input, task, ct),
            _ => new("Для этой операции нужен адрес в параметрах запуска.", Ok: false)
        };
    }
    catch (Exception e) { return new(LabTests.Explain(e), Ok: false); }
    finally { gate.Release(); }
});
await app.StartAsync();
Console.WriteLine("Lab · " + app.Urls.Single());
await app.WaitForShutdownAsync();
