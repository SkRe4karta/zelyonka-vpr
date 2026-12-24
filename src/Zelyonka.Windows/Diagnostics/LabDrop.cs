using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Zelyonka.Windows;

// Read existing events only. No capturing, audit-policy changes, output
// files, user-supplied arguments, or logging of network event contents.
internal static class LabDrop
{
    private const int MaxChars = 32768;

    internal static async Task<bool> WasBlocked(int localPort, ulong filterId, DateTimeOffset sent, CancellationToken ct)
    {
        if (filterId == 0 || localPort is < 1 or > 65535 || Environment.ProcessPath is not { } exe)
            return false;
        foreach (int delay in new[] { 250, 650, 1200 })
        {
            await Task.Delay(delay, ct);
            var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true,
                WorkingDirectory = Environment.SystemDirectory,
                RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8,
                ArgumentList = { "wfp", "show", "netevents", "file=-", "protocol=17", "remoteaddr=1.1.1.1",
                    "remoteport=53", "localport=" + localPort.ToString(CultureInfo.InvariantCulture), "appid=" + exe,
                    "timewindow=10" }
            };
            using var tool = Process.Start(info);
            if (tool == null) return false;
            try
            {
                var drain = tool.StandardError.BaseStream.CopyToAsync(Stream.Null, ct);
                var buffer = new char[MaxChars + 1];
                int n = await tool.StandardOutput.ReadBlockAsync(buffer, ct);
                if (n > MaxChars) return false;
                await tool.WaitForExitAsync(ct);
                await drain;
                if (tool.ExitCode == 0 && Matches(new string(buffer, 0, n), localPort, filterId, sent, DateTimeOffset.UtcNow))
                    return true;
            }
            finally
            {
                if (!tool.HasExited)
                {
                    try { tool.Kill(); } catch (InvalidOperationException) { }
                }
            }
        }
        return false;
    }

    internal static bool Matches(string xml, int localPort, ulong filterId, DateTimeOffset sent, DateTimeOffset now)
    {
        if (xml.Length > MaxChars || filterId == 0 || localPort is < 1 or > 65535 || now < sent) return false;
        try
        {
            using var text = new StringReader(xml.TrimStart('\uFEFF', '\r', '\n', ' ', '\t'));
            using var reader = XmlReader.Create(text, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxChars
            });
            var doc = XDocument.Load(reader);
            if (doc.Root is not { } root || root.Name.LocalName != "netEvents") return false;
            var ns = root.Name.Namespace;
            foreach (var item in root.Elements(ns + "item"))
            {
                if ((string?)item.Element(ns + "type") is not ("FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP" or "FWPM_NET_EVENT_TYPE_CLASSIFY_DROP") ||
                    item.Element(ns + "header") is not { } header || item.Element(ns + "classifyDrop") is not { } drop)
                    continue;
                if ((string?)header.Element(ns + "ipProtocol") != "17" ||
                    (string?)header.Element(ns + "remoteAddrV4") != "1.1.1.1" ||
                    (string?)header.Element(ns + "remotePort") != "53" ||
                    (string?)header.Element(ns + "localPort") != localPort.ToString(CultureInfo.InvariantCulture) ||
                    (string?)drop.Element(ns + "filterId") != filterId.ToString(CultureInfo.InvariantCulture) ||
                    (string?)drop.Element(ns + "msFwpDirection") != "MS_FWP_DIRECTION_OUT")
                    continue;
                if (DateTimeOffset.TryParse((string?)header.Element(ns + "timeStamp"), CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal, out var stamp) &&
                    stamp >= sent.AddMilliseconds(-100) && stamp <= now.AddMilliseconds(100)) return true;
            }
        }
        catch (XmlException) { }
        return false;
    }
}
