using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Zelyonka.Core;

public sealed class CoreKit(string root)
{
    public const string SingBox = "sing-box.exe", Tun2Proxy = "tun2proxy.dll";
    public const string Xray = "xray.exe", Awg = "zv-awg.exe", Wintun = "wintun.dll", Rtc = "olcrtc.exe",
        RtcServer = "olcrtc-linux-amd64", AwgServer = "amneziawg-go",
        Guest = "zv-telemost.exe", GuestServer = "zv-telemost-linux-amd64";
    public static string MeetingFile(Profile p) => p.Rtc?.Guest == true ? Guest : Rtc;
    // Only for managing existing servers. Always deploy the current image.
    internal const string RtcServer100 = "5ADCA93CA2A04B8195C9059001E2C10B60B5740E8B10758EBAB6A04F2D6D8CC6";
    internal const string RtcServerRc5 = "9798F45F847DA72E288878B8131D286FE2130173A836497C06A9BFABFBAFE63D";
    internal const string RtcServer019 = "23FC8F37C55200BE61A04CE160BC420220033E92EBA370C893CED4CFA3F30AB4";
    // Read/operate a pre-existing, verified 0.18 deployment only. Local
    // execution and new installations require the current binaries.
    internal const string RtcServer018 = "C1DC873B137E9A510DD5FF89D5EA88A7A49784CCB6ACA102E5F1706740DA4848";
    // Used only to verify the running guest from releases 0.1.9 through 0.1.12.
    // Installation and local execution still require the current manifest.
    public const string GuestServerV1 = "63FC7A3D2C3B321F64AF4233F375AF2328ED579251C93E96EB1306A99E3C27FC";
    public const string GuestServerV2 = "A4FE987FE0D03F9043CC14EB3BF07B52ECC1C67A221C985E04D087346C8DDBA7";
    // The pre-rename image is still deployed on existing servers. It speaks
    // the same wire format. Keep the exact pin for management only.
    internal const string GuestServerRc1 = "D91FB909D6EBA56726618B81D7F64833BFBD18E66DA544A1009F0F82F3E6EBC3";
    public static string EngineFile(Engine engine) => engine == Engine.AmneziaWG ? Awg : Xray;
    private static readonly Dictionary<string, string> Pinned = new()
    {
        [SingBox] = "60B7336156E510111D69EBE58A82D3CEF4F96450EE1C4AA65927BD2C4BF4F663",
        [Tun2Proxy] = "32B5A6BC2F06B675867F1F41C5A65DE2CD74EB06B467FEF37D57B7AD663A8FA7",
        [Guest] = "4A9BDB4F36CE624ACC4EE18C0E6B08C84E4C0095E68475F5DB08EBCEA4C86A02",
        [GuestServer] = "5DB22E13D09BD09997D6FF8EC48405710F316BC67D34ED7908923F2B17B26A45",
        [Xray] = "1CA7A2CF61BA2C5D20B21A80D405B57933939751081CB289F07BD8DDF7CC3185",
        [Wintun] = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE",
        [Awg] = "C4BBCE32FA182C8C4BEC1131892DA2DC5343F5E4B314E3E649384B34E6F85FB1",
        [Rtc] = "3B453A39AAE6834719123068B77FE625077810BCD2BAE756B837E49CF48E786F",
        [RtcServer] = "257F46DBFDD36F96C4964982CB5E459E8A8D811C29F6D0902ACEA310BD1BA86B",
        [AwgServer] = "2BE735C9A27954F253CB2313464B7517F3833D17AC3974E11E486B2D1E34550B"
    };
    public static IEnumerable<string> Names => Pinned.Keys;
    public static string Digest(string file) => Pinned[file];
    // Release packages compress only Linux images. Local builds still use the
    // original files from Prepare-Cores. Never resolve a Windows executable to a bundle.
    private static int ServerBytes(string file) => file switch
    {
        RtcServer => 34910368,
        GuestServer => 11358368,
        AwgServer => 3440800,
        _ => 0
    };

    public string Location(string file)
    {
        var path = Path.GetFullPath(Path.Combine(root, file));
        return ServerBytes(file) > 0 && File.Exists(path + ".br") ? path + ".br" : path;
    }

    public Stream OpenVerified(string file)
    {
        if (!Pinned.TryGetValue(file, out var expected))
            throw new ClientException("Неизвестный компонент.");
        var path = Location(file);
        if (!File.Exists(path))
            throw new ClientException($"Компонент {file} не найден. Восстановите папку cores из сборки.");
        Stream handle = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (path.EndsWith(".br", StringComparison.Ordinal))
                handle = UnpackImage(handle, ServerBytes(file));
            if (handle.Length > 128 * 1024 * 1024 || Convert.ToHexString(SHA256.HashData(handle)) != expected)
                throw new ClientException($"Контрольная сумма {file} не совпадает. Запуск запрещён.");
            handle.Position = 0;
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    // The deploy path needs a seekable input. Bound both compressed and expanded
    // lengths before hashing the original bytes. No unpacked image is left on disk.
    private static MemoryStream UnpackImage(Stream source, int length)
    {
        using (source)
        {
            try
            {
                if (source.Length == 0 || source.Length > length) throw new InvalidDataException();
                using var decoder = new BrotliStream(source, CompressionMode.Decompress, leaveOpen: true);
                var bytes = GC.AllocateUninitializedArray<byte>(length);
                decoder.ReadExactly(bytes);
                if (decoder.ReadByte() != -1) throw new InvalidDataException();
                return new MemoryStream(bytes, writable: false);
            }
            catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException or InvalidOperationException)
            {
                throw new ClientException("Серверный компонент повреждён. Восстановите папку cores из сборки.");
            }
        }
    }

    public ProcessStartInfo StartInfo(string file, params string[] args)
    {
        if (file != Xray && file != Awg && file != Rtc && file != Guest && file != SingBox)
            throw new ClientException("Ядро не поддерживается в Windows.");
        var info = new ProcessStartInfo(Location(file))
        {
            WorkingDirectory = Path.GetFullPath(root),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            StandardInputEncoding = new UTF8Encoding(false),
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        foreach (string arg in args)
            info.ArgumentList.Add(arg);
        // Keep configuration and proxy variables inherited from the shell out of the transport.
        foreach (string name in info.Environment.Keys.ToArray())
            if (name.StartsWith("xray", StringComparison.OrdinalIgnoreCase) || name.StartsWith("v2ray", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("_proxy", StringComparison.OrdinalIgnoreCase) || name.StartsWith("olcrtc", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("ZV_TELEMOST_RECOVERY_DOH", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("ZV_TELEMOST_UPLINK", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("GODEBUG", StringComparison.OrdinalIgnoreCase) || name.StartsWith("SING_", StringComparison.OrdinalIgnoreCase))
                info.Environment.Remove(name);
        return info;
    }

    // A redirected anonymous pipe may be blocked inside a synchronous flush.
    // Limit this phase independently of the listener/adapter readiness timeout.
    public static async Task SendConfigAsync(Process child, string config, CancellationToken cancel)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        using var stop = limit.Token.Register(() =>
        {
            try { if (!child.HasExited) child.Kill(); }
            catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        });
        try
        {
            await child.StandardInput.WriteAsync(config.AsMemory(), limit.Token).ConfigureAwait(false);
            await child.StandardInput.FlushAsync(limit.Token).ConfigureAwait(false);
            child.StandardInput.Close();
            limit.Token.ThrowIfCancellationRequested();
        }
        catch (Exception e) when (limit.IsCancellationRequested && e is IOException or OperationCanceledException)
        {
            cancel.ThrowIfCancellationRequested();
            throw new ClientException("Ядро не приняло настройки за 15 секунд.");
        }
    }

    public async Task ValidateAsync(Engine engine, string config, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        var file = EngineFile(engine);
        using var locked = OpenVerified(file);
        cancel.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var process = new Process { StartInfo = StartInfo(file, "run", "-test", "-format", "json", "-config", "stdin:") };
        if (!process.Start())
            throw new ClientException("Не удалось запустить проверку ядра.");
        // The synchronous StandardOutput/StandardError getters transfer
        // ownership of the readers to the caller, even for asynchronous reads.
        using var outputReader = process.StandardOutput;
        using var errorReader = process.StandardError;
        try
        {
            var output = outputReader.BaseStream.CopyToAsync(Stream.Null, 8192, timeout.Token);
            var errors = errorReader.BaseStream.CopyToAsync(Stream.Null, 8192, timeout.Token);
            await SendConfigAsync(process, config, timeout.Token).ConfigureAwait(false);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            await Task.WhenAll(output, errors).ConfigureAwait(false);
            if (process.ExitCode != 0)
                throw new ClientException($"Ядро {file} отклонило настройки. Код {process.ExitCode}. Проверьте транспорт и маршруты.");
        }
        finally
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
            try { process.StandardInput.Dispose(); }
            catch (IOException) { } // A canceled write can leave a broken pipe.
        }
    }
}
