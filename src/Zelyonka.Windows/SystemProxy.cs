using System.Runtime.InteropServices;

namespace Zelyonka.Windows;

// WinINet default LAN connection only. A PAC URL stays in place, with auto-config
// flags temporarily disabled. Never overwrite proxy edits made by a different program.
internal sealed class SystemProxy : IDisposable
{
    internal sealed record Snapshot(int Flags, string Server, string Bypass);
    internal sealed record Undo(Snapshot Before, Snapshot Applied);
    private static readonly string Marker = Path.Combine(ProfileVault.Root, "proxy.vprdata");
    private bool owns;
    internal Snapshot Before { get; }
    private readonly Snapshot applied;

    internal SystemProxy(int port, Snapshot? expected)
    {
        Validate.Number(port.ToString(), "Порт", 1024, 65535);
        Recover();
        var before = Before = Read();
        RequireUnchanged(expected, before);
        var after = applied = new Snapshot(3, $"127.0.0.1:{port}", "localhost;127.*;[::1]");
        if (Same(before, after))
            throw new ClientException("Этот адрес уже назначен системным прокси. Сначала проверьте настройки Windows.");
        Directory.CreateDirectory(ProfileVault.Root);
        ProfileVault.Atomic(Marker, ProfileVault.Protect(new Undo(before, after)));
        try
        {
            Write(after);
            if (!Same(Read(), after))
                throw new ClientException("Windows не применила адрес локального прокси.");
            owns = true;
        }
        catch { Recover(); throw; }
    }
    internal static void RequireUnchanged(Snapshot? expected, Snapshot current)
    {
        if (expected != null && !Same(expected, current))
            throw new ClientException("Параметры прокси Windows изменены. Проверьте их перед подключением.", false);
    }
    internal void RequireOwnership() => RequireUnchanged(applied, Read());
    internal static bool Same(Snapshot one, Snapshot other) => one.Flags == other.Flags && one.Server.Equals(other.Server, StringComparison.OrdinalIgnoreCase) &&
        one.Bypass.Equals(other.Bypass, StringComparison.OrdinalIgnoreCase);
    internal static bool Recover()
    {
        if (!File.Exists(Marker))
            return false;
        var undo = ProfileVault.Decrypt<Undo>(File.ReadAllBytes(Marker));
        var current = Read();
        if (!Same(undo.Applied, current))
        {
            if (Same(current, undo.Before))
                File.Delete(Marker);
            else
                File.Move(Marker, Marker + "." + Guid.NewGuid().ToString("N") + ".old");
            return false;
        }
        Write(undo.Before);
        if (!Same(Read(), undo.Before))
            throw new ClientException("Проверьте параметры прокси Windows. Восстановление не подтверждено.");
        File.Delete(Marker);
        return true;
    }
    public void Dispose()
    {
        if (owns)
        {
            Recover();
            owns = false;
        }
    }

    private static Snapshot Read()
    {
        try
        {
            return Change(null, 10);
        }
        catch (ClientException) { return Change(null, 1); }
    }
    private static void Write(Snapshot proxy)
    {
        _ = Change(proxy, 1);
        _ = InternetSetOptionW(0, 39, 0, 0);
        _ = InternetSetOptionW(0, 37, 0, 0);
    }
    private static Snapshot Change(Snapshot? desired, int flagsId)
    {
        int step = Marshal.SizeOf<Option>(), size = Marshal.SizeOf<OptionList>();
        var memory = Marshal.AllocHGlobal(step * 3);
        nint server = 0, bypass = 0;
        try
        {
            if (desired != null)
            {
                server = Marshal.StringToHGlobalUni(desired.Server);
                bypass = Marshal.StringToHGlobalUni(desired.Bypass);
            }
            var list = new OptionList { Size = size, Count = 3, Options = memory };
            Marshal.StructureToPtr(new Option { Key = flagsId, Value = desired?.Flags ?? 0 }, memory, false);
            Marshal.StructureToPtr(new Option { Key = 2, Value = server }, memory + step, false);
            Marshal.StructureToPtr(new Option { Key = 3, Value = bypass }, memory + step * 2, false);
            if (desired != null)
            {
                if (!Set(0, 75, ref list, size))
                    throw new ClientException("Запись параметров прокси Windows запрещена.");
                return desired;
            }
            if (!InternetQueryOptionW(0, 75, ref list, ref size))
                throw new ClientException("Не удалось получить текущие параметры прокси Windows.");
            int flags = (int)Marshal.PtrToStructure<Option>(memory).Value;
            server = Marshal.PtrToStructure<Option>(memory + step).Value;
            bypass = Marshal.PtrToStructure<Option>(memory + step * 2).Value;
            return new Snapshot(flags, Marshal.PtrToStringUni(server) ?? "", Marshal.PtrToStringUni(bypass) ?? "");
        }
        finally
        {
            Marshal.FreeHGlobal(memory);
            if (desired != null)
            {
                Marshal.FreeHGlobal(server);
                Marshal.FreeHGlobal(bypass);
            }
            else
            {
                if (server != 0)
                    GlobalFree(server);
                if (bypass != 0)
                    GlobalFree(bypass);
            }
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct OptionList
    {
        internal int Size; internal nint Connection; internal int Count, Error; internal nint Options;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Option
    {
        internal int Key; internal nint Value;
    }
    [DllImport("wininet.dll", ExactSpelling = true)] private static extern bool InternetQueryOptionW(nint h, int option, ref OptionList data, ref int length);
    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", ExactSpelling = true)] private static extern bool Set(nint h, int option, ref OptionList data, int length);
    [DllImport("wininet.dll", ExactSpelling = true)] private static extern bool InternetSetOptionW(nint h, int option, nint data, int length);
    [DllImport("kernel32.dll")] private static extern nint GlobalFree(nint pointer);
}
