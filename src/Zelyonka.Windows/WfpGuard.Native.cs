using System.Runtime.InteropServices;
using System.Net.NetworkInformation;

namespace Zelyonka.Windows;

// Only the desktop project links these entry points. Tests link the same
// filter builder against an in-memory implementation of this boundary.
internal sealed partial class WfpGuard
{
    // Read-only checks for --audit. These calls don't open the filtering
    // engine, register a filter or create an interface.
    internal static void AuditBindings(CoreKit kit)
    {
        foreach (string file in new[] { CoreKit.Xray, CoreKit.Awg, CoreKit.Rtc, CoreKit.Guest })
        {
            using var locked = kit.OpenVerified(file);
            Check(FwpmGetAppIdFromFileName0(kit.Location(file), out var id), WfpStep.AppPath);
            try
            {
                var blob = Marshal.PtrToStructure<DataBlob>(id);
                if (blob.Size == 0 || blob.Data == 0)
                    throw new InvalidOperationException("Empty Windows application identifier");
            }
            finally { FwpmFreeMemory0(ref id); }
        }
        var loopback = NetworkInterface.GetAllNetworkInterfaces().First(i => i.NetworkInterfaceType == NetworkInterfaceType.Loopback);
        Check(ConvertInterfaceAliasToLuid(loopback.Name, out ulong luid), WfpStep.ResolveAdapter);
        if (luid == 0)
            throw new InvalidOperationException("Missing loopback LUID");
    }

    private const string Lib = "fwpuclnt.dll";
    [DllImport(Lib)] private static extern uint FwpmEngineOpen0(nint server, uint auth, nint identity, ref Session session, out nint handle);
    [DllImport(Lib)] private static extern uint FwpmEngineClose0(nint handle);
    [DllImport(Lib)] private static extern uint FwpmTransactionBegin0(nint handle, uint flags);
    [DllImport(Lib)] private static extern uint FwpmTransactionCommit0(nint handle);
    [DllImport(Lib)] private static extern uint FwpmTransactionAbort0(nint handle);
    [DllImport(Lib)] private static extern uint FwpmSubLayerAdd0(nint handle, ref Sublayer sublayer, nint descriptor);
    [DllImport(Lib)] private static extern uint FwpmFilterAdd0(nint handle, ref Filter filter, nint descriptor, out ulong id);
    [DllImport(Lib)] private static extern uint FwpmFilterDeleteById0(nint handle, ulong id);
    [DllImport(Lib, CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern uint FwpmGetAppIdFromFileName0(string path, out nint id);
    [DllImport(Lib)] private static extern void FwpmFreeMemory0(ref nint ptr);
    [DllImport("iphlpapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern uint ConvertInterfaceAliasToLuid(string alias, out ulong luid);
}
