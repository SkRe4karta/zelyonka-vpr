using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Zelyonka.Windows;

// fwpmtypes.h and fwpmu.h. One dynamic, outbound-only WFP sublayer per broker.
// Permits do not set CLEAR_ACTION_RIGHT and therefore respect other firewall providers.
internal sealed class WfpGuard : IDisposable
{
    private static readonly Guid Connect4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid Connect6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid Flags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid Protocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid LocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid RemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid RemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid AppId = new("d78e1e87-8644-4ea5-9437-d809ec6fc971");
    private static readonly Guid LocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid NextHop = new("93ae8f5b-7f6f-4719-98c8-1429ef29ef04");
    private const uint Permit = 0x1002, Block = 0x1001, U8 = 1, U16 = 2, U64 = 4, BlobType = 12;
    private readonly Guid subLayer = Guid.NewGuid();
    private nint engine;
    private readonly List<ulong> adapterIds = [];
    private readonly nint label = Marshal.StringToHGlobalUni("zelyonka vpr");
    private bool disposed;

    internal static bool LayoutValid => Environment.Is64BitProcess && Marshal.SizeOf<Session>() == 72 &&
        Marshal.SizeOf<Sublayer>() == 72 && Marshal.SizeOf<Filter>() == 200 && Marshal.SizeOf<Condition>() == 40 &&
        Marshal.OffsetOf<Filter>(nameof(Filter.Conditions)).ToInt64() == 120 && Marshal.SizeOf<Value>() == 16;

    internal WfpGuard(CoreKit kit, Profile profile, RoutingPolicy policy, Preferences settings)
    {
        try
        {
            if (!LayoutValid || !OperatingSystem.IsWindowsVersionAtLeast(10))
                throw new ClientException("Нужна 64-разрядная Windows 10 или 11.");
            var session = new Session { Display = new Display { Name = label }, Flags = 1, Timeout = 4000 };
            Check(FwpmEngineOpen0(0, 10, 0, ref session, out engine));
            Transaction(() =>
            {
                var layer = new Sublayer { Key = subLayer, Display = new Display { Name = label }, Weight = 0x7000 };
                Check(FwpmSubLayerAdd0(engine, ref layer, 0));
                var bypass = GuardRules.ProvenBypass(policy, settings.AllowLan).Take(2049).ToArray();
                if (bypass.Length > 2048)
                    throw new ClientException("Слишком много исключений для защиты при обрыве. Объедините диапазоны портов.");
                foreach (var family in new[] { Connect4, Connect6 })
                {
                    bool v6 = family == Connect6;
                    Add(family, Block, 0);
                    // Loopback, DHCP and IPv6 neighbor discovery.
                    Add(family, Permit, 15, new Condition(Flags, 3, 1, 6));
                    Add(family, Permit, 15, new Condition(Protocol, U8, 17), new Condition(LocalPort, U16, v6 ? 546 : 68), new Condition(RemotePort, U16, v6 ? 547 : 67));
                    if (v6)
                        foreach (int type in new[] { 130, 131, 132, 133, 134, 135, 136, 143 })
                            Add(family, Permit, 15, new Condition(Protocol, U8, 58), new Condition(LocalPort, U16, type));
                    AllowApp(family, kit.Location(CoreKit.EngineFile(profile.Engine)), 14, []);
                    if (profile.Engine == Engine.OlcRtc)
                        AllowApp(family, kit.Location(CoreKit.Rtc), 14, []);
                    // No raw DNS fallback to the physical network through a direct exception.
                    foreach (int port in new[] { 53, 853 })
                        Add(family, Block, 10, new Condition(RemotePort, U16, port));
                    if (profile.BlockQuic)
                        Add(family, Block, 10, new Condition(Protocol, U8, 17), new Condition(RemotePort, U16, 443));
                    if (!v6 || settings.UseIPv6)
                        foreach (var rule in bypass)
                            AllowRule(family, rule);
                }
            });
        }
        catch { Dispose(); throw; }
    }

    internal void Attach(string alias)
    {
        Check(ConvertInterfaceAliasToLuid(alias, out ulong luid));
        using var buffer = new Memory();
        var ptr = buffer.Store(luid);
        Transaction(() =>
        {
            foreach (var family in new[] { Connect4, Connect6 })
                adapterIds.Add(Add(family, Permit, 13, new Condition(LocalInterface, U64, ptr), new Condition(NextHop, U64, ptr)));
        });
    }
    internal void Detach()
    {
        if (adapterIds.Count == 0)
            return;
        Transaction(() => { foreach (ulong id in adapterIds) Check(FwpmFilterDeleteById0(engine, id)); });
        adapterIds.Clear();
    }

    private void AllowRule(Guid family, RouteRule rule)
    {
        using var memory = new Memory();
        List<Condition> conditions = [];
        if (rule.Transport != "")
            conditions.Add(new Condition(Protocol, U8, rule.Transport == "tcp" ? 6 : 17));
        if (rule.PortRange != "")
        {
            var ports = rule.Ports();
            if (ports.Low == ports.High)
                conditions.Add(new Condition(RemotePort, U16, ports.Low));
            else
            {
                var range = new PortSpan { From = new Value(U16, ports.Low), To = new Value(U16, ports.High) };
                conditions.Add(new Condition(RemotePort, 0x102, memory.Store(range), 5));
            }
        }
        if (rule.Kind == RuleKind.Application)
        {
            if (File.Exists(rule.Value))
                AllowApp(family, rule.Value, 6, conditions);
            return;
        }
        IPNetwork net = Networks.Parse(rule.Value);
        bool v6 = net.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6;
        if (v6 != (family == Connect6))
            return;
        var bytes = net.BaseAddress.GetAddressBytes();
        if (v6)
        {
            var ptr = memory.Allocate(17);
            Marshal.Copy(bytes, 0, ptr, 16);
            Marshal.WriteByte(ptr, 16, (byte)net.PrefixLength);
            conditions.Add(new Condition(RemoteAddress, 0x101, ptr));
        }
        else
        {
            var addr = new Prefix4
            {
                Address = BinaryPrimitives.ReadUInt32BigEndian(bytes),
                Mask = net.PrefixLength == 0 ? 0 : uint.MaxValue << (32 - net.PrefixLength)
            };
            conditions.Add(new Condition(RemoteAddress, 0x100, memory.Store(addr)));
        }
        Add(family, Permit, 6, conditions.ToArray());
    }
    private void AllowApp(Guid layer, string path, int weight, List<Condition> other)
    {
        Check(FwpmGetAppIdFromFileName0(path, out var id));
        try
        {
            Add(layer, Permit, weight, [new Condition(AppId, BlobType, id), .. other]);
        }
        finally { FwpmFreeMemory0(ref id); }
    }
    private ulong Add(Guid layer, uint action, int weight, params Condition[] conditions)
    {
        using var memory = new Memory();
        int n = Marshal.SizeOf<Condition>();
        nint ptr = conditions.Length == 0 ? 0 : memory.Allocate(conditions.Length * n);
        for (int i = 0; i < conditions.Length; i++)
            Marshal.StructureToPtr(conditions[i], ptr + i * n, false);
        var filter = new Filter
        {
            Key = Guid.NewGuid(),
            Display = new Display { Name = label },
            Layer = layer,
            Sublayer = subLayer,
            Weight = new Value(U8, weight),
            Count = (uint)conditions.Length,
            Conditions = ptr,
            ActionType = action
        };
        Check(FwpmFilterAdd0(engine, ref filter, 0, out var id));
        return id;
    }
    private void Transaction(Action build)
    {
        Check(FwpmTransactionBegin0(engine, 0));
        try
        {
            build();
            Check(FwpmTransactionCommit0(engine));
        }
        catch { FwpmTransactionAbort0(engine); throw; }
    }
    private static void Check(uint code)
    {
        if (code != 0)
            throw new ClientException($"Не удалось применить защиту Windows WFP (0x{code:X8}).");
    }
    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        if (engine != 0)
        {
            FwpmEngineClose0(engine);
            engine = 0;
        }
        Marshal.FreeHGlobal(label);
    }
    private sealed class Memory : IDisposable
    {
        private readonly List<nint> allocated = [];
        public nint Allocate(int bytes)
        {
            var p = Marshal.AllocHGlobal(bytes);
            allocated.Add(p);
            return p;
        }
        public nint Store<T>(T value) where T : unmanaged
        {
            var ptr = Allocate(Marshal.SizeOf<T>());
            Marshal.StructureToPtr(value, ptr, false);
            return ptr;
        }
        public void Dispose()
        {
            foreach (var p in allocated)
                Marshal.FreeHGlobal(p);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Display
    {
        public nint Name, Description;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public uint Size; public nint Data;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Session
    {
        public Guid Key; public Display Display; public uint Flags, Timeout, ProcessId; public nint Sid, Username; public int Kernel;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Sublayer
    {
        public Guid Key; public Display Display; public uint Flags; public nint Provider; public DataBlob Data; public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Prefix4
    {
        public uint Address, Mask;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Value(uint type, nint data)
    {
        public uint Type = type; public nint Data = data;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct PortSpan
    {
        public Value From, To;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Condition(Guid key, uint type, nint data, uint match = 0)
    {
        public Guid Field = key; public uint Match = match; public Value Value = new(type, data);
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Filter
    {
        public Guid Key; public Display Display; public uint Flags; public nint Provider; public DataBlob Data;
        public Guid Layer, Sublayer; public Value Weight; public uint Count; public nint Conditions;
        public uint ActionType; public Guid FilterType; public uint Align; public Guid Context; public nint Reserved;
        public ulong FilterId; public Value EffectiveWeight;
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
