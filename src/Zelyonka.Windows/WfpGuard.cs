using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Zelyonka.Windows;

// fwpmtypes.h and fwpmu.h. One dynamic, outbound-only WFP sublayer per broker.
// Permits do not set CLEAR_ACTION_RIGHT and therefore respect other firewall providers.
internal sealed partial class WfpGuard : IDisposable
{
    private static readonly Guid Connect4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid Connect6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid Flags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid Protocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid LocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    private static readonly Guid RemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid RemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid AppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid LocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    private static readonly Guid NextHop = new("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
    private const uint Permit = 0x1002, Block = 0x1001, U8 = 1, U16 = 2, U64 = 4, BlobType = 12;
    private readonly Guid subLayer = Guid.NewGuid();
    private nint engine;
    internal ulong DnsBlockV4 { get; private set; }
    private readonly List<ulong> adapterIds = [];
    private readonly nint label = Marshal.StringToHGlobalUni(ClientProduct.Title);
    private bool disposed;

    internal static bool LayoutValid => Environment.Is64BitProcess && Marshal.SizeOf<Session>() == 72 &&
        Marshal.SizeOf<Sublayer>() == 72 && Marshal.SizeOf<Filter>() == 200 && Marshal.SizeOf<Condition>() == 40 &&
        Marshal.OffsetOf<Filter>(nameof(Filter.Conditions)).ToInt64() == 120 && Marshal.SizeOf<Value>() == 16 &&
        Marshal.OffsetOf<Filter>(nameof(Filter.Layer)).ToInt64() == 64 &&
        Marshal.OffsetOf<Filter>(nameof(Filter.ActionType)).ToInt64() == 128 &&
        Marshal.OffsetOf<Condition>(nameof(Condition.Value)).ToInt64() == 24 &&
        Marshal.OffsetOf<Value>(nameof(Value.Data)).ToInt64() == 8 &&
        Marshal.SizeOf<DataBlob>() == 16 && Marshal.SizeOf<PortSpan>() == 32 && Marshal.SizeOf<Prefix4>() == 8;

    internal WfpGuard(CoreKit kit, Profile profile, RoutingPolicy policy, Preferences settings)
    {
        try
        {
            if (!LayoutValid || !OperatingSystem.IsWindowsVersionAtLeast(10))
                throw new ClientException("Нужна 64-разрядная Windows 10 или 11.");
            var session = new Session { Display = new Display { Name = label }, Flags = 1, Timeout = 4000 };
            Check(FwpmEngineOpen0(0, 10, 0, ref session, out engine), WfpStep.Open);
            Transaction(() =>
            {
                var layer = new Sublayer { Key = subLayer, Display = new Display { Name = label }, Weight = 0x7000 };
                Check(FwpmSubLayerAdd0(engine, ref layer, 0), WfpStep.Sublayer);
                var bypass = GuardRules.ProvenBypass(policy, settings.AllowLan).Take(2049).ToArray();
                if (bypass.Length > 2048)
                    throw new ClientException("Слишком много исключений для защиты при обрыве. Объедините диапазоны портов.");
                foreach (var family in new[] { Connect4, Connect6 })
                {
                    bool v6 = family == Connect6;
                    Add(family, Block, 0, WfpStep.DefaultBlock);
                    // Loopback, DHCP and IPv6 neighbor discovery.
                    Add(family, Permit, 15, WfpStep.Loopback, new Condition(Flags, 3, 1, 6));
                    Add(family, Permit, 15, WfpStep.Dhcp, new Condition(Protocol, U8, 17), new Condition(LocalPort, U16, v6 ? 546 : 68), new Condition(RemotePort, U16, v6 ? 547 : 67));
                    if (v6)
                        foreach (int type in new[] { 130, 131, 132, 133, 134, 135, 136, 143 })
                            Add(family, Permit, 15, WfpStep.Discovery, new Condition(Protocol, U8, 58), new Condition(LocalPort, U16, type));
                    AllowApp(family, kit.Location(CoreKit.EngineFile(profile.Engine)), profile.Engine == Engine.OlcRtc ? 14 : 15, WfpStep.Core, []);
                    if (profile.Engine == Engine.OlcRtc)
                        AllowApp(family, kit.Location(CoreKit.MeetingFile(profile)), 14, WfpStep.Conference, []);
                    // No raw DNS fallback to the physical network through a direct exception.
                    foreach (int port in new[] { 53, 853 })
                    {
                        var filterId = Add(family, Block, 10, WfpStep.Dns, new Condition(RemotePort, U16, port));
                        if (!v6 && port == 53) DnsBlockV4 = filterId;
                    }
                    // For automatic web compatibility let sockets on the attached
                    // TUN reach Xray's silent UDP/443 sink. A hard error on the
                    // browser socket can fail an existing QUIC request instead
                    // of letting the HTTP/TCP race finish. The guard still denies
                    // physical egress above direct exceptions (6), even during
                    // reconnect. Keep an explicit block above the adapter permit.
                    if (profile.RejectClientQuic)
                        Add(family, Block, profile.BlockQuic && profile.Engine != Engine.OlcRtc ? 14 : 12, WfpStep.Quic,
                            new Condition(Protocol, U8, 17), new Condition(RemotePort, U16, 443));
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
        Check(ConvertInterfaceAliasToLuid(alias, out ulong luid), WfpStep.ResolveAdapter);
        using var buffer = new Memory();
        var ptr = buffer.Store(luid);
        // IDs from an aborted WFP transaction no longer identify live filters.
        // Publish the pair only after both families and the commit succeed.
        var staged = new List<ulong>(2);
        Transaction(() =>
        {
            foreach (var family in new[] { Connect4, Connect6 })
                staged.Add(Add(family, Permit, 13, WfpStep.Attach, new Condition(LocalInterface, U64, ptr), new Condition(NextHop, U64, ptr)));
        });
        adapterIds.AddRange(staged);
    }
    internal void Detach()
    {
        if (adapterIds.Count == 0)
            return;
        Transaction(() => { foreach (ulong id in adapterIds) Check(FwpmFilterDeleteById0(engine, id), WfpStep.Detach); });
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
                AllowApp(family, rule.Value, 6, WfpStep.ExcludedApp, conditions);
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
        Add(family, Permit, 6, WfpStep.ExcludedNetwork, conditions.ToArray());
    }
    private void AllowApp(Guid layer, string path, int weight, WfpStep purpose, List<Condition> other)
    {
        Check(FwpmGetAppIdFromFileName0(path, out var id), WfpStep.AppPath, layer);
        try
        {
            Add(layer, Permit, weight, purpose, [new Condition(AppId, BlobType, id), .. other]);
        }
        finally { FwpmFreeMemory0(ref id); }
    }
    private ulong Add(Guid layer, uint action, int weight, WfpStep purpose, params Condition[] conditions)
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
        Check(FwpmFilterAdd0(engine, ref filter, 0, out var id), purpose, layer);
        return id;
    }
    private void Transaction(Action build)
    {
        Check(FwpmTransactionBegin0(engine, 0), WfpStep.Begin);
        try
        {
            build();
            Check(FwpmTransactionCommit0(engine), WfpStep.Commit);
        }
        catch { FwpmTransactionAbort0(engine); throw; }
    }
    private static void Check(uint code, WfpStep step, Guid layer = default)
    {
        if (code != 0)
            throw new WfpException(new WfpProblem(code, step, layer == Connect4 ? 4 : layer == Connect6 ? 6 : 0));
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
}
