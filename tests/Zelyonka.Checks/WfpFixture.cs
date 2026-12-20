using System.Runtime.InteropServices;

namespace Zelyonka.Windows;

// This file belongs exclusively to Zelyonka.Checks. No native WFP engine,
// Windows firewall object, network adapter or real application ID is opened.
internal sealed partial class WfpGuard
{
    internal sealed record Entry(int Family, uint Action, int Weight, Guid[] Fields);
    internal sealed class Model
    {
        public Dictionary<ulong, Entry> Active = [];
        public Dictionary<ulong, Entry>? Staged;
        public ulong Serial;
        public int Aborts, Deletes, Opens, Closes, AppHandles;
        public bool RejectCommit;
        public Func<Entry, bool>? Reject;
        public void Require(bool ok)
        {
            if (!ok)
                throw new InvalidOperationException("Unexpected WFP call or malformed condition");
        }
    }

    [ThreadStatic] private static Model? current;
    private readonly Model model = current ?? throw new InvalidOperationException("Missing WFP fixture");

    internal static WfpGuard Create(Model state, Profile profile, RoutingPolicy rules, Preferences settings)
    {
        if (current != null || !LayoutValid)
            throw new InvalidOperationException("Invalid WFP fixture or layout");
        current = state;
        try
        {
            return new WfpGuard(new CoreKit(AppContext.BaseDirectory), profile, rules, settings);
        }
        finally { current = null; }
    }

    private const ulong TestLuid = 0x7d0000004542;
    private const nint TestHandle = 37;
    private const nint TestAppBlob = 77;
    private uint FwpmEngineOpen0(nint server, uint auth, nint identity, ref Session session, out nint handle)
    {
        model.Require(server == 0 && session.Flags == 1 && model.Opens == model.Closes);
        model.Opens++;
        handle = TestHandle;
        return 0;
    }
    private uint FwpmEngineClose0(nint handle)
    {
        model.Require(handle == TestHandle && model.Staged == null && model.AppHandles == 0);
        model.Closes++;
        model.Active.Clear();
        return 0;
    }
    private uint FwpmTransactionBegin0(nint handle, uint flags)
    {
        model.Require(handle == TestHandle && model.Staged == null);
        model.Staged = new(model.Active);
        return 0;
    }
    private uint FwpmTransactionCommit0(nint handle)
    {
        model.Require(handle == TestHandle && model.Staged != null);
        if (model.RejectCommit)
            return 5;
        model.Active = model.Staged!;
        model.Staged = null;
        return 0;
    }
    private uint FwpmTransactionAbort0(nint handle)
    {
        model.Require(handle == TestHandle && model.Staged != null);
        model.Aborts++;
        model.Staged = null;
        return 0;
    }
    private uint FwpmSubLayerAdd0(nint handle, ref Sublayer value, nint descriptor)
    {
        model.Require(handle == TestHandle && model.Staged != null && value.Key == subLayer);
        return 0;
    }
    private uint FwpmGetAppIdFromFileName0(string path, out nint id)
    {
        model.Require(Path.IsPathFullyQualified(path) && model.AppHandles == 0);
        model.AppHandles++;
        id = TestAppBlob;
        return 0;
    }
    private void FwpmFreeMemory0(ref nint id)
    {
        model.Require(id == TestAppBlob && model.AppHandles == 1);
        id = 0;
        model.AppHandles--;
    }
    private static uint ConvertInterfaceAliasToLuid(string alias, out ulong luid)
    {
        luid = TestLuid;
        return 0;
    }
    private uint FwpmFilterDeleteById0(nint handle, ulong id)
    {
        model.Deletes++;
        model.Require(handle == TestHandle && model.Staged != null);
        return model.Staged!.Remove(id) ? 0u : 0x80320003u;
    }

    private uint FwpmFilterAdd0(nint handle, ref Filter filter, nint descriptor, out ulong id)
    {
        id = ++model.Serial;
        model.Require(handle == TestHandle && filter.Sublayer == subLayer && model.Staged != null);
        model.Require(filter.Weight.Type == 1 && filter.ActionType is 0x1001 or 0x1002);
        model.Require(filter.Layer == Connect4 || filter.Layer == Connect6);
        int family = filter.Layer == Connect4 ? 4 : 6;
        var fields = new Guid[filter.Count];
        for (int i = 0; i < fields.Length; i++)
        {
            var c = Marshal.PtrToStructure<Condition>(filter.Conditions + i * Marshal.SizeOf<Condition>());
            fields[i] = c.Field;
            var (key, type, data) = (c.Field, c.Value.Type, c.Value.Data);
            if (key == Protocol)
                model.Require(type == 1 && c.Match == 0 && data is 6 or 17 or 58);
            else if (key == Flags)
                model.Require(type == 3 && c.Match == 6 && data == 1);
            else if (key == RemotePort && c.Match == 5)
            {
                model.Require(type == 0x102 && data != 0);
                var range = Marshal.PtrToStructure<PortSpan>(data);
                model.Require(range.From.Type == 2 && range.To.Type == 2 && range.From.Data <= range.To.Data);
            }
            else if (key == LocalPort || key == RemotePort)
                model.Require(type == 2 && c.Match == 0 && data is > 0 and <= 65535);
            else if (key == RemoteAddress)
                model.Require(c.Match == 0 && type == (family == 4 ? 0x100 : 0x101) && data != 0);
            else if (key == AppId)
                model.Require(c.Match == 0 && type == 12 && data == TestAppBlob && model.AppHandles == 1);
            else if (key == LocalInterface || key == NextHop)
                model.Require(c.Match == 0 && type == 4 && data != 0 && Marshal.PtrToStructure<ulong>(data) == TestLuid);
            else
                return 0x80320002;
        }
        var entry = new Entry(family, filter.ActionType, (int)filter.Weight.Data, fields);
        if (model.Reject?.Invoke(entry) == true)
            return 0x80320002;
        model.Staged!.Add(id, entry);
        return 0;
    }
}
